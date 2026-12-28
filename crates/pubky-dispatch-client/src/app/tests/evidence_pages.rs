//! The evidence after a provider loss in several requests (Dispatch spec 12.6 step 3, Dispatch
//! wire 7.4.14): each goes until it is answered or refused for good, and only then does the
//! step end.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use pubky_dispatch_core::chain::{ChainTip, ItemType, ProofBody, ProofState, TransitionProof};
use pubky_dispatch_core::claims::{AttemptView, Basis, ClaimStatus, ClaimView, Outcome};
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::BatchRef;
use pubky_dispatch_core::records::Inbox;
use pubky_dispatch_core::scopes::Permission;
use serde_json::{Value, json};

use super::moves::{ATTEMPT, CLAIM, LossProtocol, first_proof};
use super::providers::{NEXT, Router, join_on, next_key, publish_at};
use super::shared_flows::items;
use super::*;
use crate::app::{
    AppEvent, ClaimOp, Evidence, LocalWrite, LossUploadOutcome, ObligationDeadline, RecordTarget,
    RecoveryStep,
};
use crate::testing::Fault;

const UPLOAD: &str = "recovery/upload";

/// An app whose records are so large that two fill a page, and the Dispatch the account
/// recovers at once [`Large::lose`] ran.
struct Large {
    w: World,
    router: Router,
    protocol: Arc<LossProtocol>,
    store: Arc<MemoryStore>,
    next: Arc<ScriptedDispatch>,
}

impl Large {
    async fn new(records: usize) -> (Self, App) {
        let w = World::new();
        let router = Router::of(&w);
        let store = Arc::new(MemoryStore::new());
        let protocol = Arc::new(LossProtocol::default());
        *protocol.collections.lock().unwrap() = vec![items()];
        let mut app = join_on(
            &w,
            &router,
            Arc::clone(&store) as Arc<dyn StateStore>,
            Arc::clone(&protocol) as Arc<dyn Protocol>,
            &[Permission::ClaimsRead, Permission::ClaimsWrite],
        )
        .await;
        for n in 0..records {
            put(&mut app, &format!("record {n}")).await;
        }
        let next = ScriptedDispatch::recovering(
            &w.alice,
            next_key().to_bytes(),
            Arc::clone(&w.clock),
            2,
            1,
        )
        .unwrap();
        let world = Self {
            w,
            router,
            protocol,
            store,
            next,
        };
        (world, app)
    }

    /// The old service is gone, and the account recovered at the next one.
    fn lose(&self) {
        self.w.clock.advance_ms(60_000);
        self.router.add(NEXT, &self.next);
        let key = next_key().verifying_key().to_bytes();
        publish_at(&self.w, &self.next, Inbox::new(NEXT, key), 2, Some(1));
        self.w.dispatch.lock().not_hosted_unpinned = true;
    }

    /// The app started again, knowing the newest identity document.
    async fn load(&self) -> App {
        let mut app = App::load(
            self.router
                .env(&self.w, Arc::clone(&self.store) as Arc<dyn StateStore>),
            Arc::clone(&self.protocol) as Arc<dyn Protocol>,
            World::config(),
            app_keys("wallet").app_id_bytes(),
        )
        .await
        .unwrap();
        app.refresh_identity().await.unwrap();
        app
    }

    /// The body of each upload the next Dispatch took or refused by itself.
    fn bodies(&self) -> Vec<Value> {
        let uploads = self.next.uploads();
        uploads.into_iter().map(|(body, _)| body).collect()
    }

    fn sent(&self) -> usize {
        let log = self.router.log();
        log.iter().filter(|line| line.contains(UPLOAD)).count()
    }

    fn arrived(&self) -> usize {
        let next = self.next.lock();
        assert!(next.shared.divergent.is_empty());
        next.shared.records.len()
    }
}

/// Write the record `name`: two such writes fill a page.
async fn put(app: &mut App, name: &str) {
    let value = json!({ "items": [], "pad": "x".repeat(200_000) }).to_string();
    let target = RecordTarget::new(items(), name.as_bytes());
    app.put_record(&target, value.as_bytes(), vec![])
        .await
        .unwrap();
}

fn count(body: &Value, member: &str) -> usize {
    body[member].as_array().unwrap().len()
}

/// How many uploads `events` tell as answered, and how many as refused.
fn told(events: &[AppEvent]) -> (usize, usize) {
    let count = |wanted: fn(&AppEvent) -> bool| events.iter().filter(|e| wanted(e)).count();
    (
        count(|e| matches!(e, AppEvent::EvidenceUploaded { .. })),
        count(|e| matches!(e, AppEvent::EvidenceRefused { .. })),
    )
}

async fn step(app: &App) -> RecoveryStep {
    app.recovery_info().await.unwrap().unwrap().step
}

#[tokio::test]
async fn test_evidence_pages_answer_lost_is_sent_again_after_a_restart() {
    let (world, mut app) = Large::new(6).await;
    app.retain_loss_uploads().await.unwrap();
    drop(app);
    world.lose();
    world.next.fail_next(Fault::LoseAnswerAfter {
        path: UPLOAD.into(),
        after: 1,
    });
    let mut app = world.load().await;
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(step(&app).await, RecoveryStep::Upload);
    let answered = |uploads: &[crate::app::LossUpload]| {
        let answered =
            |u: &&crate::app::LossUpload| matches!(u.outcome, LossUploadOutcome::Answered { .. });
        uploads.iter().filter(answered).count()
    };
    let kept = app.loss_uploads(2).await.unwrap();
    assert_eq!((kept.len(), answered(&kept)), (2, 1));
    drop(app);

    let mut app = world.load().await;
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(told(&report.events), (2, 0));
    assert_eq!(step(&app).await, RecoveryStep::Done);
    // The page without an answer went twice, no other did.
    let bodies = world.bodies();
    assert_eq!(bodies.len(), 4);
    assert_eq!(bodies[1], bodies[2]);
    assert_ne!(bodies[0], bodies[1]);
    assert_ne!(bodies[2], bodies[3]);
    for (n, body) in bodies.iter().enumerate() {
        assert!(body["lost_identity"].is_object());
        assert_eq!(count(body, "records"), 2);
        assert_eq!(count(body, "heads"), usize::from(n == 0));
    }
    assert_eq!(world.arrived(), 6);
    // One entry for each request, all of the same reading.
    let kept = app.loss_uploads(2).await.unwrap();
    assert_eq!((kept.len(), answered(&kept)), (3, 3));
    assert!(kept.iter().all(|u| u.details_hash == kept[0].details_hash));
}

#[tokio::test]
async fn test_evidence_pages_past_the_hours_uploads_go_on_in_the_next() {
    let (world, app) = Large::new(6).await;
    drop(app);
    world.lose();
    world.next.set_uploads_per_app_per_hour(2);
    let mut app = world.load().await;
    let error = app.receive_known(None).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::RateLimited), "{error:?}");
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!((info.step, info.steps_done), (RecoveryStep::Upload, false));
    assert_eq!((world.sent(), world.arrived()), (3, 4));
    // Nothing goes while the wait the answer asked for runs, and the step stays.
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(world.sent(), 3);
    assert_eq!(step(&app).await, RecoveryStep::Upload);
    world.w.clock.advance_ms(3_600_000);
    app.receive_known(None).await.unwrap();
    assert_eq!(step(&app).await, RecoveryStep::Done);
    assert_eq!((world.sent(), world.arrived()), (4, 6));
    let bodies = world.bodies();
    assert_eq!(bodies[2], bodies[3], "the page refused for the hour alone");
}

#[tokio::test]
async fn test_evidence_pages_refused_for_good_leave_the_others() {
    let (world, app) = Large::new(6).await;
    drop(app);
    world.lose();
    world.next.fail_next(Fault::Unreachable {
        path: UPLOAD.into(),
        after: 1,
    });
    let mut app = world.load().await;
    assert!(app.receive_known(None).await.is_err());
    assert_eq!((told(&app.take_events()), world.arrived()), ((1, 0), 2));
    world.next.fail_next(Fault::Error {
        path: UPLOAD.into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    let report = app.receive_known(None).await.unwrap();
    // The second page is told, once, and the third goes.
    assert_eq!(told(&report.events), (1, 1));
    assert_eq!(step(&app).await, RecoveryStep::Done);
    assert_eq!((world.bodies().len(), world.arrived()), (2, 4));
    let sent = world.sent();
    let report = app.receive_known(None).await.unwrap();
    assert_eq!((told(&report.events), world.sent()), ((0, 0), sent));
}

#[tokio::test]
async fn test_evidence_pages_object_too_large_leaves_the_others() {
    let (world, mut app) = Large::new(0).await;
    app.retain_loss_uploads().await.unwrap();
    // The writes of one record, together over the cap of a request.
    let (mut writes, mut bytes) = (Vec::new(), 0);
    while bytes <= 16 << 20 {
        put(&mut app, "too large").await;
        let kept = app.shared_evidence().await.unwrap().ops.remove(0);
        bytes += kept.op.body.len();
        writes.push(kept.op.doc_hash().unwrap());
        let kept = Evidence::Op {
            op: kept.op,
            cert: kept.cert,
            proof: kept.proof,
        };
        app.keep_evidence(vec![kept]).await.unwrap();
    }
    put(&mut app, "record 0").await;
    put(&mut app, "record 1").await;
    drop(app);
    world.lose();
    let mut app = world.load().await;
    let report = app.receive_known(None).await.unwrap();
    let refused = report.events.iter().filter_map(|event| match event {
        AppEvent::EvidenceRefused { code } => Some(code.as_str()),
        _ => None,
    });
    assert_eq!(refused.collect::<Vec<_>>(), ["too_large"]);
    assert_eq!(told(&report.events), (1, 1));
    assert_eq!(step(&app).await, RecoveryStep::Done);
    // It never went. The others and the newest head did.
    assert_eq!((world.sent(), world.arrived()), (1, 2));
    let [body]: [Value; 1] = world.bodies().try_into().unwrap();
    assert_eq!((count(&body, "records"), count(&body, "heads")), (2, 1));
    // The inputs kept beside the outcome are the writes of that record alone.
    let mut too_large = app.loss_uploads(2).await.unwrap();
    assert_eq!(too_large.len(), 2);
    too_large.retain(|upload| matches!(upload.outcome, LossUploadOutcome::TooLarge));
    let (inputs, _) = app.loss_upload_inputs(&too_large[0]).await.unwrap();
    let hashes = inputs.records.iter().map(|op| op.op.doc_hash().unwrap());
    let mut hashes: Vec<_> = hashes.collect();
    hashes.sort_unstable();
    writes.sort_unstable();
    assert_eq!((hashes, inputs.heads.len()), (writes, 0));
}

/// The `n`th proof of [`CLAIM`], about 7 MiB, as only a hostile service could sign one.
fn large_claim_proof(n: u8) -> Evidence {
    let attempt = AttemptView {
        attempt_id: [n; 16],
        owner: [1; 16],
        outcome: Outcome::Failed,
        opened_at: 1_000,
        orphan_after: 60,
        orphaned: false,
        possibly_duplicate: false,
        duplicate: false,
        resolved_by: None,
    };
    let view = ClaimView {
        claim_key: CLAIM,
        status: ClaimStatus::Free,
        owner: None,
        attempt_id: None,
        step: 1,
        attempts: vec![attempt; 25_000],
        tombstone: false,
        deadline: None,
        divergent: false,
        next_possibly_duplicate: false,
        rebuilt: false,
    };
    let tip = ChainTip {
        generation: 1,
        seq: 0,
        chain_hash: [0; 32],
    };
    let batch = BatchRef {
        id: [n; 16],
        count: 1,
    };
    let (stub, _) = tip
        .append(1, 1_000, ItemType::Op, [n; 32], Some(batch))
        .unwrap();
    let body = ProofBody::new(stub, b64(&CLAIM), &ProofState::Claim(view.to_value()));
    let key = SigningKey::from_bytes(&[n; 32]);
    Evidence::Proof(
        TransitionProof::sign(&key, &[n; 32], body)
            .unwrap()
            .into_signed(),
    )
}

#[tokio::test]
async fn test_evidence_pages_claim_too_large_lets_the_records_after_it_go() {
    let (world, mut app) = Large::new(2).await;
    for n in 1..=3 {
        app.keep_evidence(vec![large_claim_proof(n)]).await.unwrap();
    }
    drop(app);
    world.lose();
    let mut app = world.load().await;
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(told(&report.events), (2, 1));
    assert_eq!(step(&app).await, RecoveryStep::Done);
    // Claims go first: the head alone, the claim that never goes, then the records.
    let sent: Vec<_> = world
        .bodies()
        .iter()
        .map(|body| (count(body, "heads"), count(body, "records")))
        .collect();
    assert_eq!(sent, [(1, 0), (0, 2)]);
    assert_eq!(world.arrived(), 2);
}

#[tokio::test]
async fn test_evidence_pages_start_over_when_the_evidence_changed() {
    let (world, mut app) = Large::new(4).await;
    let bad = |n: u8| {
        let mut proof = first_proof(&world.w.dispatch);
        proof.sig = b64(&[n; 64]);
        vec![Evidence::Proof(proof)]
    };
    let cutoff = |value: &[u8]| {
        [LocalWrite::Put {
            key: b"cutoff".to_vec(),
            value: value.to_vec(),
        }]
    };
    app.keep_evidence(bad(1)).await.unwrap();
    app.retain_loss_uploads_for("sample", b"cutoff")
        .await
        .unwrap();
    app.protocol_commit("sample", &cutoff(b"first"))
        .await
        .unwrap();
    drop(app);
    world.lose();
    let unanswered = || {
        world.next.fail_next(Fault::Unreachable {
            path: UPLOAD.into(),
            after: 1,
        });
    };
    unanswered();
    let mut app = world.load().await;
    assert!(app.receive_known(None).await.is_err());
    let unverified = async |app: &App| {
        let info = app.recovery_info().await.unwrap().unwrap();
        info.loss.unverified
    };
    assert_eq!(unverified(&app).await, 1);

    // More evidence about something that already went: from the first page again, and the
    // unverified items count from there.
    app.keep_evidence(bad(2)).await.unwrap();
    unanswered();
    assert!(app.receive_known(None).await.is_err());
    assert_eq!(unverified(&app).await, 2);

    // Inputs of another reading, as the host's checkpoint shows: the same.
    app.protocol_commit("sample", &cutoff(b"second"))
        .await
        .unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(unverified(&app).await, 2);
    let pages: Vec<(usize, usize)> = world
        .bodies()
        .iter()
        .map(|body| (count(body, "heads"), count(body, "records")))
        .collect();
    assert_eq!(pages, [(1, 2), (1, 2), (1, 2), (0, 2)]);
    assert_eq!(world.arrived(), 4);
    let kept = app.loss_uploads(2).await.unwrap();
    let mut second = Vec::new();
    for upload in &kept {
        let (_, details) = app.loss_upload_inputs(upload).await.unwrap();
        let hash = Some(pubky_dispatch_core::enc::hash(b"second"));
        if details.checkpoints[0].before == hash {
            second.push(&upload.outcome);
        }
    }
    assert_eq!(second.len(), 2, "the last reading holds all its requests");
    assert!(
        second
            .iter()
            .all(|outcome| matches!(outcome, LossUploadOutcome::Answered { .. }))
    );
}

/// The wallet attempts [`CLAIM`] and reports it done.
async fn settle(app: &mut App) {
    for op in [
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3_600, None),
        ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
    ] {
        app.write_claim(op, vec![], ObligationDeadline::NoDeadline)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_evidence_pages_keep_a_settled_claim_in_the_first() {
    let (world, mut app) = Large::new(4).await;
    settle(&mut app).await;
    drop(app);
    world.lose();
    let mut app = world.load().await;
    app.receive_known(None).await.unwrap();
    let claims: Vec<usize> = world.bodies().iter().map(|b| count(b, "claims")).collect();
    assert_eq!(claims, [2, 0]);
    let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
    assert_eq!(read.view.status, ClaimStatus::Settled);
    assert!(!read.view.divergent);
    assert_eq!(world.arrived(), 4);
}

#[tokio::test]
async fn test_evidence_pages_small_account_sends_one() {
    let (world, mut app) = Large::new(1).await;
    settle(&mut app).await;
    drop(app);
    world.lose();
    let mut app = world.load().await;
    let report = app.receive_known(None).await.unwrap();
    assert_eq!((told(&report.events), world.sent()), ((1, 0), 1));
    let [body]: [Value; 1] = world.bodies().try_into().unwrap();
    assert_eq!(
        (
            count(&body, "records"),
            count(&body, "claims"),
            count(&body, "heads")
        ),
        (1, 2, 1)
    );
    assert!(body["lost_identity"].is_object());
    assert_eq!(step(&app).await, RecoveryStep::Done);
}
