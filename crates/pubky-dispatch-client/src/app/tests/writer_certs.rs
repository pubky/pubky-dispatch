//! The certificates of the writers of the claim entries an app keeps (Dispatch wire 7.4.8,
//! 7.4.14): fetched from the own directory while it can be read, so an upload after a
//! provider loss carries the entries.

use std::sync::Arc;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::labels;
use pubky_dispatch_core::ops::{OpKind, SignedOp};
use pubky_dispatch_core::records::{
    AppCert, AppRecord, ListedApp, RemovedApp, RenewedCert, Standing,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_core::signing::Signs;
use serde_json::Value;

use super::moves::{ATTEMPT, CLAIM, join_on};
use super::*;
use crate::app::{AppBackup, AppEvent, ClaimOp, Evidence, OpBatch};
use crate::testing::Fault;

fn phone() -> [u8; 16] {
    app_keys("phone").app_id_bytes()
}

fn mark_of(store: &MemoryStore, app_id: &[u8; 16]) -> Option<u64> {
    let ns = crate::store::client_namespace(&app_keys("wallet").app_id_bytes());
    store
        .get(&ns, format!("clcert/{}", b64(app_id)).as_bytes())
        .unwrap()
        .map(|bytes| crate::app::state::decode::<u64>(&bytes).unwrap())
}

fn holds_cert_of(store: &MemoryStore, app_id: &[u8; 16]) -> bool {
    let ns = crate::store::client_namespace(&app_keys("wallet").app_id_bytes());
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(app_id)
    );
    !store
        .scan(&ns, prefix.as_bytes(), None, 10)
        .unwrap()
        .is_empty()
}

fn directory_fault() -> Fault {
    Fault::Error {
        path: "directory".into(),
        code: ErrorCode::Unavailable,
        current: Value::Null,
    }
}

fn pending_faults(w: &World) -> usize {
    w.dispatch.lock().faults.len()
}

async fn joined_with_entry(
    store: &Arc<MemoryStore>,
    other_app: Option<&str>,
    writer: &str,
) -> (World, super::moves::Router, App) {
    let w = World::new();
    let router = super::moves::Router::of(&w);
    if let Some(other_app) = other_app {
        w.other_app(other_app, &Permission::ALL);
    }
    let app = join_on(
        &w,
        &router,
        Arc::clone(store) as Arc<dyn StateStore>,
        w.protocol.clone(),
        &Permission::ALL,
    )
    .await;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None);
    w.dispatch
        .app_op(&app_keys(writer), attempt.kind())
        .unwrap();
    (w, router, app)
}

/// The phone, registered before the wallet joins, so the wallet never sees its `app.put`;
/// then the wallet; then the phone's attempt on [`CLAIM`].
async fn joined_after_the_writer(store: &Arc<MemoryStore>) -> (World, App) {
    let (w, _, app) = joined_with_entry(store, Some("phone"), "phone").await;
    (w, app)
}

async fn joined_without_entry(store: &Arc<MemoryStore>) -> (World, super::moves::Router, App) {
    let w = World::new();
    let router = super::moves::Router::of(&w);
    let app = join_on(
        &w,
        &router,
        Arc::clone(store) as Arc<dyn StateStore>,
        w.protocol.clone(),
        &Permission::ALL,
    )
    .await;
    (w, router, app)
}

fn reissued_with_permissions(
    w: &World,
    cert: &AppCert,
    permissions: &[Permission],
    issued_at: u64,
) -> AppCert {
    let mut body = cert.body().clone();
    body.permissions = permissions
        .iter()
        .map(|permission| permission.as_str().to_owned())
        .collect();
    body.issued_at = issued_at;
    AppCert::issue(&w.alice, body).unwrap()
}

fn reissued_without_claims_write(w: &World, cert: &AppCert, issued_at: u64) -> AppCert {
    let permissions: Vec<_> = cert
        .permissions()
        .iter()
        .copied()
        .filter(|permission| *permission != Permission::ClaimsWrite)
        .collect();
    reissued_with_permissions(w, cert, &permissions, issued_at)
}

fn list_replacement(w: &World, app: &App, old: &AppCert, replacement: &AppCert) {
    let me = app.app_id();
    w.next_doc(|body| {
        body.apps.retain(|entry| entry.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: replacement.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
}

async fn adopt_replacement(w: &World, app: &mut App, old: &AppCert, replacement: &AppCert) {
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: app.app_id(),
            cert: replacement.signed().clone(),
        })
        .unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(app.kept_renewal(), Some(replacement));
    list_replacement(w, app, old, replacement);
    app.receive(None).await.unwrap();
    assert_eq!(app.cert(), replacement);
}

async fn keep_pending_renewal(app: &mut App, renewal: AppCert) {
    let kept = crate::app::renewal::KeptRenewal {
        cert: renewal,
        at: (1, 0),
    };
    let mut tx = app.tx().unwrap();
    kept.keep(&mut tx).unwrap();
    app.commit(tx).await.unwrap();
    app.state.renewal = Some(kept);
}

async fn clear_claim_evidence(app: &mut App) {
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("clent/").unwrap();
    tx.delete_prefix("claim/").unwrap();
    app.commit(tx).await.unwrap();
}

fn inject_claim_as(w: &World, app: &App, cert: &AppCert) {
    let me = app.app_id();
    w.dispatch.lock().apps.get_mut(&me).unwrap().cert = Some(cert.clone());
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None);
    w.dispatch
        .app_op(&app_keys("wallet"), attempt.kind())
        .unwrap();
    w.dispatch.lock().apps.get_mut(&me).unwrap().cert = Some(app.cert().clone());
}

async fn follow_loss_at_next(
    app: App,
    w: &World,
    router: &super::moves::Router,
    store: &Arc<MemoryStore>,
) -> App {
    drop(app);
    let n_key = super::moves::next_key();
    let next = ScriptedDispatch::recovering(&w.alice, n_key.to_bytes(), Arc::clone(&w.clock), 2, 1)
        .unwrap();
    router.add(super::moves::NEXT, &next);
    super::moves::publish_at(
        w,
        &next,
        pubky_dispatch_core::records::Inbox::new(
            super::moves::NEXT,
            n_key.verifying_key().to_bytes(),
        ),
        2,
        Some(1),
    );
    w.dispatch.lock().not_hosted_unpinned = true;
    let mut app = App::load(
        router.env(w, Arc::clone(store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap();
    app.refresh_identity().await.unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(!report.stopped, "{:?}", report.events);
    app
}

/// The directory shows no record of the phone, so its certificate can't be fetched.
fn hide_the_phone(w: &World) {
    w.dispatch.lock().apps.get_mut(&phone()).unwrap().record = None;
}

#[tokio::test]
async fn test_writer_cert_of_a_kept_entry_is_fetched_and_the_entry_uploadable() {
    // The wallet keeps the phone's entry from its feed without the phone's certificate; the
    // read's end reads the own directory once and keeps it, so the entry goes into the
    // upload's evidence.
    let store = Arc::new(MemoryStore::new());
    let (_w, mut app) = joined_after_the_writer(&store).await;
    assert!(!holds_cert_of(&store, &phone()));
    app.receive(None).await.unwrap();
    assert!(holds_cert_of(&store, &phone()));
    assert_eq!(mark_of(&store, &phone()), None);
    let evidence = app.shared_evidence().await.unwrap();
    assert_eq!(evidence.claim_entries_left_out, 0);
    assert_eq!(evidence.ops.len(), 1, "{evidence:?}");
}

#[tokio::test]
async fn test_claim_evidence_rejects_a_certificate_for_another_app() {
    // A phone operation signed by the wallet key verifies by key alone, but not with the
    // wallet's certificate bound to its App ID (Dispatch wire 7.4.14).
    let store = Arc::new(MemoryStore::new());
    let (w, mut app) = joined_after_the_writer(&store).await;
    app.receive(None).await.unwrap();
    let ns = crate::store::client_namespace(&app.app_id());
    let (key, value) = store
        .scan(&ns, b"clent/", None, 10)
        .unwrap()
        .into_iter()
        .next()
        .expect("the kept entry");
    let mut entry: Value = serde_json::from_slice(&value).unwrap();
    let signed: SignedDoc = serde_json::from_value(entry["d"]["op"].clone()).unwrap();
    let body = signed.body_bytes().unwrap();
    let signature = Signs::sign_fields(
        &app_keys("wallet"),
        labels::sig::OP,
        &[&w.alice.public(), &body],
    );
    let wrong_app = SignedDoc::from_parts(&body, &signature);
    let wallet = app.cert().clone();
    assert!(
        SignedOp::verify(
            &wrong_app,
            &app_keys("wallet").signing_public(),
            &w.alice.public(),
            Some(&phone()),
        )
        .is_ok()
    );
    entry["d"]["op"]["sig"] = Value::String(b64(&signature));
    let mut batch = crate::store::WriteBatch::new();
    batch
        .put(&ns, key, serde_json::to_vec(&entry).unwrap())
        .unwrap();
    store.commit(batch).unwrap();
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    tx.put(&format!("{prefix}{}", b64(&wallet.hash())), wallet.signed())
        .unwrap();
    app.commit(tx).await.unwrap();
    assert_eq!(app.writer_certs_held(&phone()).await.unwrap(), vec![wallet]);

    let evidence = app.shared_evidence().await.unwrap();
    assert_eq!(
        (evidence.ops.len(), evidence.claim_entries_left_out),
        (0, 1),
        "{evidence:?}"
    );
}

#[tokio::test]
async fn test_claim_evidence_requires_claims_write() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let held = app.writer_certs_held(&phone()).await.unwrap().remove(0);
    let current = reissued_with_permissions(&w, &held, &[Permission::ClaimsRead], held.issued_at());
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    tx.put(
        &format!("{prefix}{}", b64(&current.hash())),
        current.signed(),
    )
    .unwrap();
    app.commit(tx).await.unwrap();
    assert_eq!(
        app.writer_certs_held(&phone()).await.unwrap(),
        vec![current]
    );

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert_eq!(info.claim_entries_left_out, 1);
    assert!(input.claims.is_empty());
    assert_eq!(details.omitted.len(), 1);
    assert_eq!(
        SignedOp::peek(&details.omitted[0].op)
            .unwrap()
            .body()
            .app_id,
        Some(phone())
    );
}

#[tokio::test]
async fn test_claim_evidence_falls_back_to_a_qualifying_renewal() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let current = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &current).await;
    let renewal = reissued_with_permissions(&w, &old, old.permissions(), old.issued_at());
    keep_pending_renewal(&mut app, renewal.clone()).await;

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *renewal.signed());
}

#[tokio::test]
async fn test_claim_evidence_replaces_an_unqualified_retained_duplicate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let proof = held.proof.clone().unwrap();
    w.clock.advance_ms(1_000);
    let current = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &current).await;
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: current.signed().clone(),
        proof: None,
    }])
    .await
    .unwrap();
    let renewal = reissued_with_permissions(&w, &old, old.permissions(), old.issued_at());
    keep_pending_renewal(&mut app, renewal.clone()).await;

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *renewal.signed());
    assert_eq!(input.claims[0].proof, Some(proof.clone()));
    assert!(input.proofs.contains(&proof));
}

#[tokio::test]
async fn test_claim_evidence_lost_answer_settles_after_permission_reduction() {
    let store = Arc::new(MemoryStore::new());
    let (w, _, mut app) = joined_with_entry(&store, None, "wallet").await;
    let lost_claim = [99; 32];
    w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let batch = OpBatch::new()
        .op(ClaimOp::attempt(lost_claim, 0, ATTEMPT, 3600, None).kind())
        .first_send_before(w.clock.now_ms() + 60_000)
        .obligation_deadline(lost_claim, crate::app::ObligationDeadline::NoDeadline);
    let id = app
        .submit_batch(batch)
        .await
        .unwrap_err()
        .kept_batch()
        .unwrap();
    app.read_claim(&lost_claim).await.unwrap();
    let current = reissued_without_claims_write(&w, app.cert(), app.cert().issued_at());
    app.state.cert = current;
    let evidence = app.shared_evidence().await.unwrap();
    assert!(
        evidence.ops.iter().any(|kept| {
            kept.proof.is_some()
                && SignedOp::peek(&kept.op).is_ok_and(|op| {
                    matches!(&op.body().kind, OpKind::Claim(fields) if fields.claim_key == lost_claim)
                })
        }),
        "{evidence:?}"
    );
    w.clock
        .advance_ms(crate::app::provider::KEPT_BATCH_ANSWER_MS);

    let report = app.receive(None).await.unwrap();
    assert!(
        report.events.iter().any(|event| matches!(
            event,
            AppEvent::KeptBatchApplied { batch_id } if *batch_id == id
        )),
        "{:?}",
        report.events
    );
    assert!(app.kept_batches().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_claim_evidence_retained_proof_survives_permission_reduction() {
    let store = Arc::new(MemoryStore::new());
    let (w, _, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let proof = held.proof.unwrap();
    app.state.cert = reissued_without_claims_write(&w, app.cert(), app.cert().issued_at());

    let evidence = app.shared_evidence().await.unwrap();
    assert_eq!(evidence.claim_entries_left_out, 0);
    assert_eq!(evidence.ops.len(), 1, "{evidence:?}");
    // It keeps the certificate that held the permission.
    assert_eq!(evidence.ops[0].cert, held.cert);
    assert!(app.kept_proofs(None).await.unwrap().contains(&proof));
}

/// The certificate the one kept entry of `claim` comes with: the same read by its key as,
/// for the uploads, with everything else.
async fn cert_of_entry(app: &App, claim: &[u8; 32]) -> SignedDoc {
    let mut ops = app.kept_claim_ops(claim).await.unwrap();
    assert_eq!(ops.len(), 1);
    let op = ops.remove(0);
    assert!(app.shared_evidence().await.unwrap().ops.contains(&op));
    op.cert
}

#[tokio::test]
async fn test_own_entry_comes_with_the_certificate_in_force_when_it_was_taken() {
    let store = Arc::new(MemoryStore::new());
    let (w, _, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = reissued_with_permissions(&w, &old, &Permission::ALL, w.clock.now_ms());
    adopt_replacement(&w, &mut app, &old, &renewed).await;
    w.clock.advance_ms(1_000);
    let later = [8; 32];
    let attempt = ClaimOp::attempt(later, 0, [9; 16], 3600, None);
    w.dispatch
        .app_op(&app_keys("wallet"), attempt.kind())
        .unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(cert_of_entry(&app, &CLAIM).await, *old.signed());
    assert_eq!(cert_of_entry(&app, &later).await, *renewed.signed());
    // A second renewal changes neither.
    w.clock.advance_ms(1_000);
    let again = reissued_with_permissions(&w, &old, &Permission::ALL, w.clock.now_ms());
    adopt_replacement(&w, &mut app, &renewed, &again).await;
    assert_eq!(cert_of_entry(&app, &CLAIM).await, *old.signed());
    assert_eq!(cert_of_entry(&app, &later).await, *renewed.signed());
}

/// The own `identity.json` no longer names the certificate the entry was written under, and
/// those since have the same key without the permission: they don't stand in for it.
#[tokio::test]
async fn test_own_entry_comes_with_the_certificate_that_held_the_permission() {
    let store = Arc::new(MemoryStore::new());
    let (w, _, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.receive(None).await.unwrap();
    let first = app.cert().clone();
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        let before = app.cert().clone();
        let reduced = reissued_without_claims_write(&w, &before, w.clock.now_ms());
        adopt_replacement(&w, &mut app, &before, &reduced).await;
    }
    w.next_doc(|body| body.renewed.retain(|renewed| renewed.cert != first.hash()));
    app.receive(None).await.unwrap();
    let standing = app.state.own_doc.standing(&app.app_id(), &first.hash());
    assert_eq!(standing, Standing::None);
    assert_eq!(cert_of_entry(&app, &CLAIM).await, *first.signed());
}

#[tokio::test]
async fn test_entry_of_another_app_comes_with_the_certificate_in_force_when_it_was_taken() {
    let store = Arc::new(MemoryStore::new());
    let (w, mut app) = joined_after_the_writer(&store).await;
    app.receive(None).await.unwrap();
    let old = app.writer_certs_held(&phone()).await.unwrap().remove(0);
    // The renewed certificate stands before the old one in the store.
    let renewed = (1..)
        .map(|ms| reissued_with_permissions(&w, &old, &Permission::ALL, w.clock.now_ms() + ms))
        .find(|cert| b64(&cert.hash()) < b64(&old.hash()))
        .unwrap();
    w.next_doc(|body| {
        body.apps.retain(|entry| entry.app_id != phone());
        body.apps.push(ListedApp {
            app_id: phone(),
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: phone(),
            cert: old.hash(),
            until: None,
        });
    });
    let mut tx = app.tx().unwrap();
    app.keep_cert(&renewed, &mut tx).unwrap();
    app.commit(tx).await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(
        app.writer_certs_held(&phone()).await.unwrap(),
        [renewed, old.clone()]
    );
    assert_eq!(cert_of_entry(&app, &CLAIM).await, *old.signed());
}

#[tokio::test]
async fn test_claim_evidence_retains_the_pre_reduction_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &reduced).await;
    assert!(
        app.writer_certs_held(&app.app_id())
            .await
            .unwrap()
            .contains(&old)
    );

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *old.signed());
}

#[tokio::test]
async fn test_entry_from_before_two_renewals_is_uploaded_with_its_own_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let first = app.cert().clone();
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        let before = app.cert().clone();
        let next = reissued_with_permissions(&w, &before, &Permission::ALL, w.clock.now_ms());
        adopt_replacement(&w, &mut app, &before, &next).await;
    }

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    // The new service took it with the certificate it came with.
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *first.signed());
}

#[tokio::test]
async fn test_claim_evidence_rejects_a_malformed_retained_signature() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let malformed = SignedDoc::from_parts(&held.op.body_bytes().unwrap(), &[7; 64]);
    clear_claim_evidence(&mut app).await;
    app.keep_evidence(vec![Evidence::Op {
        op: malformed,
        cert: held.cert,
        proof: held.proof,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 1);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(input.claims.is_empty());
    assert_eq!(details.omitted.len(), 1);
}

#[tokio::test]
async fn test_claim_evidence_adoption_before_later_read_keeps_the_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_without_entry(&store).await;
    app.retain_loss_uploads().await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &reduced).await;
    inject_claim_as(&w, &app, &old);
    app.receive(None).await.unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *old.signed());
}

#[tokio::test]
async fn test_claim_evidence_consecutive_reductions_keep_a_qualifying_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_without_entry(&store).await;
    app.retain_loss_uploads().await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let first = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &first).await;
    w.clock.advance_ms(1_000);
    let second = reissued_without_claims_write(&w, &first, first.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &first, &second).await;
    inject_claim_as(&w, &app, &old);
    app.receive(None).await.unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *old.signed());
}

#[tokio::test]
async fn test_claim_evidence_host_only_retained_entry_uses_the_historical_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    clear_claim_evidence(&mut app).await;
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &reduced).await;
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: reduced.signed().clone(),
        proof: held.proof,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *old.signed());
}

#[tokio::test]
async fn test_claim_evidence_rescued_omission_is_not_counted() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    app.commit(tx).await.unwrap();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: held.cert,
        proof: held.proof,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
}

#[tokio::test]
async fn test_claim_evidence_unqualified_duplicate_is_omitted_once() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let cert = AppCert::verify(&held.cert, &w.alice.public()).unwrap();
    let read_only =
        reissued_with_permissions(&w, &cert, &[Permission::ClaimsRead], cert.issued_at());
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    app.commit(tx).await.unwrap();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: read_only.signed().clone(),
        proof: held.proof,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 1);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(input.claims.is_empty());
    assert_eq!(details.omitted.len(), 1);
}

#[tokio::test]
async fn test_claim_evidence_backup_restore_preserves_the_historical_certificate() {
    for layered in [false, true] {
        let store = Arc::new(MemoryStore::new());
        let (w, router, mut app) = joined_without_entry(&store).await;
        let old = app.cert().clone();
        w.clock.advance_ms(1_000);
        let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
        adopt_replacement(&w, &mut app, &old, &reduced).await;
        let backup = if layered {
            app.backup_layered().await.unwrap()
        } else {
            app.backup().await.unwrap()
        };
        drop(app);
        let restored_store = Arc::new(MemoryStore::new());
        let mut restored = App::restore(
            router.env(&w, Arc::clone(&restored_store) as Arc<dyn StateStore>),
            w.protocol.clone(),
            World::config(),
            &backup,
        )
        .await
        .unwrap();
        inject_claim_as(&w, &restored, &old);
        restored.receive(None).await.unwrap();
        restored.retain_loss_uploads().await.unwrap();

        let app = follow_loss_at_next(restored, &w, &router, &restored_store).await;
        let info = app.recovery_info().await.unwrap().unwrap();
        assert_eq!(info.claim_entries_left_out, 0, "layered={layered}");
        assert_eq!(info.loss.unverified, 0, "layered={layered}");
        let seen = app.loss_uploads(2).await.unwrap();
        assert_eq!(seen.len(), 1);
        let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
        assert!(details.omitted.is_empty());
        assert_eq!(input.claims.len(), 1);
        assert_eq!(input.claims[0].cert, *old.signed(), "layered={layered}");
    }
}

#[tokio::test]
async fn test_claim_evidence_restore_keeps_the_newer_live_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_without_entry(&store).await;
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let first = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &first).await;
    let older_backup = app.backup().await.unwrap();
    w.clock.advance_ms(1_000);
    let qualifying =
        reissued_with_permissions(&w, &old, old.permissions(), old.issued_at() + 2_000);
    adopt_replacement(&w, &mut app, &first, &qualifying).await;
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &qualifying, qualifying.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &qualifying, &reduced).await;
    let held = app.writer_certs_held(&app.app_id()).await.unwrap();
    assert!(held.contains(&qualifying));
    let mut restored = App::restore(
        router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &older_backup,
    )
    .await
    .unwrap();
    inject_claim_as(&w, &restored, &qualifying);
    restored.receive(None).await.unwrap();
    restored.retain_loss_uploads().await.unwrap();

    let app = follow_loss_at_next(restored, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].cert, *qualifying.signed());
}

#[tokio::test]
async fn test_claim_evidence_host_only_unqualified_without_proof_is_counted_without_details() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    clear_claim_evidence(&mut app).await;
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::state::key::CERT, reduced.signed())
        .unwrap();
    // The app holds no certificate with the permission.
    tx.delete_prefix("ocert/").unwrap();
    app.commit(tx).await.unwrap();
    app.state.cert = reduced.clone();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: reduced.signed().clone(),
        proof: None,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 1);
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(input.claims.is_empty());
    assert!(details.omitted.is_empty());
}

#[tokio::test]
async fn test_claim_evidence_rescued_omission_without_an_inventory() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    app.commit(tx).await.unwrap();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: held.cert,
        proof: held.proof,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    assert_eq!(info.loss.unverified, 0);
}

#[tokio::test]
async fn test_claim_evidence_duplicate_keeps_the_shared_proof() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, None, "wallet").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let proof = held.proof.clone().unwrap();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: held.cert,
        proof: None,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.loss.unverified, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].proof, Some(proof.clone()));
    assert!(input.proofs.contains(&proof));
}

#[tokio::test]
async fn test_claim_evidence_restore_rejects_invalid_historical_certificates() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_without_entry(&store).await;
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &reduced).await;
    let backup = app.backup().await.unwrap();
    let historical =
        AppCert::verify(backup.cert_evidence.as_ref().unwrap(), &w.alice.public()).unwrap();
    drop(app);
    for case in 0..4 {
        let mut invalid = backup.clone();
        if case == 0 {
            let body = historical.signed().body_bytes().unwrap();
            invalid.cert_evidence = Some(SignedDoc::from_parts(&body, &[7; 64]));
        } else {
            let mut body = historical.body().clone();
            match case {
                1 => {
                    body.app_id = phone();
                    body.signing_key = app_keys("phone").signing_public();
                }
                2 => body.bundle_key = app_keys("phone").bundle_public(),
                _ => body.permissions = vec![Permission::ClaimsRead.as_str().to_owned()],
            }
            invalid.cert_evidence = Some(AppCert::issue(&w.alice, body).unwrap().signed().clone());
        }
        let before = store
            .scan(
                &crate::store::client_namespace(&app_keys("wallet").app_id_bytes()),
                b"",
                None,
                1_000,
            )
            .unwrap();
        let result = App::restore(
            router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
            w.protocol.clone(),
            World::config(),
            &invalid,
        )
        .await;
        assert!(result.is_err(), "case {case}");
        let after = store
            .scan(
                &crate::store::client_namespace(&app_keys("wallet").app_id_bytes()),
                b"",
                None,
                1_000,
            )
            .unwrap();
        assert_eq!(after, before, "case {case}");
    }
}

#[tokio::test]
async fn test_claim_evidence_absent_backup_field_preserves_the_live_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_without_entry(&store).await;
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &reduced).await;
    let mut value = serde_json::to_value(app.backup().await.unwrap()).unwrap();
    value.as_object_mut().unwrap().remove("cert_evidence");
    let backup: AppBackup = serde_json::from_value(value).unwrap();
    drop(app);

    let restored = App::restore(
        router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(
        restored
            .writer_certs_held(&restored.app_id())
            .await
            .unwrap()
            .contains(&old)
    );
}

#[tokio::test]
async fn test_claim_evidence_newer_backup_replaces_the_older_live_certificate() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_without_entry(&store).await;
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let first = reissued_without_claims_write(&w, &old, old.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &old, &first).await;
    w.clock.advance_ms(1_000);
    let newer = reissued_with_permissions(&w, &old, old.permissions(), old.issued_at() + 2_000);
    adopt_replacement(&w, &mut app, &first, &newer).await;
    w.clock.advance_ms(1_000);
    let reduced = reissued_without_claims_write(&w, &newer, newer.issued_at() + 1_000);
    adopt_replacement(&w, &mut app, &newer, &reduced).await;
    let backup = app.backup().await.unwrap();
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::writer_certs::REPLACED_CERT, old.signed())
        .unwrap();
    app.commit(tx).await.unwrap();
    drop(app);

    let restored = App::restore(
        router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let held = restored
        .writer_certs_held(&restored.app_id())
        .await
        .unwrap();
    assert!(held.contains(&newer), "{held:?}");
    assert!(!held.contains(&old), "{held:?}");
}

#[tokio::test]
async fn test_claim_evidence_unqualified_omission_without_an_inventory() {
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.receive(None).await.unwrap();
    let held = app.writer_certs_held(&phone()).await.unwrap().remove(0);
    let current = reissued_with_permissions(&w, &held, &[Permission::ClaimsRead], held.issued_at());
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    tx.put(
        &format!("{prefix}{}", b64(&current.hash())),
        current.signed(),
    )
    .unwrap();
    app.commit(tx).await.unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 1);
    assert_eq!(info.loss.unverified, 0);
}

#[tokio::test]
async fn test_writer_cert_directory_read_that_fails_for_now_keeps_the_mark() {
    // A directory read the Dispatch may answer later keeps the mark due, and the feed's read
    // still succeeds; the next read fetches the certificate.
    let store = Arc::new(MemoryStore::new());
    let (w, mut app) = joined_after_the_writer(&store).await;
    w.dispatch.fail_next(directory_fault());
    app.receive(None).await.unwrap();
    assert_eq!(pending_faults(&w), 0, "the directory was read");
    assert_eq!(mark_of(&store, &phone()), Some(0));
    assert_eq!(
        app.shared_evidence().await.unwrap().claim_entries_left_out,
        1
    );
    app.receive(None).await.unwrap();
    assert!(holds_cert_of(&store, &phone()));
    assert_eq!(mark_of(&store, &phone()), None);
}

#[tokio::test]
async fn test_writer_cert_the_directory_doesnt_show_is_looked_for_once_per_document() {
    // A listed writer the directory doesn't show: looked for once, its mark stamped with
    // the document's version, and not looked for again at later reads, until a newer own
    // `identity.json`. Its entry is counted as left out.
    let store = Arc::new(MemoryStore::new());
    let (w, mut app) = joined_after_the_writer(&store).await;
    w.dispatch.lock().apps.get_mut(&phone()).unwrap().record = None;
    app.receive(None).await.unwrap();
    let version = app.own_identity().version();
    assert_eq!(mark_of(&store, &phone()), Some(version));
    assert_eq!(
        app.shared_evidence().await.unwrap().claim_entries_left_out,
        1
    );
    // Later reads don't read the directory: the fault stays pending.
    w.dispatch.fail_next(directory_fault());
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(pending_faults(&w), 1);
    // A newer own document makes it due once more.
    w.next_doc(|_| {});
    app.receive(None).await.unwrap();
    assert_eq!(pending_faults(&w), 0, "looked for again");
}

#[tokio::test]
async fn test_writer_cert_not_named_by_the_own_document_isnt_kept() {
    // A certificate the identity's key signed but the own `identity.json` doesn't name, as a
    // Dispatch could show from an earlier issue, isn't kept: the entry stays without one.
    let store = Arc::new(MemoryStore::new());
    let (w, mut app) = joined_after_the_writer(&store).await;
    {
        let mut dispatch = w.dispatch.lock();
        let held = dispatch.apps.get_mut(&phone()).unwrap();
        let mut body = held.cert.clone().unwrap().body().clone();
        body.issued_at += 1;
        let planted = AppCert::issue(&w.alice, body).unwrap();
        let record = AppRecord::sign(
            &app_keys("phone"),
            pubky_dispatch_core::records::AppRecordBody::new(&planted, Vec::new(), START),
        )
        .unwrap();
        held.record = Some(record.signed().clone());
    }
    app.receive(None).await.unwrap();
    assert!(!holds_cert_of(&store, &phone()));
    assert_eq!(
        app.shared_evidence().await.unwrap().claim_entries_left_out,
        1
    );
    // Read by its claim's key it is left out too.
    assert!(app.kept_claim_ops(&CLAIM).await.unwrap().is_empty());
}

#[tokio::test]
async fn test_writer_cert_of_a_writer_no_longer_listed_is_dropped_unread() {
    // A writer the own `identity.json` no longer lists: its mark goes without a directory
    // read, and its entry stays left out.
    let store = Arc::new(MemoryStore::new());
    let (w, mut app) = joined_after_the_writer(&store).await;
    w.next_doc(|body| {
        body.apps.retain(|entry| entry.app_id != phone());
        body.removed.push(RemovedApp {
            app_id: phone(),
            distrust_from: START,
        });
    });
    w.dispatch.fail_next(directory_fault());
    app.receive(None).await.unwrap();
    assert_eq!(pending_faults(&w), 1, "no directory read");
    assert_eq!(mark_of(&store, &phone()), None);
    assert_eq!(
        app.shared_evidence().await.unwrap().claim_entries_left_out,
        1
    );
}

#[tokio::test]
async fn test_writer_cert_that_doesnt_verify_the_entry_isnt_uploaded_with_it() {
    // An entry kept before its writer's certificate came, which that certificate doesn't
    // verify, as one a Dispatch forged in the writer's name, is left out of the upload.
    let store = Arc::new(MemoryStore::new());
    let (_w, mut app) = joined_after_the_writer(&store).await;
    app.receive(None).await.unwrap();
    assert!(holds_cert_of(&store, &phone()));
    // The kept entry's signature is replaced by another valid encoding.
    let ns = crate::store::client_namespace(&app_keys("wallet").app_id_bytes());
    let (key, value) = store
        .scan(&ns, b"clent/", None, 10)
        .unwrap()
        .into_iter()
        .next()
        .expect("the kept entry");
    let mut entry: Value = serde_json::from_slice(&value).unwrap();
    let forged = b64(&[7; 64]);
    let sig = &mut entry["d"]["op"]["sig"];
    assert!(
        sig.is_string() && *sig != Value::String(forged.clone()),
        "{sig}"
    );
    *sig = Value::String(forged);
    let mut batch = crate::store::WriteBatch::new();
    batch
        .put(&ns, key, serde_json::to_vec(&entry).unwrap())
        .unwrap();
    store.commit(batch).unwrap();
    let evidence = app.shared_evidence().await.unwrap();
    assert_eq!(evidence.claim_entries_left_out, 1);
    assert!(evidence.ops.is_empty(), "{evidence:?}");
}

#[tokio::test]
async fn test_writer_cert_left_out_entries_are_in_the_recovery_report() {
    // After a provider loss, the upload leaves out the entry it holds no certificate for,
    // and the recovery report says how many.
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.retain_loss_uploads().await.unwrap();
    hide_the_phone(&w);
    app.receive(None).await.unwrap();
    drop(app);
    let n_key = super::moves::next_key();
    let next = ScriptedDispatch::recovering(&w.alice, n_key.to_bytes(), Arc::clone(&w.clock), 2, 1)
        .unwrap();
    router.add(super::moves::NEXT, &next);
    super::moves::publish_at(
        &w,
        &next,
        pubky_dispatch_core::records::Inbox::new(
            super::moves::NEXT,
            n_key.verifying_key().to_bytes(),
        ),
        2,
        Some(1),
    );
    w.dispatch.lock().not_hosted_unpinned = true;
    let mut app = App::load(
        router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap();
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.loss.generation, 2);
    assert_eq!(info.claim_entries_left_out, 1);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(input.claims.is_empty());
    assert_eq!(details.omitted.len(), 1);
    assert_eq!(
        pubky_dispatch_core::ops::SignedOp::peek(&details.omitted[0].op)
            .unwrap()
            .body()
            .app_id,
        Some(phone())
    );
}

#[tokio::test]
async fn test_writer_cert_of_an_entry_kept_from_a_claim_read_is_marked() {
    // An entry kept from `GET /claims`, not the feed, marks its writer too.
    let store = Arc::new(MemoryStore::new());
    let (_w, mut app) = joined_after_the_writer(&store).await;
    app.read_claim(&CLAIM).await.unwrap();
    assert_eq!(mark_of(&store, &phone()), Some(0));
}

#[tokio::test]
async fn test_claim_evidence_rescued_omission_keeps_the_shared_proof() {
    // The shared scan keeps the phone's entry with its proof but no certificate of the
    // phone; the host keeps the same entry with the certificate and no proof. The upload
    // carries the entry with both, as a removed writer's entry needs its dated proof.
    let store = Arc::new(MemoryStore::new());
    let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
    app.retain_loss_uploads().await.unwrap();
    app.receive(None).await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .next()
        .unwrap();
    let proof = held.proof.clone().unwrap();
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone())
    );
    let mut tx = app.tx().unwrap();
    tx.delete_prefix(&prefix).unwrap();
    app.commit(tx).await.unwrap();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: held.cert,
        proof: None,
    }])
    .await
    .unwrap();

    let app = follow_loss_at_next(app, &w, &router, &store).await;
    let info = app.recovery_info().await.unwrap().unwrap();
    assert_eq!(info.claim_entries_left_out, 0);
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert!(details.omitted.is_empty());
    assert_eq!(input.claims.len(), 1);
    assert_eq!(input.claims[0].proof, Some(proof));
}

#[tokio::test]
async fn test_claim_evidence_unhashable_omitted_entry_doesnt_stop_recovery() {
    // A kept claim entry whose signature doesn't decode is left out and counted; the upload
    // of the rest still goes, with and without an inventory kept.
    for retain in [false, true] {
        let store = Arc::new(MemoryStore::new());
        let (w, router, mut app) = joined_with_entry(&store, Some("phone"), "phone").await;
        if retain {
            app.retain_loss_uploads().await.unwrap();
        }
        app.receive(None).await.unwrap();
        let entries = app.reader().scan_raw("clent/").await.unwrap();
        assert_eq!(entries.len(), 1);
        let (key, bytes) = entries.into_iter().next().unwrap();
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["d"]["op"]["sig"] = Value::String("AAAA".into());
        let mut tx = app.tx().unwrap();
        tx.put_raw(&format!("clent/{key}"), serde_json::to_vec(&value).unwrap())
            .unwrap();
        app.commit(tx).await.unwrap();
        assert_eq!(
            app.shared_evidence().await.unwrap().claim_entries_left_out,
            1
        );

        let app = follow_loss_at_next(app, &w, &router, &store).await;
        let info = app.recovery_info().await.unwrap().unwrap();
        assert_eq!(info.claim_entries_left_out, 1, "retain={retain}");
        if retain {
            let seen = app.loss_uploads(2).await.unwrap();
            assert_eq!(seen.len(), 1);
            let (input, details) = app.loss_upload_inputs(&seen[0]).await.unwrap();
            assert!(input.claims.is_empty());
            assert_eq!(details.omitted.len(), 1);
        }
    }
}

#[tokio::test]
async fn test_record_evidence_proof_stays_out_of_its_operation() {
    // The host keeps the app's record write without its proof; the shared record store
    // holds it with the proof. The proof goes once, in the upload's proofs.
    let store = Arc::new(MemoryStore::new());
    let lost =
        super::moves::lost_world_with(Arc::clone(&store) as Arc<dyn StateStore>, &[], true, false)
            .await;
    let mut app = super::moves::load_loss(&lost, Arc::clone(&store) as Arc<dyn StateStore>)
        .await
        .unwrap();
    app.retain_loss_uploads().await.unwrap();
    let held = app
        .shared_evidence()
        .await
        .unwrap()
        .ops
        .into_iter()
        .find(|op| {
            SignedOp::peek(&op.op).is_ok_and(|op| matches!(op.body().kind, OpKind::RecordPut(_)))
        })
        .unwrap();
    let proof = held.proof.clone().unwrap();
    app.keep_evidence(vec![Evidence::Op {
        op: held.op,
        cert: held.cert,
        proof: None,
    }])
    .await
    .unwrap();
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
    let seen = app.loss_uploads(2).await.unwrap();
    assert_eq!(seen.len(), 1);
    let (input, _) = app.loss_upload_inputs(&seen[0]).await.unwrap();
    assert_eq!(input.records.len(), 1);
    assert_eq!(input.records[0].proof, None);
    assert!(input.proofs.contains(&proof));
}
