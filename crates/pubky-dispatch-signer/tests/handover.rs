//! The signer hand-over against the scripted Dispatch (Dispatch spec 12.8; Dispatch wire 3.12,
//! 7.4.17): the old signer seals and stores it, signs nothing routine meanwhile, and deletes
//! its key only on the Dispatch's proof that another install holds the identity; the new signer
//! checks it, delivers its first version, and takes the secret into its vault only once that
//! has won; and the abort, which beats it when it comes first. Answers that decide nothing
//! delete nothing, on either side.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pubky_dispatch_client::store::{KeyValue, MemoryStore, StateStore, StoreHandle, WriteBatch};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault as DispatchFault};
use pubky_dispatch_client::transport::MockTransport;
use pubky_dispatch_client::{ClientError, StoreError, TransportError};
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, HandoverKey, IdentityKey};
use pubky_dispatch_core::records::{
    AppCert, AppRequestStep, IDENTITY_PATH, IdentityDoc, SIGNER_BACKUP_PATH,
};
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    AbortOutcome, AddOutcome, Alert, CertChange, IdentityKeyring, IdentitySecret, KeyError,
    KeyRecoveryConfirmed, ReceivingApp, RecordsDiscarded, RecordsFault, Refusal, SecretVault,
    Signer, SignerEnv, SignerError, SignerStatus, UserAction, UserConfirmed, VaultError,
    new_handover_key,
};
use serde_json::json;

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

/// Approve `app` and have it join, returning its certificate.
async fn approved(world: &World, signer: &mut Signer, app: &App) -> AppCert {
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    world.join(app, &approved)
}

/// An enrolled old signer, with its store, and the app it hands over to, approved and joined.
struct Setup {
    old: Signer,
    old_store: Arc<MemoryStore>,
    target: ReceivingApp,
    handed: IdentityDoc,
}

async fn setup(world: &World) -> Setup {
    let (mut old, old_store) = world.enrolled().await;
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    let cert = approved(world, &mut old, &app).await;
    let handed = old.identity_doc().unwrap().unwrap();
    let target = ReceivingApp {
        keys: app.keys,
        cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    Setup {
        old,
        old_store,
        target,
        handed,
    }
}

impl Setup {
    fn app_id(&self) -> [u8; 16] {
        self.target.cert.app_id()
    }

    /// The old signer hands over as the target's request asks.
    async fn hand_over(&mut self) -> Result<(), SignerError> {
        let request = asks(&self.target.keys);
        self.old.hand_over_to(&request, confirmed()).await
    }
}

/// The new signer of `target` receives the hand-over, with the one-time key it asked with.
async fn receive(
    env: SignerEnv,
    target: &ReceivingApp,
    vault: Arc<dyn SecretVault>,
) -> Result<Signer, SignerError> {
    Signer::receive_hand_over(env, target, one_time_vault(), vault).await
}

/// The new signer resumes its take-over with the same one-time key.
async fn resume_receiving(
    env: SignerEnv,
    identity: [u8; 32],
    vault: Arc<dyn SecretVault>,
) -> Result<Signer, SignerError> {
    Signer::resume_take_over(env, identity, one_time_vault(), vault).await
}

/// An empty vault for the new signer's install.
fn empty_vault() -> Arc<Vault> {
    Arc::new(Vault(Mutex::new(None)))
}

/// Whether `store` holds signer records for the identity.
async fn holds_records(store: &Arc<MemoryStore>) -> bool {
    let handle = StoreHandle::inline(store.clone());
    let ns = signer_namespace(&IdentityKey::from_secret(SECRET).public());
    handle.get(&ns, b"state").await.unwrap().is_some()
}

fn vault_holds(vault: &Vault) -> bool {
    vault.0.lock().unwrap().is_some()
}

/// The `current` of a `409 stale_identity` carrying a copy of `doc` at its version plus `ahead`,
/// naming `install`, whose signature doesn't verify: another document's.
fn forged(world: &World, doc: &IdentityDoc, ahead: u64, install: [u8; 16]) -> serde_json::Value {
    let mut body = doc.body().clone();
    body.version += ahead;
    body.signer = install;
    let mut signed = IdentityDoc::sign(&world.key, body)
        .unwrap()
        .signed()
        .clone();
    signed.sig.clone_from(&doc.signed().sig);
    json!({ "version": doc.version() + ahead, "generation": doc.generation(), "identity": signed })
}

/// How many `PUT` requests went to a path ending with `suffix`.
fn puts(world: &World, suffix: &str) -> usize {
    world
        .transport
        .requests()
        .iter()
        .filter(|r| r.method == "PUT" && r.path_and_query.ends_with(suffix))
        .count()
}

/// The `current` of a `409 stale_identity` carrying `doc`.
fn current(doc: &IdentityDoc) -> serde_json::Value {
    json!({ "version": doc.version(), "generation": doc.generation(), "identity": doc.signed() })
}

#[tokio::test]
async fn test_hand_over_takes_effect_and_the_old_signer_deletes_its_key() {
    let world = World::new();
    let Setup {
        mut old,
        old_store,
        target,
        handed,
    } = setup(&world).await;
    let app_id = target.cert.app_id();
    old.hand_over_to(&asks(&target.keys), confirmed())
        .await
        .unwrap();
    assert_eq!(old.status(), SignerStatus::HandingOver { to_app: app_id });
    assert_eq!(world.dispatch.stored_handover(), Some(app_id));
    // Nothing routine is signed while handing over.
    assert_eq!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Refused(Refusal::HandingOver { to_app: app_id })
    );

    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let mut new = receive(world.env(store.clone()), &target, vault.clone())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert_eq!(*vault.0.lock().unwrap(), Some(SECRET));
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), handed.version() + 1);
    assert_eq!(first.body().signer, new.install_id());
    assert_eq!(first.body().apps, handed.body().apps);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        first.signed()
    );
    // Its backup is written once the delivery won, then the version published.
    assert_eq!(world.backup().identity_doc().signed(), first.signed());
    assert_eq!(world.published().unwrap().signed(), first.signed());
    assert_eq!(world.dispatch.stored_handover(), None);

    // The old signer finds the Dispatch's copy and deletes the key, then its records.
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::HandedOver {
            install: new.install_id()
        }
    );
    assert!(!vault_holds(&world.vault));
    assert!(!holds_records(&old_store).await);
    assert!(matches!(
        old.resume().await.unwrap_err(),
        SignerError::HandedOver { .. }
    ));

    // The new signer signs on.
    new.set_record_max_age(Some(60)).await.unwrap();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_hand_over_abort_wins_and_signing_goes_on() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let outcome = s.old.abort_hand_over(confirmed()).await.unwrap();
    let version = s.handed.version() + 2;
    assert_eq!(outcome, AbortOutcome::Aborted { version });
    assert_eq!(s.old.status(), SignerStatus::Signing);
    let abort = world.dispatch.identity_doc().unwrap();
    assert_eq!(abort.version(), version);
    assert_eq!(abort.body().apps, s.handed.body().apps);
    assert_eq!(world.backup().identity_doc().signed(), abort.signed());
    assert_eq!(world.published().unwrap().signed(), abort.signed());
    // The Dispatch dropped the hand-over with the abort: the new signer finds none.
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    assert!(!holds_records(&store).await);
    assert!(!vault_holds(&vault));
    s.old.set_record_max_age(Some(60)).await.unwrap();
    assert!(vault_holds(&world.vault));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_hand_over_renewal_on_expiry_waits_for_the_new_signer() {
    // The target's certificate is past half its lifetime. While handing over, the old
    // signer's run renews nothing; the new signer renews it at its first run after the
    // take-over (Dispatch spec 3.2; Dispatch wire 3.12).
    let world = World::new();
    let mut s = setup(&world).await;
    let app_id = s.app_id();
    world.clock.advance_ms(200 * 86_400_000);
    s.hand_over().await.unwrap();
    let sent = world.sent_docs().len();
    s.old.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), sent, "nothing signed");
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .body()
            .renewed
            .is_empty()
    );
    assert_eq!(
        s.old.renew_expiring().await.unwrap_err(),
        SignerError::Refused(Refusal::HandingOver { to_app: app_id })
    );

    let store = Arc::new(MemoryStore::new());
    let mut new = receive(world.env(store), &s.target, empty_vault())
        .await
        .unwrap();
    let first = new.identity_doc().unwrap().unwrap();
    assert!(first.body().renewed.is_empty());
    new.run_due().await.unwrap();
    let renewing = new.identity_doc().unwrap().unwrap();
    assert_eq!(renewing.version(), first.version() + 1);
    assert_eq!(renewing.body().renewed.len(), 1);
    assert_eq!(renewing.body().renewed[0].app_id, app_id);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_hand_over_to_another_app_after_an_abort_won() {
    // The first target's delivery never reached the Dispatch before the abort won. The old
    // signer then hands the abort's version over to a second app, which takes over at the
    // version after it; the first target's delivery, sent again, loses to that, and the old
    // signer deletes its key on the second app's proof (Dispatch wire 3.12).
    let world = World::new();
    let mut s = setup(&world).await;
    let second = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    let second_cert = approved(&world, &mut s.old, &second).await;
    let handed = s.old.identity_doc().unwrap().unwrap();
    s.hand_over().await.unwrap();
    let first_store = Arc::new(MemoryStore::new());
    let first_vault = empty_vault();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    receive(
        world.env(first_store.clone()),
        &s.target,
        first_vault.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        holds_records(&first_store).await,
        "the first take-over is kept"
    );
    let version = handed.version() + 2;
    assert_eq!(
        s.old.abort_hand_over(confirmed()).await.unwrap(),
        AbortOutcome::Aborted { version }
    );
    let abort = world.dispatch.identity_doc().unwrap();

    // The Dispatch dropped the first hand-over with the abort's delivery; the second holds
    // the abort, for the second app.
    let second_id = second_cert.app_id();
    s.old
        .hand_over_to(&asks(&second.keys), confirmed())
        .await
        .unwrap();
    assert_eq!(world.dispatch.stored_handover(), Some(second_id));
    let second_target = ReceivingApp {
        keys: second.keys,
        cert: second_cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    let second_store = Arc::new(MemoryStore::new());
    let second_vault = empty_vault();
    let mut new = receive(
        world.env(second_store.clone()),
        &second_target,
        second_vault.clone(),
    )
    .await
    .unwrap();
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), version + 1);
    assert_eq!(first.body().signer, new.install_id());
    assert_eq!(first.body().apps, abort.body().apps);
    assert!(vault_holds(&second_vault));
    assert_eq!(
        s.old.resume().await.unwrap_err(),
        SignerError::HandedOver {
            install: new.install_id()
        }
    );
    assert!(!vault_holds(&world.vault));
    assert!(!holds_records(&s.old_store).await);

    // The first target's delivery, at the version after the one first handed over, loses.
    let identity = world.key.public();
    assert_eq!(
        resume_receiving(
            world.env(first_store.clone()),
            identity,
            first_vault.clone()
        )
        .await
        .unwrap_err(),
        SignerError::Refused(Refusal::TakeOverCancelled)
    );
    assert!(!holds_records(&first_store).await);
    assert!(!vault_holds(&first_vault));

    // The new signer manages the identity from the records it took: it revokes the first
    // target, whose keys rotate away.
    let revoked = new
        .revoke(s.app_id(), None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(revoked.listed_cert(&s.app_id()).is_none());
    assert_eq!(revoked.data_epoch(), first.data_epoch() + 1);
    assert_eq!(revoked.body().signer, new.install_id());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_hand_over_target_is_judged_on_the_dispatchs_time() {
    // The device clock runs past the target's certificate's expiry, the Dispatch's time
    // doesn't: the target is served, and the hand-over goes ahead (Dispatch wire 3.12).
    let world = World::new();
    let s = setup(&world).await;
    drop(s.old);
    let mut env = world.env(s.old_store.clone());
    env.clock = Arc::new(pubky_dispatch_client::clock::TestClock::new(
        START_MS + 800 * 86_400_000,
    ));
    let mut old = Signer::open(env, world.keyring()).await.unwrap();
    let app_id = s.target.cert.app_id();
    old.hand_over_to(&asks(&s.target.keys), confirmed())
        .await
        .unwrap();
    assert_eq!(world.dispatch.stored_handover(), Some(app_id));
}

#[tokio::test]
async fn test_hand_over_target_expired_by_the_dispatchs_time_is_refused() {
    // Just past the target's expiry by the Dispatch's time, with the device clock a few
    // minutes behind, within the tolerance: the Dispatch doesn't serve it, so nothing is
    // handed over (Dispatch wire 3.12).
    let world = World::new();
    let s = setup(&world).await;
    drop(s.old);
    let expiry = START_MS + 365 * 86_400_000;
    world.clock.set_ms(expiry + 60_000);
    let mut env = world.env(s.old_store.clone());
    env.clock = Arc::new(pubky_dispatch_client::clock::TestClock::new(
        expiry - 120_000,
    ));
    let mut old = Signer::open(env, world.keyring()).await.unwrap();
    assert_eq!(
        old.hand_over_to(&asks(&s.target.keys), confirmed())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::TargetNotCurrent)
    );
    assert_eq!(world.dispatch.stored_handover(), None);
}

#[tokio::test]
async fn test_take_over_keeps_the_client_ids() {
    // The hand-over carries the client ID each listed app was approved with, and the new
    // signer's own backup carries them on (Dispatch wire 3.12, 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    let other = other.as_client("tasks.example", [10; 32]);
    world.approve(&mut s.old, &other).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let new = receive(world.env(store), &s.target, empty_vault())
        .await
        .unwrap();
    let apps = new.apps().unwrap();
    let shown: Vec<Option<&str>> = apps.iter().map(|app| app.client_id.as_deref()).collect();
    assert_eq!(shown, [Some("app.example"), Some("tasks.example")]);
    let mut backed_up: Vec<String> = world
        .backup()
        .clients()
        .iter()
        .map(|client| client.client_id.clone())
        .collect();
    backed_up.sort_unstable();
    assert_eq!(backed_up, ["app.example", "tasks.example"]);
}

#[tokio::test]
async fn test_take_over_lost_to_an_abort_deletes_what_was_received() {
    // The new signer signed its first delivery, but couldn't send it; the abort won first. Its
    // retry is answered with the abort, a verified copy past it: the take-over is cancelled.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    assert!(holds_records(&store).await, "the take-over is kept");
    assert!(!vault_holds(&vault));
    let AbortOutcome::Aborted { .. } = s.old.abort_hand_over(confirmed()).await.unwrap() else {
        panic!("the abort wins");
    };
    let identity = world.key.public();
    let lost = resume_receiving(world.env(store.clone()), identity, vault.clone())
        .await
        .unwrap_err();
    assert_eq!(lost, SignerError::Refused(Refusal::TakeOverCancelled));
    assert!(!holds_records(&store).await);
    assert!(!vault_holds(&vault));
    // Nothing is left to resume.
    assert_eq!(
        resume_receiving(world.env(store), identity, vault)
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::NotSetUp)
    );
    // The old signer still holds the identity.
    assert!(vault_holds(&world.vault));
    s.old.set_record_max_age(Some(60)).await.unwrap();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_over_lost_answer_then_retry_wins() {
    // The Dispatch took the first delivery and the answer was lost. The retry, the same bytes,
    // wins: by a 2xx, and by a 409 whose copy is the delivery itself.
    for as_409 in [false, true] {
        let world = World::new();
        let mut s = setup(&world).await;
        s.hand_over().await.unwrap();
        let store = Arc::new(MemoryStore::new());
        let vault = empty_vault();
        let requests = world.transport.requests().len();
        world.dispatch.fail_next(DispatchFault::LoseAnswer {
            path: "/identity".into(),
        });
        receive(world.env(store.clone()), &s.target, vault.clone())
            .await
            .unwrap_err();
        assert!(
            !vault_holds(&vault),
            "not before the delivery is known to have won"
        );
        let own = world.dispatch.identity_doc().unwrap();
        assert_eq!(own.version(), s.handed.version() + 1);
        if as_409 {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/identity".into(),
                code: ErrorCode::StaleIdentity,
                current: current(&own),
            });
        }
        let new = resume_receiving(world.env(store.clone()), world.key.public(), vault.clone())
            .await
            .unwrap();
        assert_eq!(new.status(), SignerStatus::Signing, "as 409: {as_409}");
        assert!(vault_holds(&vault));
        assert_eq!(new.identity_doc().unwrap().unwrap().signed(), own.signed());
        world.assert_request_attempts(requests, "PUT", "/identity", 2);
        assert_eq!(world.backup().identity_doc().signed(), own.signed());
        assert!(matches!(
            s.old.resume().await.unwrap_err(),
            SignerError::HandedOver { .. }
        ));
        assert!(!vault_holds(&world.vault));
    }
}

#[tokio::test]
async fn test_take_over_ambiguous_answers_delete_nothing() {
    // A refusal of the caller, a rate limit, a service that can't answer for now, and a 409
    // whose copy is missing, older or forged decide nothing: the take-over is kept, and the
    // delivery sent again wins.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let forged = forged(&world, &s.handed, 5, [7; 16]);
    let faults = [
        (ErrorCode::BadSignature, json!(null)),
        (ErrorCode::RateLimited, json!(null)),
        (ErrorCode::Unavailable, json!(null)),
        (ErrorCode::StaleIdentity, json!(null)),
        (ErrorCode::StaleIdentity, current(&s.handed)),
        (ErrorCode::StaleIdentity, forged),
    ];
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let identity = world.key.public();
    let requests = world.transport.requests().len();
    let attempts = faults.len() + 1;
    for (i, (code, current)) in faults.into_iter().enumerate() {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/identity".into(),
            code,
            current,
        });
        let result = if i == 0 {
            receive(world.env(store.clone()), &s.target, vault.clone()).await
        } else {
            resume_receiving(world.env(store.clone()), identity, vault.clone()).await
        };
        assert!(result.is_err(), "fault {i}");
        assert!(holds_records(&store).await, "fault {i}: kept");
        assert!(!vault_holds(&vault), "fault {i}");
    }
    let new = resume_receiving(world.env(store), identity, vault.clone())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert!(vault_holds(&vault));
    // Every send was the same bytes.
    world.assert_request_attempts(requests, "PUT", "/identity", attempts);
}

#[tokio::test]
async fn test_old_signer_ambiguous_answers_and_forged_copies_delete_nothing() {
    // While handing over: a refused or failing `GET /apps`, and an abort answered with no copy
    // or a forged "newer" one, delete nothing.
    let world = World::new();
    let mut s = setup(&world).await;
    let app_id = s.app_id();
    s.hand_over().await.unwrap();
    for code in [
        ErrorCode::BadSignature,
        ErrorCode::RateLimited,
        ErrorCode::Unavailable,
    ] {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/apps".into(),
            code,
            current: json!(null),
        });
        s.old.resume().await.unwrap_err();
        assert!(vault_holds(&world.vault));
        assert!(holds_records(&s.old_store).await);
    }
    let forged = forged(&world, &s.handed, 1, [7; 16]);
    let requests = world.transport.requests().len();
    for (code, current) in [
        (ErrorCode::BadSignature, json!(null)),
        (ErrorCode::StaleIdentity, forged.clone()),
    ] {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/identity".into(),
            code,
            current,
        });
        s.old.abort_hand_over(confirmed()).await.unwrap_err();
        assert!(vault_holds(&world.vault));
        assert!(holds_records(&s.old_store).await);
        assert_eq!(s.old.status(), SignerStatus::HandingOver { to_app: app_id });
    }
    // The abort, signed again, is the same bytes, and wins.
    let outcome = s.old.abort_hand_over(confirmed()).await.unwrap();
    assert!(matches!(outcome, AbortOutcome::Aborted { .. }));
    world.assert_request_attempts(requests, "PUT", "/identity", 3);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_old_signer_deletes_only_with_the_new_signers_backup() {
    // Another install's newer version at the Dispatch, alone or published on the Homeserver,
    // isn't the proof: the old install keeps the key and signs nothing. Only that install's
    // backup, which a holder of the key writes, is.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let next = world.other_install_version(&s.handed, [7; 16]);
    world.dispatch.deliver_identity(&next).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(next.signed()).unwrap());
    assert_eq!(
        s.old.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven { install: [7; 16] })
    );
    assert!(vault_holds(&world.vault));
    assert!(holds_records(&s.old_store).await);
    assert!(
        s.old
            .alerts()
            .contains(&Alert::ManagedByOtherInstall { install: [7; 16] })
    );
    // It signs nothing meanwhile, an abort included: the Dispatch is past the version handed
    // over.
    let sent = world.sent_docs().len();
    s.old.abort_hand_over(confirmed()).await.unwrap_err();
    assert_eq!(world.sent_docs().len(), sent);
    assert!(vault_holds(&world.vault));
}

#[tokio::test]
async fn test_old_signer_finds_the_proof_at_a_later_version() {
    // The new signer took over and signed on before the old install looked: any newer
    // version with its backup is the proof.
    let world = World::new();
    let mut s = setup(&world).await;
    let app_id = s.app_id();
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let mut new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    let accepted = new.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(accepted.version(), s.handed.version() + 2);
    assert_eq!(world.backup().identity_doc().signed(), accepted.signed());
    drop(new);
    drop(s.old);

    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    let mut new = Signer::open(world.env(store), IdentityKeyring::open(vault).unwrap())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert_eq!(accepted.body().signer, new.install_id());
    assert_eq!(old.status(), SignerStatus::HandingOver { to_app: app_id });
    let handed_over = SignerError::HandedOver {
        install: new.install_id(),
    };
    assert_eq!(
        old.set_record_max_age(Some(90)).await.unwrap_err(),
        handed_over
    );
    assert_eq!(old.resume().await.unwrap_err(), handed_over);
    assert!(!vault_holds(&world.vault));
    assert!(!holds_records(&s.old_store).await);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        accepted.signed()
    );
    let next = new.set_record_max_age(Some(90)).await.unwrap();
    assert_eq!(next.version(), accepted.version() + 1);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        next.signed()
    );
}

#[tokio::test]
async fn test_hand_over_run_due_signs_nothing_routine() {
    let world = World::new();
    let mut s = setup(&world).await;
    let app_id = s.app_id();
    s.hand_over().await.unwrap();
    let sent = world.sent_docs().len();
    s.old.run_due().await.unwrap();
    world.clock.advance_ms(400 * 86_400_000);
    s.old.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(s.old.status(), SignerStatus::HandingOver { to_app: app_id });
}

#[tokio::test]
async fn test_hand_over_target_must_be_listed_and_current() {
    let world = World::new();
    let mut s = setup(&world).await;
    assert_eq!(
        s.old
            .hand_over_to(&asks(&AppKeys::from_secrets([5; 32], [6; 32])), confirmed())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::NotListed)
    );
    world.dispatch.revoke(s.app_id()).unwrap();
    let refused = s.hand_over().await.unwrap_err();
    assert_eq!(refused, SignerError::Refused(Refusal::TargetNotCurrent));
    assert_eq!(world.dispatch.stored_handover(), None);
    assert_ne!(
        s.old.status(),
        SignerStatus::HandingOver { to_app: s.app_id() }
    );
}

#[tokio::test]
async fn test_hand_over_and_revocation_wait_for_each_other() {
    // A revocation owed holds a hand-over back, and a hand-over holds a revocation back: the
    // hand-over carries the records as sealed, not a revocation in progress.
    let world = World::new();
    let mut s = setup(&world).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    approved(&world, &mut s.old, &other).await;
    let other_id = other.keys.app_id_bytes();
    s.hand_over().await.unwrap();
    assert_eq!(
        s.old.revoke(other_id, None, confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::HandingOver { to_app: s.app_id() })
    );
    s.old.abort_hand_over(confirmed()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/revoke".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    s.old.revoke(other_id, None, confirmed()).await.unwrap_err();
    assert_eq!(
        s.hand_over().await.unwrap_err(),
        SignerError::Refused(Refusal::RevocationOwed)
    );
}

#[tokio::test]
async fn test_hand_over_store_is_sent_again_after_a_lost_answer() {
    let world = World::new();
    let mut s = setup(&world).await;
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/handover".into(),
    });
    s.hand_over().await.unwrap_err();
    assert_eq!(
        s.old.status(),
        SignerStatus::HandingOver { to_app: s.app_id() }
    );
    s.old.resume().await.unwrap();
    world.assert_request_attempts(0, "PUT", "/handover", 2);
    assert_eq!(world.dispatch.stored_handover(), Some(s.app_id()));
}

#[tokio::test]
async fn test_hand_over_definite_refusal_is_kept_until_aborted() {
    // A refusal for good isn't sent again; an earlier send may be stored, so the hand-over
    // stays, with an alert, until the user aborts it.
    let world = World::new();
    let mut s = setup(&world).await;
    let app_id = s.app_id();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/handover".into(),
        code: ErrorCode::BadRequest,
        current: json!(null),
    });
    s.hand_over().await.unwrap_err();
    assert!(
        s.old
            .alerts()
            .contains(&Alert::HandOverRefused { to_app: app_id })
    );
    let sends = puts(&world, "/handover");
    s.old.resume().await.unwrap();
    assert_eq!(puts(&world, "/handover"), sends);
    assert_eq!(s.old.status(), SignerStatus::HandingOver { to_app: app_id });
    let outcome = s.old.abort_hand_over(confirmed()).await.unwrap();
    assert!(matches!(outcome, AbortOutcome::Aborted { .. }));
}

#[tokio::test]
async fn test_take_over_check_3_refuses_a_newer_homeserver_copy() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let newer = world.other_install_version(&s.handed, [7; 16]);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(newer.signed()).unwrap());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let sends = puts(&world, "/identity");
    assert_eq!(
        receive(world.env(store.clone()), &s.target, vault.clone())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::StaleHandOver)
    );
    assert!(!holds_records(&store).await);
    assert!(!vault_holds(&vault));
    assert_eq!(puts(&world, "/identity"), sends, "nothing sent");
}

#[tokio::test]
async fn test_take_over_check_3_refuses_a_dispatch_without_the_version_handed_over() {
    // A Dispatch that holds no copy went back: a delivery built on the version handed over would
    // be refused, so nothing is sent and nothing received is kept.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    world.dispatch.lose_identity();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let sends = puts(&world, "/identity");
    assert_eq!(
        receive(world.env(store.clone()), &s.target, vault.clone())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::StaleHandOver)
    );
    assert!(!holds_records(&store).await);
    assert!(!vault_holds(&vault));
    assert_eq!(puts(&world, "/identity"), sends, "nothing sent");
}

/// A vault whose writes fail while `failing` is set, and whose deletions fail while
/// `failing_delete` is.
struct Flaky {
    inner: Vault,
    failing: Mutex<bool>,
    failing_delete: Mutex<bool>,
}

impl SecretVault for Flaky {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        self.inner.load()
    }
    fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        if *self.failing.lock().unwrap() {
            return Err(VaultError("locked".into()));
        }
        self.inner.add(secret)
    }
    fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError> {
        if *self.failing_delete.lock().unwrap() {
            return Err(VaultError("locked".into()));
        }
        self.inner.delete(expected)
    }
}

/// A store whose commits fail once `left` more have gone through.
struct Failing {
    inner: Arc<MemoryStore>,
    left: Mutex<Option<usize>>,
}

impl StateStore for Failing {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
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
        let mut left = self.left.lock().unwrap();
        match left.as_mut() {
            Some(0) => return Err(StoreError::Unavailable),
            Some(n) => *n -= 1,
            None => {}
        }
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: pubky_dispatch_client::store::StoreOwner,
    ) -> Result<
        pubky_dispatch_client::store::AcquireOutcome,
        pubky_dispatch_client::store::StoreError,
    > {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: pubky_dispatch_client::store::StoreOwner,
        batch: pubky_dispatch_client::store::WriteBatch,
    ) -> Result<pubky_dispatch_client::store::CommitOutcome, pubky_dispatch_client::store::StoreError>
    {
        let mut left = self.left.lock().unwrap();
        match left.as_mut() {
            Some(0) => return Err(StoreError::Unavailable),
            Some(n) => *n -= 1,
            None => {}
        }
        self.inner.commit_if(ns, owner, batch)
    }
}

#[tokio::test]
async fn test_take_over_vault_failure_keeps_the_flow_and_sends_nothing_again() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = Arc::new(Flaky {
        inner: Vault(Mutex::new(None)),
        failing: Mutex::new(true),
        failing_delete: Mutex::new(false),
    });
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    assert!(holds_records(&store).await);
    assert!(new_alert_kept(&store).await);
    let sends = puts(&world, "/identity");
    *vault.failing.lock().unwrap() = false;
    let new = resume_receiving(world.env(store), world.key.public(), vault.clone())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert!(!new.alerts().contains(&Alert::KeyNotInstalled));
    assert_eq!(*vault.inner.0.lock().unwrap(), Some(SECRET));
    // The delivery wasn't sent again.
    assert_eq!(puts(&world, "/identity"), sends);
}

/// Whether the records in `store` hold [`Alert::KeyNotInstalled`].
async fn new_alert_kept(store: &Arc<MemoryStore>) -> bool {
    let handle = StoreHandle::inline(store.clone());
    let ns = signer_namespace(&IdentityKey::from_secret(SECRET).public());
    let bytes = handle.get(&ns, b"state").await.unwrap().unwrap();
    String::from_utf8_lossy(&bytes).contains("KeyNotInstalled")
}

#[tokio::test]
async fn test_hand_over_refuses_a_restore_meanwhile() {
    // A restore would sign the version after the one handed over, racing the new signer at
    // its own version.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    assert_eq!(
        s.old.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::HandingOver { to_app: s.app_id() })
    );
    assert_eq!(
        s.old.status(),
        SignerStatus::HandingOver { to_app: s.app_id() }
    );
}

#[tokio::test]
async fn test_dispatch_showing_each_side_the_other_leaves_the_old_key() {
    // The abort is signed while the Dispatch holds the version handed over, and not sent. The
    // Dispatch then takes the new signer's version and withholds the answer, answers the abort
    // with it, and answers the new signer's retry with the abort, which it never took. The
    // new signer gives up; the old signer keeps the key, since the new signer never
    // published.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    s.old.abort_hand_over(confirmed()).await.unwrap_err();
    let abort = world.sent_docs().into_iter().last().unwrap();
    assert_eq!(abort.version(), s.handed.version() + 2);
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    let new_version = world.dispatch.identity_doc().unwrap();
    assert_eq!(
        s.old.abort_hand_over(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven {
            install: new_version.body().signer
        })
    );
    assert!(vault_holds(&world.vault));
    assert!(holds_records(&s.old_store).await);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::StaleIdentity,
        current: current(&abort),
    });
    let lost = resume_receiving(world.env(store.clone()), world.key.public(), vault.clone())
        .await
        .unwrap_err();
    assert_eq!(lost, SignerError::Refused(Refusal::TakeOverCancelled));
    assert!(!vault_holds(&vault));
    // The old install still holds the key, and still deletes nothing.
    assert!(s.old.resume().await.is_err());
    assert!(vault_holds(&world.vault));
    assert!(holds_records(&s.old_store).await);
}

#[tokio::test]
async fn test_abort_after_the_new_signer_moved_on_signs_nothing() {
    // The old install was away while the new signer took over and signed a version after its
    // first: no abort is signed, and the new signer's backup proves the hand-over.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut new = receive(world.env(store), &s.target, empty_vault())
        .await
        .unwrap();
    new.set_record_max_age(Some(60)).await.unwrap();
    let sent = world.sent_docs().len();
    assert_eq!(
        s.old.abort_hand_over(confirmed()).await.unwrap(),
        AbortOutcome::SucceededBy {
            install: new.install_id()
        }
    );
    assert_eq!(world.sent_docs().len(), sent, "no abort signed");
    assert!(!vault_holds(&world.vault));
    world.assert_no_version_sent_twice();
}
#[tokio::test]
async fn test_hand_over_deletion_finishes_after_a_failure() {
    // The key's deletion fails: the records are marked, and the next open deletes both.
    let world = World::new();
    let vault = Arc::new(Flaky {
        inner: Vault(Mutex::new(Some(SECRET))),
        failing: Mutex::new(false),
        failing_delete: Mutex::new(true),
    });
    let (mut old, old_store) = {
        let store = Arc::new(MemoryStore::new());
        let keyring = IdentityKeyring::open(vault.clone()).unwrap();
        let mut signer = Signer::create(world.env(store.clone()), keyring, DISPATCH_ORIGIN)
            .await
            .unwrap();
        signer.resume().await.unwrap();
        (signer, store)
    };
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    let cert = approved(&world, &mut old, &app).await;
    let target = ReceivingApp {
        keys: app.keys,
        cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    old.hand_over_to(&asks(&target.keys), confirmed())
        .await
        .unwrap();
    let new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &target,
        empty_vault(),
    )
    .await
    .unwrap();
    assert!(matches!(
        old.resume().await.unwrap_err(),
        SignerError::Key(KeyError::Vault(_))
    ));
    assert!(vault.inner.0.lock().unwrap().is_some());
    drop(old);
    *vault.failing_delete.lock().unwrap() = false;
    let keyring = IdentityKeyring::open(vault.clone()).unwrap();
    assert_eq!(
        Signer::open(world.env(old_store.clone()), keyring)
            .await
            .unwrap_err(),
        SignerError::HandedOver {
            install: new.install_id()
        }
    );
    assert!(vault.inner.0.lock().unwrap().is_none());
    assert!(!holds_records(&old_store).await);

    // The key comes back from elsewhere. The marked records allow a restore from backup.
    let world = World::new();
    let (old, store, _) = interrupted_record_deletion(&world).await;
    *world.vault.0.lock().unwrap() = Some(SECRET);
    drop(old);
    let restored = Signer::restore_new(world.env(store), world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(restored.status(), SignerStatus::Signing);
}

/// The old signer after it deleted its key and the store refused to delete its records.
async fn interrupted_record_deletion(world: &World) -> (Signer, Arc<MemoryStore>, [u8; 16]) {
    let mut s = setup(world).await;
    s.hand_over().await.unwrap();
    let new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    drop(s.old);
    let failing = Arc::new(Failing {
        inner: s.old_store.clone(),
        left: Mutex::new(Some(1)),
    });
    let mut old = Signer::open(world.env(failing.clone()), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::Store(StoreError::Unavailable)
    );
    assert!(!vault_holds(&world.vault));
    assert!(holds_records(&s.old_store).await);
    *failing.left.lock().unwrap() = None;
    (old, s.old_store, new.install_id())
}

#[tokio::test]
async fn test_hand_over_cleanup_retry_keeps_the_next_identity() {
    let world = World::new();
    let (mut old, store, install) = interrupted_record_deletion(&world).await;

    let next = IdentityKeyring::create(world.vault.clone()).unwrap();
    let identity = next.public_key();
    let ns = signer_namespace(&identity);
    let _next = Signer::create(world.env(store.clone()), next, DISPATCH_ORIGIN)
        .await
        .unwrap();
    let records = store.scan(&ns, b"", None, 10).unwrap();
    assert!(!records.is_empty());

    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::HandedOver { install }
    );
    assert!(!holds_records(&store).await);
    assert_eq!(world.keyring().public_key(), identity);
    assert_eq!(store.scan(&ns, b"", None, 10).unwrap(), records);
}

#[tokio::test]
async fn test_hand_over_cleanup_retry_with_an_empty_vault() {
    let world = World::new();
    let (mut old, store, install) = interrupted_record_deletion(&world).await;
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::HandedOver { install }
    );
    assert!(!holds_records(&store).await);
    assert!(!vault_holds(&world.vault));
}

#[tokio::test]
async fn test_hand_over_decided_before_a_failed_publication() {
    // The take-over has won and its backup write fails: the take-over stands, the key is in
    // the vault, and the version isn't published until the backup is written (Dispatch wire
    // 3.12). The abort that won, likewise, stands when its publication fails.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    let mut new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    assert!(vault_holds(&vault));
    assert!(new.alerts().contains(&Alert::BackupNotWritten));
    let first = new.identity_doc().unwrap().unwrap();
    assert_ne!(
        world.published().map(|doc| doc.signed().clone()),
        Some(first.signed().clone()),
        "not published before its backup"
    );
    *world.homeserver.failing_puts.lock().unwrap() = false;
    new.resume().await.unwrap();
    assert_eq!(world.backup().identity_doc().signed(), first.signed());
    assert_eq!(world.published().unwrap().signed(), first.signed());

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    let outcome = s.old.abort_hand_over(confirmed()).await.unwrap();
    assert_eq!(
        outcome,
        AbortOutcome::Aborted {
            version: s.handed.version() + 2
        }
    );
    *world.homeserver.failing_puts.lock().unwrap() = false;
    s.old.resume().await.unwrap();
    assert_eq!(world.published().unwrap().version(), s.handed.version() + 2);
}
#[tokio::test]
async fn test_hand_over_refused_while_a_closing_is_owed() {
    // A reduction stays owed while the signer cannot verify its account read.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    let reduce = CertChange {
        scopes: Some(vec!["notes".to_owned()]),
        expires_at: None,
    };
    signer.renew(id, reduce).await.unwrap_err();
    world.dispatch.forget_delivery_proof();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer.resume().await.unwrap_err();
    assert!(
        signer
            .alerts()
            .contains(&Alert::ReductionNotClosed { apps: vec![id] })
    );
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    assert!(matches!(
        signer
            .hand_over_to(&asks(&app.keys), confirmed())
            .await
            .unwrap_err(),
        SignerError::Dispatch(pubky_dispatch_client::ClientError::Transport(_))
    ));
    assert_eq!(world.dispatch.stored_handover(), None);
    assert!(
        signer
            .alerts()
            .contains(&Alert::ReductionNotClosed { apps: vec![id] })
    );
    signer.resume().await.unwrap();
    assert!(
        !signer
            .alerts()
            .contains(&Alert::ReductionNotClosed { apps: vec![id] })
    );
}

#[tokio::test]
async fn test_hand_over_not_stored_again_once_it_took_effect() {
    let world = World::new();
    let mut s = setup(&world).await;
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/handover".into(),
    });
    s.hand_over().await.unwrap_err();
    receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    let sends = puts(&world, "/handover");
    assert!(matches!(
        s.old.resume().await.unwrap_err(),
        SignerError::HandedOver { .. }
    ));
    assert_eq!(puts(&world, "/handover"), sends);
    assert_eq!(world.dispatch.stored_handover(), None);
}

#[tokio::test]
async fn test_take_over_refuses_a_vault_holding_another_secret() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = Arc::new(Vault(Mutex::new(Some([42; 32]))));
    let sends = puts(&world, "/identity");
    assert_eq!(
        receive(world.env(store.clone()), &s.target, vault)
            .await
            .unwrap_err(),
        SignerError::Key(KeyError::Occupied)
    );
    assert!(!holds_records(&store).await);
    assert_eq!(puts(&world, "/identity"), sends);
}

#[tokio::test]
async fn test_take_back_from_a_new_signer_lost_before_its_backup() {
    // The new signer won, and was lost before it wrote its backup: no proof follows. The old
    // install keeps the key, can't abort, and takes the identity back on the user's word.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    let won = world.dispatch.identity_doc().unwrap();
    assert_eq!(won.body().signer, new.install_id());
    drop(new);
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert_eq!(
        s.old.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven {
            install: won.body().signer
        })
    );
    assert!(vault_holds(&world.vault));
    let back = s.old.take_back(confirmed()).await.unwrap();
    assert!(back.version() > won.version());
    assert_eq!(back.body().signer, s.old.install_id());
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        back.signed()
    );
    assert_eq!(world.backup().identity_doc().signed(), back.signed());
    assert_eq!(world.published().unwrap().signed(), back.signed());
    assert_eq!(s.old.status(), SignerStatus::Signing);
    assert!(s.old.alerts().contains(&Alert::TakenBack {
        from: won.body().signer
    }));
    s.old.set_record_max_age(Some(60)).await.unwrap();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_back_above_a_losing_abort_and_against_a_live_new_signer() {
    // The old install signed an abort that lost, so the take-back goes above it. The new
    // signer is still alive but hasn't written its backup: the take-back wins, and the new
    // signer, finding itself not named, keeps its key and stops.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    s.old.abort_hand_over(confirmed()).await.unwrap_err();
    let abort = world.sent_docs().into_iter().last().unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut new = receive(world.env(store), &s.target, vault.clone())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    // The abort's retry loses to the new signer's version.
    s.old.abort_hand_over(confirmed()).await.unwrap_err();
    let back = s.old.take_back(confirmed()).await.unwrap();
    assert!(back.version() > abort.version());
    assert!(vault_holds(&world.vault));
    assert!(vault_holds(&vault));
    assert_eq!(
        new.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed {
            install: s.old.install_id()
        }
    );
    assert!(vault_holds(&vault), "nothing deletes the new signer's key");
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_back_needs_a_successor_without_proof() {
    let world = World::new();
    let mut s = setup(&world).await;
    // No hand-over in progress, or the Dispatch still at the version handed over.
    assert_eq!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::NothingToTakeBack)
    );
    s.hand_over().await.unwrap();
    assert_eq!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::NothingToTakeBack)
    );
    // With the new signer's backup there, it is the proof: the key goes instead.
    let new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    assert_eq!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::HandedOver {
            install: new.install_id()
        }
    );
    assert!(!vault_holds(&world.vault));
}

#[tokio::test]
async fn test_hand_over_served_again_never_costs_a_held_key() {
    // After the take-over, the Dispatch stores or serves the old hand-over again, as a lost
    // answer's resend or a faulty Dispatch would. The new install fetches it again: it already
    // signs, or holds the key, and keeps it whatever that hand-over shows.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let kept = world.dispatch.stored_handover_body().unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    assert_eq!(world.dispatch.stored_handover(), None);
    world.dispatch.store_handover_again(kept.clone());
    drop(new);
    // On the install that signs: its records stand, and nothing is deleted.
    assert_eq!(
        receive(world.env(store.clone()), &s.target, vault.clone())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::AlreadySetUp)
    );
    assert!(vault_holds(&vault));
    // On a fresh store with the vault that holds the key: check 3 refuses the old export,
    // and the key it held before stays.
    world.dispatch.store_handover_again(kept);
    assert_eq!(
        receive(
            world.env(Arc::new(MemoryStore::new())),
            &s.target,
            vault.clone()
        )
        .await
        .unwrap_err(),
        SignerError::Refused(Refusal::StaleHandOver)
    );
    assert!(vault_holds(&vault));
    assert!(holds_records(&store).await);
}

#[tokio::test]
async fn test_abort_read_back_from_the_dispatch_has_won() {
    // The abort's delivery was refused for good, so its flow ended, yet the Dispatch took it,
    // as a faulty Dispatch might. The Dispatch's copy is the old install's own abort, which means
    // it won, not that another install signs.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: json!(null),
    });
    s.old.abort_hand_over(confirmed()).await.unwrap_err();
    let abort = world.sent_docs().into_iter().last().unwrap();
    assert_eq!(abort.version(), s.handed.version() + 2);
    world.dispatch.deliver_identity(&abort).unwrap();
    s.old.resume().await.unwrap();
    assert_eq!(s.old.status(), SignerStatus::Signing);
    assert_eq!(
        s.old.identity_doc().unwrap().unwrap().signed(),
        abort.signed()
    );
    assert_eq!(world.backup().identity_doc().signed(), abort.signed());
    s.old.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_take_over_409_with_its_own_later_version_has_won() {
    // A `409` whose copy names this install past its delivery's version means the delivery won
    // earlier, as after a resend of stale bytes: not a cancellation.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    let first = world.dispatch.identity_doc().unwrap();
    let stale = |doc: &IdentityDoc| DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::StaleIdentity,
        current: current(doc),
    };
    // Another document of this install at the delivery's own version isn't the delivery, and
    // decides nothing.
    let mut another = first.body().clone();
    another.record_max_age = Some(60);
    let another = IdentityDoc::sign(&world.key, another).unwrap();
    world.dispatch.fail_next(stale(&another));
    let (kept, one_time) = (snapshot(&world, &store), one_time_vault());
    let env = world.env(store.clone());
    let undecided =
        Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone()).await;
    let undecided = undecided.unwrap_err();
    assert!(
        matches!(undecided, SignerError::InvalidData(_)),
        "{undecided:?}"
    );
    assert_eq!(snapshot(&world, &store), kept);
    assert!(!one_time.is_empty() && !vault_holds(&vault));

    let mut later = first.body().clone();
    later.version += 1;
    let later = IdentityDoc::sign(&world.key, later).unwrap();
    world.dispatch.fail_next(stale(&later));
    let new = resume_receiving(world.env(store), world.key.public(), vault.clone())
        .await
        .unwrap();
    assert!(vault_holds(&vault));
    assert_eq!(new.install_id(), first.body().signer);
}

#[tokio::test]
async fn test_take_over_refused_for_good_tells_the_user() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: json!(null),
    });
    receive(world.env(store.clone()), &s.target, empty_vault())
        .await
        .unwrap_err();
    let handle = StoreHandle::inline(store.clone());
    let ns = signer_namespace(&IdentityKey::from_secret(SECRET).public());
    let records = handle.get(&ns, b"state").await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&records).contains("TakeOverRefused"));
    assert!(holds_records(&store).await, "undecided, kept");
}

#[tokio::test]
async fn test_hand_over_refuses_a_target_whose_certificate_lapsed() {
    // Still current in spec 3.4's sense, but its certificate expired: the Dispatch wouldn't
    // serve it the hand-over.
    let world = World::new();
    let mut s = setup(&world).await;
    world.clock.advance_ms(800 * 86_400_000);
    assert_eq!(
        s.hand_over().await.unwrap_err(),
        SignerError::Refused(Refusal::TargetNotCurrent)
    );
}

#[tokio::test]
async fn test_hand_over_writes_nothing_to_the_homeserver_meanwhile() {
    // While handing over, the old install never publishes, nor republishes the Dispatch's copy
    // over another one, nor writes its backup: until its abort or take-back has won.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let next = world.other_install_version(&s.handed, [7; 16]);
    world.dispatch.deliver_identity(&next).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, b"another copy".to_vec());
    let writes = world.homeserver.writes.lock().unwrap().len();
    let _ = s.old.resume().await;
    let _ = s.old.run_due().await;
    assert_eq!(world.homeserver.writes.lock().unwrap().len(), writes);
    assert_eq!(
        world.homeserver.file(IDENTITY_PATH).unwrap(),
        b"another copy"
    );
}

#[tokio::test]
async fn test_hand_over_republishing_waits_for_the_new_signers_backup() {
    // The new signer's delivery won, and its backup couldn't be written, so its version isn't
    // published. Neither side's run puts it, or anything else, on the Homeserver before that
    // backup: the old signer is still handing over, and the new signer's first publication
    // waits for its backup (Dispatch wire 3.12). Once the backup is written, the version is
    // published, and the old signer then finds its proof.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let _ = receive(world.env(store.clone()), &s.target, vault.clone()).await;
    let first = world.dispatch.identity_doc().unwrap();
    assert_eq!(first.version(), s.handed.version() + 1);
    assert_eq!(world.published().unwrap().signed(), s.handed.signed());
    let writes = world.homeserver.writes.lock().unwrap().len();
    let _ = s.old.run_due().await;
    let identity = world.key.public();
    let mut new = resume_receiving(world.env(store), identity, vault)
        .await
        .unwrap();
    let _ = new.run_due().await;
    assert_eq!(world.homeserver.writes.lock().unwrap().len(), writes);
    assert_eq!(world.published().unwrap().signed(), s.handed.signed());

    *world.homeserver.failing_path.lock().unwrap() = None;
    new.run_due().await.unwrap();
    assert_eq!(world.backup().identity_doc().signed(), first.signed());
    assert_eq!(world.published().unwrap().signed(), first.signed());
    assert!(matches!(
        s.old.run_due().await.unwrap_err(),
        SignerError::HandedOver { .. }
    ));
}

#[tokio::test]
async fn test_take_back_sent_again_and_read_back_has_won() {
    // The take-back's answer is lost: it is sent again, the same bytes. And when its flow
    // ended on a refusal though the Dispatch took it, the Dispatch's copy of its own take-back
    // means it won.
    for read_back in [false, true] {
        let world = World::new();
        let mut s = setup(&world).await;
        s.hand_over().await.unwrap();
        *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        drop(
            receive(
                world.env(Arc::new(MemoryStore::new())),
                &s.target,
                empty_vault(),
            )
            .await
            .unwrap(),
        );
        *world.homeserver.failing_path.lock().unwrap() = None;
        let requests = world.transport.requests().len();
        world.dispatch.fail_next(if read_back {
            DispatchFault::Error {
                path: "/identity".into(),
                code: ErrorCode::BadRequest,
                current: json!(null),
            }
        } else {
            DispatchFault::LoseAnswer {
                path: "/identity".into(),
            }
        });
        s.old.take_back(confirmed()).await.unwrap_err();
        let back = world.sent_docs().into_iter().last().unwrap();
        if read_back {
            world.dispatch.deliver_identity(&back).unwrap();
        }
        s.old.resume().await.unwrap();
        assert_eq!(
            s.old.status(),
            SignerStatus::Signing,
            "read back: {read_back}"
        );
        assert_eq!(
            s.old.identity_doc().unwrap().unwrap().signed(),
            back.signed()
        );
        assert_eq!(world.backup().identity_doc().signed(), back.signed());
        world.assert_request_attempts(requests, "PUT", "/identity", if read_back { 1 } else { 2 });
        world.assert_no_version_sent_twice();
    }
}

#[tokio::test]
async fn test_take_back_asked_again_after_a_refusal_is_the_same_bytes() {
    // The take-back's delivery was refused for good, so its flow ended. Asked again, it
    // sends the take-back it signed, not a new one at another version.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    drop(
        receive(
            world.env(Arc::new(MemoryStore::new())),
            &s.target,
            empty_vault(),
        )
        .await
        .unwrap(),
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    let requests = world.transport.requests().len();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: json!(null),
    });
    s.old.take_back(confirmed()).await.unwrap_err();
    let first = world.sent_docs().into_iter().last().unwrap();
    let back = s.old.take_back(confirmed()).await.unwrap();
    assert_eq!(back.signed(), first.signed());
    world.assert_request_attempts(requests, "PUT", "/identity", 2);
}

#[tokio::test]
async fn test_resume_take_over_opens_a_take_over_that_won() {
    // The host calls `resume_take_over` again after the take-over won: it opens the signer
    // with the vault's keyring instead of refusing.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    let install = new.install_id();
    drop(new);
    let again = resume_receiving(world.env(store), world.key.public(), vault)
        .await
        .unwrap();
    assert_eq!(again.status(), SignerStatus::Signing);
    assert_eq!(again.install_id(), install);
}

/// A backup of `doc` sealed with the identity key, holding the records of the backup there.
fn backup_of(world: &World, doc: &IdentityDoc) -> Vec<u8> {
    use pubky_dispatch_core::records::{SignerBackup, SignerRecords};
    let held = world.backup();
    let records = SignerRecords::new(
        world.key.clone(),
        doc.clone(),
        world.backup().account_created(),
        held.revoked_apps(),
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        Some(held.identity_doc().hash()),
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

#[tokio::test]
async fn test_old_signer_proof_needs_the_same_install_in_a_newer_backup() {
    // The Dispatch shows install 7's newer version. A genuine backup naming another install, or
    // naming 7 but at the version handed over, as from an earlier time it signed, isn't the
    // proof: the key stays.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let seven = world.other_install_version(&s.handed, [7; 16]);
    world.dispatch.deliver_identity(&seven).unwrap();
    let eight = world.other_install_version(&seven, [8; 16]);
    let mut earlier = s.handed.body().clone();
    earlier.signer = [7; 16];
    let earlier = IdentityDoc::sign(&world.key, earlier).unwrap();
    for backup in [backup_of(&world, &eight), backup_of(&world, &earlier)] {
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
        assert_eq!(
            s.old.resume().await.unwrap_err(),
            SignerError::Refused(Refusal::SuccessorUnproven { install: [7; 16] })
        );
        assert!(vault_holds(&world.vault));
        assert!(holds_records(&s.old_store).await);
    }
    // 7's own newer backup is.
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_of(&world, &seven));
    assert_eq!(
        s.old.resume().await.unwrap_err(),
        SignerError::HandedOver { install: [7; 16] }
    );
    assert!(!vault_holds(&world.vault));
}

#[tokio::test]
async fn test_take_over_cancellation_keeps_a_key_held_before() {
    // The new install's vault already held the identity key. Its take-over is cancelled by an
    // abort that won: what the hand-over brought goes, the key held before stays.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = Arc::new(Vault(Mutex::new(Some(SECRET))));
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        s.old.abort_hand_over(confirmed()).await.unwrap(),
        AbortOutcome::Aborted { .. }
    ));
    assert_eq!(
        resume_receiving(world.env(store.clone()), world.key.public(), vault.clone())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::TakeOverCancelled)
    );
    assert!(!holds_records(&store).await);
    assert!(
        vault_holds(&vault),
        "the key held before the hand-over stays"
    );
}

#[tokio::test]
async fn test_take_back_only_just_after_the_version_handed_over() {
    // The new signer signed on past its first version, and the Homeserver withholds its
    // backup: there is no take-back at a later version.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let mut new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    new.set_record_max_age(Some(60)).await.unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, b"withheld".to_vec());
    let sent = world.sent_docs().len();
    assert_eq!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::NothingToTakeBack)
    );
    assert_eq!(world.sent_docs().len(), sent);
    assert!(vault_holds(&world.vault));
}

#[tokio::test]
async fn test_hand_over_owed_record_cleanup_waits() {
    // A revoked app's record deletion is owed when the hand-over starts: it waits, since the
    // old signer writes nothing to the Homeserver while handing over.
    let world = World::new();
    let mut s = setup(&world).await;
    let b = App::with_keys(
        AppKeys::from_secrets([13; 32], [14; 32]),
        &["notes"],
        None,
        [15; 32],
    );
    world.approve(&mut s.old, &b).await;
    let b_id = b.keys.app_id_bytes();
    let path = pubky_dispatch_core::records::app_record_path(&b_id);
    world.homeserver.set(&path, b"b's record".to_vec());
    *world.homeserver.failing_path.lock().unwrap() = Some(path.clone());
    s.old.revoke(b_id, None, confirmed()).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(
        world.homeserver.file(&path).is_some(),
        "the deletion is owed"
    );
    s.hand_over().await.unwrap();
    let _ = s.old.resume().await;
    let _ = s.old.run_due().await;
    assert!(world.homeserver.file(&path).is_some());
    // Once the abort has won, the deletion goes.
    s.old.abort_hand_over(confirmed()).await.unwrap();
    assert!(world.homeserver.file(&path).is_none());
}

#[tokio::test]
async fn test_take_back_leaves_no_alert_that_another_install_signs() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let install = new.install_id();
    let _ = s.old.resume().await;
    assert!(
        s.old
            .alerts()
            .contains(&Alert::ManagedByOtherInstall { install })
    );
    s.old.take_back(confirmed()).await.unwrap();
    assert_eq!(s.old.status(), SignerStatus::Signing);
    assert!(
        !s.old
            .alerts()
            .contains(&Alert::ManagedByOtherInstall { install })
    );
    assert!(s.old.alerts().contains(&Alert::TakenBack { from: install }));
}

#[tokio::test]
async fn test_revoke_refused_while_taking_over() {
    // A take-over not yet won, opened by a host whose vault already holds the key: a
    // revocation at the Dispatch, which can't be undone, is refused.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = Arc::new(Vault(Mutex::new(Some(SECRET))));
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    let keyring = IdentityKeyring::open(vault).unwrap();
    let mut taking = Signer::open(world.env(store), keyring).await.unwrap();
    assert_eq!(taking.status(), SignerStatus::TakingOver);
    assert_eq!(
        taking
            .revoke(s.app_id(), None, confirmed())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::TakingOver)
    );
    assert!(world.dispatch.app(&s.app_id()).revoked_at.is_none());
}

#[tokio::test]
async fn test_hand_over_waits_for_a_pending_revocation() {
    // A revocation the Dispatch didn't take, the app still listed: no hand-over until it is
    // carried out, since the hand-over carries the records, not a revocation in progress.
    // Once the version removing the app is delivered, the hand-over goes, and the new signer
    // has nothing pending (Dispatch wire 3.12, spec 12.2).
    let world = World::new();
    let mut s = setup(&world).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [8; 32],
    );
    let other_cert = approved(&world, &mut s.old, &other).await;
    let other_id = other_cert.app_id();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    s.old.revoke(other_id, None, confirmed()).await.unwrap_err();
    assert_eq!(
        s.hand_over().await.unwrap_err(),
        Refusal::RevocationOwed.into()
    );
    assert!(s.old.complete_removals().await.unwrap());
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let new = receive(world.env(store), &s.target, empty_vault())
        .await
        .unwrap();
    assert!(
        !new.alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. })),
        "{:?}",
        new.alerts()
    );
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&other_id)
            .is_none()
    );
}

#[tokio::test]
async fn test_hand_over_waits_for_an_earlier_time_no_version_carries() {
    // The version removing an app is signed from the time first picked; the user then picks an
    // earlier one, and the signed version is delivered. The sealed records carry picks only
    // for listed apps, so no hand-over until a version carries the earlier time; one run signs
    // it, and the new signer, the Dispatch and the Homeserver hold it (Dispatch spec 12.2;
    // Dispatch wire 3.12).
    let world = World::new();
    let mut s = setup(&world).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [8; 32],
    );
    let other_id = approved(&world, &mut s.old, &other).await.app_id();
    let day = 86_400_000;
    world.clock.advance_ms(day);
    let (first, earlier) = (START_MS + day - 3_600_000, START_MS + day / 2);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    s.old
        .revoke(other_id, Some(first), confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        s.old
            .revoke(other_id, Some(earlier), confirmed())
            .await
            .unwrap_err(),
        Refusal::FlowInProgress.into()
    );
    s.old.resume().await.unwrap();
    let removed_from = |doc: &IdentityDoc| {
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == other_id)
            .map(|r| r.distrust_from)
    };
    assert_eq!(
        removed_from(&world.dispatch.identity_doc().unwrap()),
        Some(first)
    );
    assert_eq!(
        s.hand_over().await.unwrap_err(),
        Refusal::RevocationOwed.into()
    );
    s.old.run_due().await.unwrap();
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let new = receive(world.env(store), &s.target, empty_vault())
        .await
        .unwrap();
    assert_eq!(
        removed_from(&new.identity_doc().unwrap().unwrap()),
        Some(earlier)
    );
    assert_eq!(
        removed_from(&world.dispatch.identity_doc().unwrap()),
        Some(earlier)
    );
    assert_eq!(removed_from(&world.published().unwrap()), Some(earlier));
}

#[tokio::test]
async fn test_hand_over_abort_detects_competing_take_over_backup_on_same_prev() {
    // Faulty Dispatch answers 200 to both take-over (v+1) and abort (v+2), both built on the
    // handed-over version v. When the new signer's backup (v+1, prev = hash(v)) is already on
    // the Homeserver, the old signer's abort MUST NOT overwrite it (even though v+1 < v+2):
    // it raises Alert::Equivocation (Source::Backup), leaves the backup intact, publishes
    // nothing, keeps its key, and stops signing. The app that backup revokes is kept as revoked
    // with the alarm (Dispatch spec 12.8; wire 3.12, 3.13).
    use pubky_dispatch_core::records::{Limits, SignerBackup, SignerRecords};
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    let old_backup_bytes = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let old_backup: SignerBackup = serde_json::from_slice(&old_backup_bytes).unwrap();
    let created = old_backup.open(&world.key).unwrap().account_created();

    let new_install = [77u8; 16];
    let mut to_body = s.handed.body().clone();
    to_body.version += 1;
    to_body.signer = new_install;
    let prev = s.handed.hash();
    let to_doc = IdentityDoc::sign(&world.key, to_body).unwrap();
    let to_records = SignerRecords::new(
        world.key.clone(),
        to_doc.clone(),
        created,
        &[s.app_id()],
        std::slice::from_ref(&s.target.cert),
        Limits::default(),
        &[],
        Some(prev),
    )
    .unwrap();
    let to_backup =
        serde_json::to_vec(&SignerBackup::seal(&world.key, &to_records).unwrap()).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, to_backup.clone());
    let hs_identity_before = world.homeserver.file(IDENTITY_PATH);

    // Faulty Dispatch still holds `s.handed` and accepts the old signer's abort (v+2).
    let err = s.old.abort_hand_over(confirmed()).await.unwrap_err();
    assert_eq!(
        err,
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Backup,
            version: to_doc.version(),
        })
    );
    // New signer's backup is untouched and the abort was not published.
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), Some(to_backup));
    assert_eq!(world.homeserver.file(IDENTITY_PATH), hs_identity_before);
    // Old signer stops signing further versions.
    assert!(matches!(
        s.old.set_record_max_age(Some(60)).await,
        Err(SignerError::Alarm(Alert::Equivocation {
            source: Source::Backup,
            ..
        }))
    ));
    let ns = signer_namespace(&world.key.public());
    let records: serde_json::Value =
        serde_json::from_slice(&s.old_store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    let tombstones: Vec<[u8; 16]> = serde_json::from_value(records["tombstones"].clone()).unwrap();
    assert!(tombstones.contains(&s.app_id()));
}

#[tokio::test]
async fn test_hand_over_take_over_detects_competing_abort_backup_on_same_prev() {
    // Symmetric direction: old signer's abort backup (v+2, prev = hash(v)) is already on the
    // Homeserver when a faulty Dispatch answers 200 to the new signer's take-over (v+1,
    // prev = hash(v)). The new signer MUST NOT treat the abort backup as a losing delivery:
    // it leaves the backup untouched, keeps its key, publishes nothing, raises
    // Alert::Equivocation (Source::Backup), and stops signing (Dispatch spec 12.8; wire 3.12,
    // 3.13).
    use pubky_dispatch_core::records::{Limits, SignerBackup, SignerRecords, abort_body};
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    let old_backup_bytes = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let old_backup: SignerBackup = serde_json::from_slice(&old_backup_bytes).unwrap();
    let created = old_backup.open(&world.key).unwrap().account_created();

    let (ab_body, prev) = abort_body(&s.handed).unwrap();
    let ab_doc = IdentityDoc::sign(&world.key, ab_body).unwrap();
    let ab_records = SignerRecords::new(
        world.key.clone(),
        ab_doc.clone(),
        created,
        &[],
        std::slice::from_ref(&s.target.cert),
        Limits::default(),
        &[],
        Some(prev),
    )
    .unwrap();
    let ab_backup =
        serde_json::to_vec(&SignerBackup::seal(&world.key, &ab_records).unwrap()).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, ab_backup.clone());
    let hs_identity_before = world.homeserver.file(IDENTITY_PATH);

    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let err = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Backup,
            version: ab_doc.version(),
        })
    );
    // Old signer's abort backup is untouched, nothing was published, and the new signer kept
    // its key while stopping further signing.
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), Some(ab_backup));
    assert_eq!(world.homeserver.file(IDENTITY_PATH), hs_identity_before);
    assert!(vault_holds(&vault));
    let keyring = IdentityKeyring::open(vault).unwrap();
    let mut new = Signer::open(world.env(store), keyring).await.unwrap();
    assert!(matches!(
        new.set_record_max_age(Some(60)).await,
        Err(SignerError::Alarm(Alert::Equivocation {
            source: Source::Backup,
            ..
        }))
    ));
}

#[tokio::test]
async fn test_take_over_that_won_backs_up_without_its_service() {
    // The hand-over's service took the new signer's version, and is gone before its key is
    // installed. The new signer writes its backup over that of the version handed over all the
    // same. Over any other install's it asks the service first, which may serve that one.
    for handed_over in [true, false] {
        let world = World::new();
        let mut s = setup(&world).await;
        s.hand_over().await.unwrap();
        let store = Arc::new(MemoryStore::new());
        let vault = Arc::new(Flaky {
            inner: Vault(Mutex::new(None)),
            failing: Mutex::new(true),
            failing_delete: Mutex::new(false),
        });
        let received = receive(world.env(store.clone()), &s.target, vault.clone()).await;
        assert!(matches!(received, Err(SignerError::Key(_))));
        *vault.failing.lock().unwrap() = false;
        let won = world.dispatch.identity_doc().unwrap();
        assert_eq!(won.version(), s.handed.version() + 1);
        if !handed_over {
            // Of an account from before this one.
            let mut body = s.handed.body().clone();
            body.apps.clear();
            body.signer = [7; 16];
            let other = IdentityDoc::sign(&world.key, body).unwrap();
            let created = world.dispatch.created() - 1_000;
            let bytes = common::backup_of(&world, &other, created, &[]);
            world.homeserver.set(SIGNER_BACKUP_PATH, bytes);
        }
        let held = world.homeserver.file(SIGNER_BACKUP_PATH);

        let mut env = world.env(store.clone());
        env.transport = Arc::new(MockTransport::with_handler(|_| {
            Err(TransportError::Connect("gone".into()))
        }));
        let resumed = resume_receiving(env, world.key.public(), vault.clone()).await;
        if handed_over {
            let error = resumed.unwrap_err();
            assert!(
                matches!(error, SignerError::Dispatch(ClientError::Transport(_))),
                "{error:?}"
            );
            assert_eq!(world.backup().identity_doc().hash(), won.hash());
        } else {
            let signer = resumed.unwrap();
            assert!(signer.alerts().contains(&Alert::BackupNotWritten));
            assert!(world.homeserver.file(SIGNER_BACKUP_PATH) == held);
        }

        let keyring = IdentityKeyring::open(vault).unwrap();
        let mut new = Signer::open(world.env(store), keyring).await.unwrap();
        new.resume().await.unwrap();
        assert!(!new.alerts().contains(&Alert::BackupNotWritten));
        assert_eq!(world.backup().identity_doc().hash(), won.hash());
        assert_eq!(world.published().unwrap().hash(), won.hash());
        signs_on(&world, &mut new).await;
    }
}

#[tokio::test]
async fn test_hand_over_take_over_refuses_further_signing_until_backup_confirmed() {
    // While the Homeserver backup write/read-back confirmation for a take-over fails, the new
    // signer neither publishes its take-over nor signs any further version
    // (Refusal::HandOverBackupUnconfirmed); once the Homeserver recovers, resume confirms the
    // backup, publishes the take-over, and signing works again (Dispatch spec 12.8; wire 3.12,
    // 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let hs_identity_before = world.homeserver.file(IDENTITY_PATH);

    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let mut new = receive(world.env(store), &s.target, vault).await.unwrap();
    assert!(new.alerts().contains(&Alert::BackupNotWritten));
    assert_eq!(world.homeserver.file(IDENTITY_PATH), hs_identity_before);
    assert_eq!(
        new.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Refused(Refusal::HandOverBackupUnconfirmed)
    );

    *world.homeserver.failing_path.lock().unwrap() = None;
    new.resume().await.unwrap();
    assert!(!new.alerts().contains(&Alert::BackupNotWritten));
    assert_ne!(world.homeserver.file(IDENTITY_PATH), hs_identity_before);
    new.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_hand_over_take_over_detects_competing_abort_on_homeserver_identity() {
    // Even if overlapping last-writer-wins backup writes let the new signer's backup write
    // and read-back see only its own backup, if the old signer already published its abort
    // (v + 2) to Homeserver `/pub/pubky-dispatch/v1/identity.json`, the new signer's publish
    // check raises Alert::Equivocation (Source::Homeserver), publishes nothing, and stops
    // signing (Dispatch spec 12.8; wire 3.12, 3.13).
    use pubky_dispatch_core::records::abort_body;
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    // Old signer's abort (v + 2) is already published on Homeserver `identity.json`, while
    // the backup path still holds only the pre-hand-over backup (modeling an overlapping
    // last-writer-wins backup check-write-read-back).
    let (ab_body, _) = abort_body(&s.handed).unwrap();
    let ab_doc = IdentityDoc::sign(&world.key, ab_body).unwrap();
    let ab_bytes = serde_json::to_vec(ab_doc.signed()).unwrap();
    world.homeserver.set(IDENTITY_PATH, ab_bytes.clone());

    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    // Receive hand-over while `IDENTITY_PATH` temporarily appears as `s.handed` during
    // pre-delivery checks, then holds `ab_doc` when publishing after the win: fail backup
    // write first so the take-over wins and pauses before publishing, then publish `ab_doc`.
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(s.handed.signed()).unwrap(),
    );
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut new = receive(world.env(store), &s.target, vault).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;

    // Now the old signer's abort is on Homeserver `identity.json`. Resuming confirms the
    // new signer's backup, then checks `identity.json` before publishing and raises the
    // Homeserver equivocation alarm instead of publishing over it or adopting it silently.
    world.homeserver.set(IDENTITY_PATH, ab_bytes.clone());
    let err = new.resume().await.unwrap_err();
    assert_eq!(
        err,
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Homeserver,
            version: ab_doc.version(),
        })
    );
    assert_eq!(world.homeserver.file(IDENTITY_PATH), Some(ab_bytes));
    assert!(matches!(
        new.set_record_max_age(Some(60)).await,
        Err(SignerError::Alarm(Alert::Equivocation {
            source: Source::Homeserver,
            ..
        }))
    ));
}

#[tokio::test]
async fn test_hand_over_take_over_and_old_signer_recover_on_fresh_empty_homeserver() {
    // Take-over wins while the Homeserver fails every call; neither install can complete its
    // Homeserver step. Moving the identity to a fresh empty Homeserver lets the winner confirm
    // its mark against the Dispatch, write and read back its backup, publish, and sign again,
    // and lets the old signer observe the new backup and delete its key (Dispatch spec 12.8;
    // wire 3.12, 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let mut new = receive(world.env(store), &s.target, vault).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    *world.homeserver.down.lock().unwrap() = true;

    assert!(matches!(
        new.set_record_max_age(Some(60)).await,
        Err(SignerError::Homeserver(_))
    ));
    new.resume().await.unwrap();
    assert!(new.alerts().contains(&Alert::BackupNotWritten));
    assert!(matches!(
        s.old.resume().await,
        Err(SignerError::Homeserver(_))
    ));
    assert!(matches!(
        s.old.take_back(confirmed()).await,
        Err(SignerError::Homeserver(_))
    ));

    // Move the identity to a fresh empty Homeserver.
    world.homeserver.files.lock().unwrap().clear();
    *world.homeserver.down.lock().unwrap() = false;

    new.resume().await.unwrap();
    assert!(!new.alerts().contains(&Alert::BackupNotWritten));
    assert!(world.homeserver.file(SIGNER_BACKUP_PATH).is_some());
    assert!(world.homeserver.file(IDENTITY_PATH).is_some());
    new.set_record_max_age(Some(60)).await.unwrap();

    // Old signer observes the new signer's backup on the fresh Homeserver and deletes its key.
    assert!(matches!(
        s.old.resume().await,
        Err(SignerError::HandedOver { .. })
    ));
    assert!(!holds_records(&s.old_store).await);
}

#[tokio::test]
async fn test_hand_over_old_signer_takes_back_on_fresh_empty_homeserver_when_successor_lost() {
    // Take-over wins while the Homeserver fails, then the Homeserver stays down and the new
    // signer is lost. Moving to a fresh empty Homeserver lets the old signer execute a
    // confirmed take-back and sign again (Dispatch spec 12.8; wire 3.12, 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let _lost_new = receive(world.env(store), &s.target, vault).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    *world.homeserver.down.lock().unwrap() = true;

    assert!(matches!(
        s.old.take_back(confirmed()).await,
        Err(SignerError::Homeserver(_))
    ));

    // Move the identity to a fresh empty Homeserver; the lost new signer writes no backup.
    world.homeserver.files.lock().unwrap().clear();
    *world.homeserver.down.lock().unwrap() = false;

    let taken = s.old.take_back(confirmed()).await.unwrap();
    assert_eq!(taken.body().signer, s.old.install_id());
    assert!(world.homeserver.file(SIGNER_BACKUP_PATH).is_some());
    assert!(world.homeserver.file(IDENTITY_PATH).is_some());
    s.old.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_hand_over_abort_recovers_on_fresh_empty_homeserver() {
    // Abort wins while the Homeserver fails every call; the old signer is held by
    // HandOverBackupUnconfirmed. Moving the identity to a fresh empty Homeserver lets resume
    // confirm the abort mark against the Dispatch, write and read back its backup, publish,
    // and sign again (Dispatch spec 12.8; wire 3.12, 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    *world.homeserver.down.lock().unwrap() = true;
    let outcome = s.old.abort_hand_over(confirmed()).await.unwrap();
    assert!(matches!(outcome, AbortOutcome::Aborted { .. }));
    assert!(s.old.alerts().contains(&Alert::BackupNotWritten));
    assert!(matches!(
        s.old.set_record_max_age(Some(60)).await,
        Err(SignerError::Homeserver(_))
    ));

    // Move the identity to a fresh empty Homeserver.
    world.homeserver.files.lock().unwrap().clear();
    *world.homeserver.down.lock().unwrap() = false;

    s.old.resume().await.unwrap();
    assert!(!s.old.alerts().contains(&Alert::BackupNotWritten));
    assert!(world.homeserver.file(SIGNER_BACKUP_PATH).is_some());
    assert!(world.homeserver.file(IDENTITY_PATH).is_some());
    s.old.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_hand_over_read_back_other_install_on_different_prev_raises_alarm_and_allows_loss() {
    // Post-write read-back after a take-over finds another install's verified backup at or
    // past the mark on a different `prev`. Wire format 3.13 requires raising the signing alarm
    // (`Alert::Equivocation { source: Source::Backup, .. }`), publishing nothing, keeping the
    // key, and leaving provider loss open (not setting `managed_by`).
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch};
    use pubky_dispatch_core::records::{Limits, SignerBackup, SignerRecords};
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();

    let old_backup_bytes = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let old_backup: SignerBackup = serde_json::from_slice(&old_backup_bytes).unwrap();
    let created = old_backup.open(&world.key).unwrap().account_created();
    let hs_identity_before = world.homeserver.file(IDENTITY_PATH);

    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let mut new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;

    let mark = new.identity_doc().unwrap().unwrap();
    let mut other_body = mark.body().clone();
    other_body.version = mark.version() + 2;
    other_body.signer = [0x99; 16];
    let other_doc = IdentityDoc::sign(&world.key, other_body).unwrap();
    let other_records = SignerRecords::new(
        world.key.clone(),
        other_doc.clone(),
        created,
        &[],
        std::slice::from_ref(&s.target.cert),
        Limits::default(),
        &[],
        Some([0xee; 32]),
    )
    .unwrap();
    let other_backup =
        serde_json::to_vec(&SignerBackup::seal(&world.key, &other_records).unwrap()).unwrap();

    let hs = Arc::clone(&world.homeserver);
    let injected = other_backup.clone();
    *world.homeserver.after_put.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        Box::new(move || {
            hs.set(SIGNER_BACKUP_PATH, injected);
        }),
    ));

    let err = new.resume().await.unwrap_err();
    assert_eq!(
        err,
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Backup,
            version: other_doc.version(),
        })
    );
    assert_eq!(new.status(), SignerStatus::Alarm);
    assert_eq!(world.homeserver.file(IDENTITY_PATH), hs_identity_before);
    assert!(vault_holds(&vault));

    // Provider loss remains open after the alarm (move to a fresh empty Homeserver and a
    // replacement Dispatch).
    drop(new);
    let new_origin = "https://recovery.example";
    let replacement = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        new_origin,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(new_origin, &replacement);
    world.homeserver.files.lock().unwrap().clear();
    let mut env = world.env(store);
    env.transport = router;
    let keyring = IdentityKeyring::open(vault).unwrap();
    let mut reopened = Signer::open(env, keyring).await.unwrap();
    let recovered = reopened
        .declare_provider_loss_confirming_records(new_origin, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), mark.generation() + 1);
    assert_eq!(recovered.inbox().url, new_origin);
}

/// Another install's verified backup built on `prev`, holding the take-over mark `mark`'s
/// content at `version`, sealed with `key` for the identity `key` holds.
fn other_install_backup(
    key: &IdentityKey,
    mark: &IdentityDoc,
    version: u64,
    created: u64,
    certs: &[AppCert],
    prev: [u8; 32],
) -> Vec<u8> {
    install_backup(key, mark, version, created, certs, prev, [0x99; 16])
}

/// [`other_install_backup`], naming `install`.
fn install_backup(
    key: &IdentityKey,
    mark: &IdentityDoc,
    version: u64,
    created: u64,
    certs: &[AppCert],
    prev: [u8; 32],
    install: [u8; 16],
) -> Vec<u8> {
    use pubky_dispatch_core::records::{Limits, SignerBackup, SignerRecords};

    let mut body = mark.body().clone();
    body.identity = key.public();
    body.version = version;
    body.signer = install;
    let doc = IdentityDoc::sign(key, body).unwrap();
    let records = SignerRecords::new(
        key.clone(),
        doc,
        created,
        &[],
        certs,
        Limits::default(),
        &[],
        Some(prev),
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(key, &records).unwrap()).unwrap()
}

/// Hand the identity over with the new signer's first backup write failing, so its take-over
/// wins and its backup is still owed; then arm the Homeserver to hold `backup` right after the
/// new signer's next backup write, before its read-back. Returns the new signer, its store and
/// vault, and its take-over mark.
async fn take_over_with_backup_swapped_after_write(
    world: &World,
    s: &mut Setup,
    backup: impl FnOnce(&IdentityDoc, u64) -> Vec<u8>,
) -> (Signer, Arc<MemoryStore>, Arc<Vault>, IdentityDoc) {
    use pubky_dispatch_core::records::SignerBackup;

    s.hand_over().await.unwrap();
    let old_backup: SignerBackup =
        serde_json::from_slice(&world.homeserver.file(SIGNER_BACKUP_PATH).unwrap()).unwrap();
    let created = old_backup.open(&world.key).unwrap().account_created();

    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    let new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;

    let mark = new.identity_doc().unwrap().unwrap();
    let injected = backup(&mark, created);
    let hs = Arc::clone(&world.homeserver);
    *world.homeserver.after_put.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        Box::new(move || {
            hs.set(SIGNER_BACKUP_PATH, injected);
        }),
    ));
    (new, store, vault, mark)
}

/// Reopen the install from `store` and `vault` against a replacement Dispatch on an emptied
/// Homeserver, and declare a provider loss confirming its records.
async fn declare_loss_after_alarm(
    world: &World,
    store: Arc<MemoryStore>,
    vault: Arc<Vault>,
) -> IdentityDoc {
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch};

    let new_origin = "https://recovery.example";
    let replacement = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        new_origin,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(new_origin, &replacement);
    world.homeserver.files.lock().unwrap().clear();
    let mut env = world.env(store);
    env.transport = router;
    let keyring = IdentityKeyring::open(vault).unwrap();
    let mut reopened = Signer::open(env, keyring).await.unwrap();
    reopened
        .declare_provider_loss_confirming_records(new_origin, confirmed())
        .await
        .unwrap()
}

#[tokio::test]
async fn test_hand_over_read_back_conflict_at_next_version_is_never_signed_again() {
    // The read-back finds another install's verified backup at the very next version after
    // the take-over mark. The alarm counts that version as spent, durably with the alert, so
    // the provider loss the user then declares signs above it and never a second document at
    // that version (Dispatch spec 4.3, 12.6 step 1, 12.8; wire 3.13).
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    let key = world.key.clone();
    let cert = s.target.cert.clone();
    let mut conflict = 0;
    let (mut new, store, vault, mark) =
        take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
            conflict = mark.version() + 1;
            other_install_backup(
                &key,
                mark,
                conflict,
                created,
                std::slice::from_ref(&cert),
                [0xee; 32],
            )
        })
        .await;
    let alarm = SignerError::Alarm(Alert::Equivocation {
        source: Source::Backup,
        version: conflict,
    });
    assert_eq!(new.resume().await.unwrap_err(), alarm);
    // A later run leaves the alarm and the backup in place.
    let _ = new.resume().await;
    assert_eq!(new.status(), SignerStatus::Alarm);
    drop(new);

    let recovered = declare_loss_after_alarm(&world, store, vault).await;
    assert_eq!(recovered.generation(), mark.generation() + 1);
    assert!(
        recovered.version() > conflict,
        "{} at or below the conflicting {conflict}",
        recovered.version()
    );
}

#[tokio::test]
async fn test_hand_over_read_back_conflict_stays_an_alarm_until_the_homeserver_is_empty() {
    // The read-back finds another install's verified backup on a different `prev`, and that
    // backup stays on the Homeserver. Each later call that reads it raises the same alarm,
    // also once the user cleared the alert, and none takes it as a take-over: the provider
    // loss goes through on an emptied Homeserver (Dispatch spec 12.6, 12.8; wire 3.13).
    use pubky_dispatch_signer::Source;

    for call in [
        "run_due",
        "clear_alert",
        "set_record_max_age",
        "provider_loss",
    ] {
        let world = World::new();
        let mut s = setup(&world).await;
        let key = world.key.clone();
        let cert = s.target.cert.clone();
        let mut conflict = 0;
        let (mut new, store, vault, mark) =
            take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
                conflict = mark.version() + 2;
                other_install_backup(
                    &key,
                    mark,
                    conflict,
                    created,
                    std::slice::from_ref(&cert),
                    [0xee; 32],
                )
            })
            .await;
        let alert = Alert::Equivocation {
            source: Source::Backup,
            version: conflict,
        };
        assert_eq!(
            new.resume().await.unwrap_err(),
            SignerError::Alarm(alert.clone())
        );
        let held = world.homeserver.file(SIGNER_BACKUP_PATH);
        match call {
            "run_due" => {
                let _ = new.run_due().await;
            }
            "clear_alert" => {
                let seen = new
                    .alert_occurrences()
                    .into_iter()
                    .find(|o| o.alert == alert)
                    .unwrap();
                let _ = new.clear_alert(&seen).await;
            }
            "set_record_max_age" => {
                new.set_record_max_age(Some(60)).await.unwrap_err();
            }
            _ => {
                new.declare_provider_loss("https://recovery.example", confirmed())
                    .await
                    .unwrap_err();
            }
        }
        // The next routine run reads the same backup once more.
        let _ = new.run_due().await;
        assert_eq!(new.status(), SignerStatus::Alarm, "{call}");
        assert!(new.alerts().contains(&alert), "{call}");
        assert_eq!(new.identity_doc().unwrap().unwrap(), mark, "{call}");
        assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), held, "{call}");
        drop(new);

        let recovered = declare_loss_after_alarm(&world, store, vault).await;
        assert_eq!(recovered.generation(), mark.generation() + 1, "{call}");
        assert!(recovered.version() > conflict, "{call}");
    }
}

#[tokio::test]
async fn test_hand_over_read_back_conflict_gives_way_to_a_later_take_over() {
    // After that alarm, a backup holding another document at or past the mark, on another
    // `prev`, is an ordinary take-over again: this install stops as one that isn't named
    // (Dispatch wire 3.13 "Another install's backup").
    let world = World::new();
    let mut s = setup(&world).await;
    let key = world.key.clone();
    let cert = s.target.cert.clone();
    let mut created_at = 0;
    let (mut new, _store, _vault, mark) =
        take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
            created_at = created;
            other_install_backup(
                &key,
                mark,
                mark.version() + 2,
                created,
                std::slice::from_ref(&cert),
                [0xee; 32],
            )
        })
        .await;
    new.resume().await.unwrap_err();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        other_install_backup(
            &key,
            &mark,
            mark.version() + 3,
            created_at,
            std::slice::from_ref(&cert),
            [0xdd; 32],
        ),
    );
    let _ = new.run_due().await;
    assert_eq!(
        new.status(),
        SignerStatus::ManagedBy {
            install: [0x99; 16]
        }
    );
}

#[tokio::test]
async fn test_hand_over_read_back_conflict_below_mark_keeps_next_version() {
    // Another install's backup on the handed-over `prev` below the take-over mark is a
    // conflicting outcome too (Dispatch wire 3.13): the alarm never lowers the mark, and the
    // provider loss signs right above it.
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    let key = world.key.clone();
    let cert = s.target.cert.clone();
    let handed = s.handed.hash();
    let mut conflict = 0;
    let (mut new, store, vault, mark) =
        take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
            conflict = mark.version() - 1;
            other_install_backup(
                &key,
                mark,
                conflict,
                created,
                std::slice::from_ref(&cert),
                handed,
            )
        })
        .await;
    assert_eq!(
        new.resume().await.unwrap_err(),
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Backup,
            version: conflict,
        })
    );
    drop(new);

    let recovered = declare_loss_after_alarm(&world, store, vault).await;
    assert_eq!(recovered.version(), mark.version() + 1);
}

#[tokio::test]
async fn test_hand_over_read_back_backup_of_another_identity_moves_no_version() {
    // A backup sealed and signed by a key other than the identity's, however high its
    // version, doesn't open: it raises no alarm and spends no version, so nobody without the
    // identity key can make the signer skip ahead or use up its versions.
    let world = World::new();
    let mut s = setup(&world).await;
    let stranger = IdentityKey::from_secret([0x42; 32]);
    let cert = s.target.cert.clone();
    let (mut new, _store, _vault, mark) =
        take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
            other_install_backup(
                &stranger,
                mark,
                (1 << 53) - 1,
                created,
                std::slice::from_ref(&cert),
                [0xee; 32],
            )
        })
        .await;
    new.resume().await.unwrap();
    assert!(new.alerts().contains(&Alert::BackupNotWritten));
    // The next run writes over it and confirms; the next version follows the mark.
    new.resume().await.unwrap();
    assert!(!new.alerts().contains(&Alert::BackupNotWritten));
    new.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(
        new.identity_doc().unwrap().unwrap().version(),
        mark.version() + 1
    );
}

#[tokio::test]
async fn test_hand_over_homeserver_conflict_stays_until_a_provider_loss() {
    // The new signer's take-over (`v + 1`) finds the old signer's abort (`v + 2`) on the
    // Homeserver's `identity.json` before it publishes. The alarm is raised and stays: the
    // install publishes nothing over the abort, and the way on is the provider loss the user
    // declares, which moves to the next generation (Dispatch spec 12.6 step 1, 12.8; wire
    // 3.13).
    use pubky_dispatch_core::records::abort_body;
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (ab_body, _) = abort_body(&s.handed).unwrap();
    let ab_doc = IdentityDoc::sign(&world.key, ab_body).unwrap();

    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let mark = new.identity_doc().unwrap().unwrap();
    assert_eq!(ab_doc.version(), mark.version() + 1);

    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(ab_doc.signed()).unwrap());
    assert_eq!(
        new.resume().await.unwrap_err(),
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Homeserver,
            version: ab_doc.version(),
        })
    );
    drop(new);
    let mut new = Signer::open(
        world.env(store.clone()),
        IdentityKeyring::open(vault.clone()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        new.resume().await.unwrap_err(),
        SignerError::Alarm(Alert::Equivocation {
            source: Source::Homeserver,
            version: ab_doc.version(),
        })
    );
    assert_eq!(
        world.homeserver.file(IDENTITY_PATH),
        Some(serde_json::to_vec(ab_doc.signed()).unwrap())
    );
    drop(new);

    let recovered = declare_loss_after_alarm(&world, store, vault).await;
    assert_eq!(recovered.generation(), mark.generation() + 1);
}

/// Hand the identity over to a new signer that writes no backup yet, sign a take-back whose
/// first send doesn't reach the Dispatch, then let the new signer, still alive, write its
/// backup and deliver its next version first. Returns the new signer and its vault.
async fn take_back_raced_by_live_new_signer(world: &World, s: &mut Setup) -> (Signer, Arc<Vault>) {
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut new = receive(world.env(store), &s.target, vault.clone())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(matches!(
        s.old.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven { .. })
    ));

    // The user confirms the new signer lost; the take-back is signed, its send doesn't
    // arrive.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    s.old.take_back(confirmed()).await.unwrap_err();

    // The new signer is alive after all: it writes its backup and its next version wins.
    new.resume().await.unwrap();
    new.set_record_max_age(Some(60)).await.unwrap();
    let next = new.identity_doc().unwrap().unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        next.signed()
    );
    assert_eq!(world.backup().identity_doc().signed(), next.signed());
    (new, vault)
}

#[tokio::test]
async fn test_take_back_that_loses_keeps_the_key_and_stops() {
    // A take-back that loses to the new signer's next version leaves the old install
    // stopped, keeping its key and records, even with the new signer's backup there as proof:
    // the user said the new signer was lost (Dispatch wire 3.12). It signs nothing, and its
    // take-back is never sent again.
    let world = World::new();
    let mut s = setup(&world).await;
    let (new, vault) = take_back_raced_by_live_new_signer(&world, &mut s).await;
    let new_install = new.install_id();

    assert_eq!(
        s.old.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: new_install
        }
    );
    assert!(vault_holds(&world.vault), "the old install keeps its key");
    assert!(holds_records(&s.old_store).await);
    assert!(vault_holds(&vault));
    assert_eq!(
        s.old.status(),
        SignerStatus::ManagedBy {
            install: new_install
        }
    );
    assert!(s.old.alerts().contains(&Alert::ManagedByOtherInstall {
        install: new_install
    }));
    let sent = world.sent_docs().len();
    assert_eq!(
        s.old.set_record_max_age(Some(120)).await.unwrap_err(),
        SignerError::NotNamed {
            install: new_install
        }
    );
    s.old.resume().await.unwrap();
    assert_eq!(
        world.sent_docs().len(),
        sent,
        "the stopped install sends nothing"
    );
    assert!(vault_holds(&world.vault));
}

#[tokio::test]
async fn test_take_back_that_loses_keeps_the_key_after_a_reopen() {
    // The same, read again from the store: the reopened install keeps the key, stays
    // stopped, and can take the identity over again from the new signer's backup on the
    // user's word.
    let world = World::new();
    let mut s = setup(&world).await;
    let (new, _vault) = take_back_raced_by_live_new_signer(&world, &mut s).await;
    let new_install = new.install_id();
    s.old.resume().await.unwrap_err();
    drop(s.old);

    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    assert!(vault_holds(&world.vault));
    assert_eq!(
        old.status(),
        SignerStatus::ManagedBy {
            install: new_install
        }
    );
    old.resume().await.unwrap();
    assert_eq!(
        old.set_record_max_age(Some(120)).await.unwrap_err(),
        SignerError::NotNamed {
            install: new_install
        }
    );
    assert!(vault_holds(&world.vault));

    // A way forward: restore here on the user's word, above every version either signed.
    let highest = world
        .sent_docs()
        .iter()
        .map(IdentityDoc::version)
        .max()
        .unwrap();
    let back = old.restore(confirmed()).await.unwrap();
    assert_eq!(back.body().signer, old.install_id());
    assert!(back.version() > highest);
    old.set_record_max_age(Some(120)).await.unwrap();
}

#[tokio::test]
async fn test_hand_over_after_a_cleared_conflict_is_sealed_above_the_spent_version() {
    // The take-over's read-back finds another install's backup at the mark plus 1, and the
    // alarm counts that version as spent. Once the conflict is gone and the user has cleared
    // the alarm, the install hands the identity over at once: it first delivers its newest
    // content above the spent version, so the next signer's first version (the sealed one plus
    // 1) never lands on it (Dispatch spec 4.3; wire 3.12).
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    // A second app, listed before the hand-over, for the next one.
    let next_app = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    let next_cert = approved(&world, &mut s.old, &next_app).await;
    let key = world.key.clone();
    let certs = [s.target.cert.clone(), next_cert.clone()];
    let mut conflict = 0;
    let (mut new, _store, _vault, mark) =
        take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
            conflict = mark.version() + 1;
            other_install_backup(&key, mark, conflict, created, &certs, [0xee; 32])
        })
        .await;
    let alert = Alert::Equivocation {
        source: Source::Backup,
        version: conflict,
    };
    assert_eq!(
        new.resume().await.unwrap_err(),
        SignerError::Alarm(alert.clone())
    );

    // The conflicting backup is gone, and the user clears the alarm.
    world.homeserver.files.lock().unwrap().clear();
    let occurrence = new
        .alert_occurrences()
        .into_iter()
        .find(|o| o.alert == alert)
        .unwrap();
    new.clear_alert(&occurrence).await.unwrap();
    new.resume().await.unwrap();
    assert_eq!(
        new.identity_doc().unwrap().unwrap().version(),
        mark.version()
    );

    new.hand_over_to(&asks(&next_app.keys), confirmed())
        .await
        .unwrap();
    let receiving = ReceivingApp {
        keys: next_app.keys,
        cert: next_cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    let mut next = receive(
        world.env(Arc::new(MemoryStore::new())),
        &receiving,
        empty_vault(),
    )
    .await
    .unwrap();
    let first = next.identity_doc().unwrap().unwrap();
    assert_eq!(first.body().signer, next.install_id());
    assert!(
        first.version() > conflict,
        "{} at or below the spent {conflict}",
        first.version()
    );
    next.set_record_max_age(Some(60)).await.unwrap();
}

/// Hand the identity over to a new signer that writes no backup yet, and sign a take-back
/// whose delivery the Dispatch refuses for good, so its flow ends with the take-back kept and
/// the Dispatch still at the new signer's first version. Returns the new signer.
async fn take_back_refused_for_good(world: &World, s: &mut Setup) -> Signer {
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: json!(null),
    });
    s.old.take_back(confirmed()).await.unwrap_err();
    new
}

#[tokio::test]
async fn test_take_back_signed_keeps_the_key_when_proof_follows_on_resume() {
    // The take-back's delivery ended without landing, and the new signer, alive after all,
    // writes its backup at its first version. The proof no longer deletes the key: once the
    // user took the identity back, this install stops as one that isn't named, keeping it
    // (Dispatch wire 3.12).
    let world = World::new();
    let mut s = setup(&world).await;
    let mut new = take_back_refused_for_good(&world, &mut s).await;
    new.resume().await.unwrap();
    assert_eq!(
        world.backup().identity_doc().body().signer,
        new.install_id()
    );

    assert_eq!(
        s.old.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: new.install_id()
        }
    );
    assert!(vault_holds(&world.vault));
    assert!(holds_records(&s.old_store).await);
    assert_eq!(
        s.old.status(),
        SignerStatus::ManagedBy {
            install: new.install_id()
        }
    );
}

#[tokio::test]
async fn test_take_back_signed_keeps_the_key_when_proof_follows_on_take_back() {
    // The same, with the user asking for the take-back again: the proof that the new signer
    // runs ends the take-back, and the key stays.
    let world = World::new();
    let mut s = setup(&world).await;
    let mut new = take_back_refused_for_good(&world, &mut s).await;
    new.resume().await.unwrap();

    assert_eq!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::NotNamed {
            install: new.install_id()
        }
    );
    assert!(vault_holds(&world.vault));
    assert!(holds_records(&s.old_store).await);
}

#[tokio::test]
async fn test_take_back_asked_again_after_it_lost_stops_not_named() {
    // The take-back's flow ended, and the new signer has since delivered its next version.
    // Asked again, the take-back takes the Dispatch's copy and stops as one that isn't named,
    // keeping the key, rather than answering that there is nothing to take back.
    let world = World::new();
    let mut s = setup(&world).await;
    let mut new = take_back_refused_for_good(&world, &mut s).await;
    new.resume().await.unwrap();
    let next = new.set_record_max_age(Some(60)).await.unwrap();

    assert_eq!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::NotNamed {
            install: new.install_id()
        }
    );
    assert_eq!(
        s.old.identity_doc().unwrap().unwrap().signed(),
        next.signed()
    );
    assert!(vault_holds(&world.vault));
}

#[tokio::test]
async fn test_abort_hand_over_after_a_signed_take_back_signs_nothing() {
    // Once a take-back is signed it ends the hand-over: an abort, at the version handed over
    // plus 2, could be the take-back's own version, so none is signed.
    let world = World::new();
    let mut s = setup(&world).await;
    let _new = take_back_refused_for_good(&world, &mut s).await;
    let sent = world.sent_docs().len();

    assert_eq!(
        s.old.abort_hand_over(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::NotHandingOver)
    );
    assert_eq!(world.sent_docs().len(), sent);
    assert!(vault_holds(&world.vault));
}

#[tokio::test]
async fn test_hand_over_takes_effect_after_a_reopen_and_deletes_the_key() {
    // An ordinary hand-over, with no take-back: the old install, read again from its store,
    // finds the new signer's proof and deletes its key and records.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(matches!(
        s.old.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven { .. })
    ));
    drop(s.old);
    new.resume().await.unwrap();

    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::HandedOver {
            install: new.install_id()
        }
    );
    assert!(!vault_holds(&world.vault));
    assert!(!holds_records(&s.old_store).await);
}

#[tokio::test]
async fn test_hand_over_to_a_refused_target_delivers_no_extra_version() {
    // With a spent version above the newest, a hand-over to an app the newest doesn't list is
    // refused before anything is signed or delivered.
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    let key = world.key.clone();
    let cert = s.target.cert.clone();
    let mut conflict = 0;
    let (mut new, _store, _vault, _mark) =
        take_over_with_backup_swapped_after_write(&world, &mut s, |mark, created| {
            conflict = mark.version() + 1;
            other_install_backup(
                &key,
                mark,
                conflict,
                created,
                std::slice::from_ref(&cert),
                [0xee; 32],
            )
        })
        .await;
    let alert = Alert::Equivocation {
        source: Source::Backup,
        version: conflict,
    };
    assert_eq!(
        new.resume().await.unwrap_err(),
        SignerError::Alarm(alert.clone())
    );
    world.homeserver.files.lock().unwrap().clear();
    let occurrence = new
        .alert_occurrences()
        .into_iter()
        .find(|o| o.alert == alert)
        .unwrap();
    new.clear_alert(&occurrence).await.unwrap();
    new.resume().await.unwrap();
    let before = new.identity_doc().unwrap().unwrap();
    let sent = world.sent_docs().len();

    assert_eq!(
        new.hand_over_to(
            &asks(&AppKeys::from_secrets([0x77; 32], [0x78; 32])),
            confirmed()
        )
        .await
        .unwrap_err(),
        SignerError::Refused(Refusal::NotListed)
    );
    assert_eq!(world.sent_docs().len(), sent, "nothing delivered");
    assert_eq!(
        new.identity_doc().unwrap().unwrap().signed(),
        before.signed()
    );
}

/// The identity moved to a new service by a provider loss (generation 2), with the target
/// app joined there. Returns the old install, its store, the target app at the new service,
/// the new service and the router that reaches it.
async fn moved_to_generation_two(
    world: &World,
) -> (
    Signer,
    Arc<MemoryStore>,
    ReceivingApp,
    Arc<pubky_dispatch_client::testing::ScriptedDispatch>,
    Arc<pubky_dispatch_client::testing::Router>,
) {
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch};
    use pubky_dispatch_core::ops::OpKind;
    use pubky_dispatch_core::records::{AppRecord, AppRecordBody};

    let origin = "https://recovery.example";
    let s = setup(world).await;
    drop(s.old);
    let service =
        ScriptedDispatch::unenrolled_at(&world.key, [0x5e; 32], Arc::clone(&world.clock), origin);
    let router = Arc::new(Router::new());
    router.add_dispatch(origin, &service);
    let mut env = world.env(s.old_store.clone());
    env.transport = router.clone();
    let mut old = Signer::open(env, world.keyring()).await.unwrap();
    let recovered = old
        .declare_provider_loss(origin, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), 2);
    // The target app joins the new service with its record.
    let record = AppRecord::sign(
        &s.target.keys,
        AppRecordBody::new(&s.target.cert, Vec::new(), START_MS),
    )
    .unwrap();
    service
        .app_op(
            &s.target.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    let target = ReceivingApp {
        keys: s.target.keys,
        cert: s.target.cert,
        origin: origin.to_owned(),
        service_key: service.service_key(),
    };
    (old, s.old_store, target, service, router)
}

/// [`moved_to_generation_two`], then handed over there to the target app, which took over
/// without writing its backup, and the old install's take-back refused for good: its flow
/// ended with the take-back kept. Returns the old install and the new service.
async fn take_back_refused_at_generation_two(
    world: &World,
) -> (
    Signer,
    Arc<pubky_dispatch_client::testing::ScriptedDispatch>,
) {
    let (mut old, _store, target, service, router) = moved_to_generation_two(world).await;
    let env = |store: Arc<MemoryStore>| {
        let mut env = world.env(store);
        env.transport = router.clone();
        env
    };
    old.hand_over_to(&asks(&target.keys), confirmed())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    drop(
        receive(env(Arc::new(MemoryStore::new())), &target, empty_vault())
            .await
            .unwrap(),
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    service.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: json!(null),
    });
    old.take_back(confirmed()).await.unwrap_err();
    (old, service)
}

#[tokio::test]
async fn test_take_over_409_with_an_older_generations_copy_decides_nothing() {
    // The delivery is at generation 2 and its answer was lost. A copy of generation 1 is older
    // whatever its version, so it neither wins nor cancels the take-over (Dispatch wire 3.12).
    let world = World::new();
    let (mut old, _store, target, service, router) = moved_to_generation_two(&world).await;
    old.hand_over_to(&asks(&target.keys), confirmed())
        .await
        .unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = one_time_vault();
    let env = || {
        let mut env = world.env(store.clone());
        env.transport = router.clone();
        env
    };
    service.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    Signer::receive_hand_over(env(), &target, one_time.clone(), vault.clone())
        .await
        .unwrap_err();
    let first = service.identity_doc().unwrap();
    assert_eq!(first.generation(), 2);

    let kept = snapshot(&world, &store);
    let resume =
        || Signer::resume_take_over(env(), world.key.public(), one_time.clone(), vault.clone());
    for signer in [first.body().signer, [0x99; 16]] {
        let mut older = first.body().clone();
        older.generation = 1;
        older.recovery_from = None;
        older.version += 5;
        older.signer = signer;
        let older = IdentityDoc::sign(&world.key, older).unwrap();
        IdentityDoc::verify(older.signed(), &world.key.public()).unwrap();
        service.fail_next(DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::StaleIdentity,
            current: current(&older),
        });
        let undecided = resume().await.unwrap_err();
        assert!(
            matches!(undecided, SignerError::InvalidData(_)),
            "{undecided:?}"
        );
        assert_eq!(snapshot(&world, &store), kept);
        assert!(!one_time.is_empty() && !vault_holds(&vault));
    }

    let new = resume().await.unwrap();
    assert_eq!(
        new.identity_doc().unwrap().unwrap().signed(),
        first.signed()
    );
    assert!(one_time.is_empty() && vault_holds(&vault));
}

#[tokio::test]
async fn test_take_back_after_a_provider_loss_is_asked_again_and_wins() {
    // A take-back at generation 2, after a provider loss, whose first delivery was refused:
    // asked again, it is judged against the mark like any copy, sends the same bytes and wins.
    let world = World::new();
    let (mut old, service) = take_back_refused_at_generation_two(&world).await;
    let back = old.take_back(confirmed()).await.unwrap();
    assert_eq!(back.generation(), 2);
    assert_eq!(back.body().signer, old.install_id());
    assert_eq!(service.identity_doc().unwrap().signed(), back.signed());
}

#[tokio::test]
async fn test_take_back_asked_again_raises_the_alarm_for_an_older_generation_copy() {
    // Asked again, the take-back reads the Dispatch's copy and judges it against the mark as
    // every read does: a faulty service's copy of an older generation, naming another install
    // at a higher version, is a rollback. The alarm is raised and the mark stays (Dispatch wire
    // 3.3 "Never back").
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let (mut old, service) = take_back_refused_at_generation_two(&world).await;
    let mark = old.identity_doc().unwrap().unwrap();
    let mut body = mark.body().clone();
    body.generation = 1;
    body.version = mark.version() + 5;
    body.signer = [0x99; 16];
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    service.deliver_identity(&older).unwrap();

    assert_eq!(
        old.take_back(confirmed()).await.unwrap_err(),
        SignerError::Alarm(Alert::Rollback {
            source: Source::Dispatch,
            version: Some(older.version()),
            generation: Some(1),
            high_water_version: mark.version(),
        })
    );
    let kept = old.identity_doc().unwrap().unwrap();
    assert_eq!(kept.signed(), mark.signed());
    assert!(vault_holds(&world.vault));
}

/// Hand the identity over to a new signer that wins without writing its backup, and let the
/// old install see it without proof. Returns the new signer's first version.
async fn successor_without_proof(world: &World, s: &mut Setup) -> IdentityDoc {
    s.hand_over().await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    drop(
        receive(
            world.env(Arc::new(MemoryStore::new())),
            &s.target,
            empty_vault(),
        )
        .await
        .unwrap(),
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(matches!(
        s.old.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven { .. })
    ));
    world.dispatch.identity_doc().unwrap()
}

/// Clear the rollback alarm `signer` holds.
async fn clear_rollback(signer: &mut Signer) {
    let occurrence = signer
        .alert_occurrences()
        .into_iter()
        .find(|o| matches!(o.alert, Alert::Rollback { .. }))
        .unwrap();
    // The Dispatch is past the version handed over: delivering it again shows the new
    // signer's version, without its proof.
    assert!(matches!(
        signer.clear_alert(&occurrence).await.unwrap_err(),
        SignerError::Refused(Refusal::SuccessorUnproven { .. })
    ));
    assert!(
        !signer
            .alert_occurrences()
            .iter()
            .any(|o| matches!(o.alert, Alert::Rollback { .. }))
    );
}

#[tokio::test]
async fn test_take_back_after_a_cleared_rollback_wins() {
    // The take-back's read of the Dispatch finds an older copy: the alarm. Once the user has
    // cleared it, the Dispatch's copy past the version handed over confirms it, and the
    // take-back goes ahead: the key holder is never left with a provider loss as the only way
    // back (Dispatch spec 4.3, 12.8).
    let world = World::new();
    let mut s = setup(&world).await;
    let older = world
        .sent_docs()
        .into_iter()
        .find(|d| d.version() < s.handed.version())
        .unwrap();
    let won = successor_without_proof(&world, &mut s).await;
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(older.signed()).unwrap(),
    });
    assert!(matches!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::Alarm(Alert::Rollback { .. })
    ));
    clear_rollback(&mut s.old).await;

    let back = s.old.take_back(confirmed()).await.unwrap();
    assert!(back.version() > won.version());
    assert_eq!(back.body().signer, s.old.install_id());
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        back.signed()
    );
    assert_eq!(s.old.status(), SignerStatus::Signing);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_back_signed_then_a_cleared_rollback_sends_the_same_bytes_and_wins() {
    // The take-back is signed, and its delivery's answer carries an older copy: the alarm ends
    // its flow. Once the user has cleared it, the take-back is sent again, the same bytes, and
    // wins; nothing delivers the version handed over again in its place.
    let world = World::new();
    let mut s = setup(&world).await;
    let older = world
        .sent_docs()
        .into_iter()
        .find(|d| d.version() < s.handed.version())
        .unwrap();
    let won = successor_without_proof(&world, &mut s).await;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::StaleIdentity,
        current: current(&older),
    });
    assert!(matches!(
        s.old.take_back(confirmed()).await.unwrap_err(),
        SignerError::Alarm(Alert::Rollback { .. })
    ));
    let signed = world.sent_docs().into_iter().last().unwrap();
    assert_eq!(signed.body().signer, s.old.install_id());
    clear_rollback(&mut s.old).await;

    let back = s.old.take_back(confirmed()).await.unwrap();
    assert_eq!(back.signed(), signed.signed());
    assert!(back.version() > won.version());
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        back.signed()
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_hand_over_goes_by_the_read_whose_copy_was_judged() {
    // The hand-over judges the target app on the same `GET /apps` answer whose copy confirmed
    // the Dispatch: it reads no copy it doesn't judge.
    let world = World::new();
    let mut s = setup(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 1,
    });
    s.hand_over().await.unwrap();
    assert!(matches!(s.old.status(), SignerStatus::HandingOver { .. }));
}

#[tokio::test]
async fn test_rollback_alarm_leaves_a_newer_own_backup_showing_the_records_behind() {
    // An older generation's copy above the mark raises the rollback alarm. The install's own
    // backup on the Homeserver then holds a newer version than its records, below that copy's:
    // the records are behind all the same, and that backup is never written over (Dispatch
    // spec 4.3; wire 3.13).
    let world = World::new();
    let (mut old, _store, target, service, _router) = moved_to_generation_two(&world).await;
    let mark = old.identity_doc().unwrap().unwrap();
    let mut body = mark.body().clone();
    body.generation = 1;
    body.version = mark.version() + 5;
    body.signer = [0x99; 16];
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    service.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(older.signed()).unwrap(),
    });
    assert!(matches!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Alarm(Alert::Rollback { .. })
    ));
    let occurrence = old
        .alert_occurrences()
        .into_iter()
        .find(|o| matches!(o.alert, Alert::Rollback { .. }))
        .unwrap();
    old.clear_alert(&occurrence).await.unwrap();

    let own = mark.version() + 1;
    let backup = install_backup(
        &world.key,
        &mark,
        own,
        world.backup().account_created(),
        std::slice::from_ref(&target.cert),
        mark.hash(),
        old.install_id(),
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, backup.clone());
    let sent = world.sent_docs().len();
    assert_eq!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Refused(Refusal::RecordsBehind { version: own })
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_take_back_ended_by_the_proof_is_one_commit() {
    // A signed take-back meets the new signer's backup proof. The take-back ends in one
    // commit: with the store taking only that one, the reopened install is stopped, keeping
    // its key, and its take-back is never sent again.
    let world = World::new();
    let mut s = setup(&world).await;
    let new = take_back_refused_for_good(&world, &mut s).await;
    let first = world.dispatch.identity_doc().unwrap();
    let ahead = first.version() + 2;
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        install_backup(
            &world.key,
            &first,
            ahead,
            world.backup().account_created(),
            std::slice::from_ref(&s.target.cert),
            first.hash(),
            new.install_id(),
        ),
    );
    drop(s.old);
    let failing = Arc::new(Failing {
        inner: s.old_store.clone(),
        left: Mutex::new(Some(1)),
    });
    let mut old = Signer::open(world.env(failing.clone()), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: new.install_id()
        }
    );
    drop(old);

    // The backup is gone, as after a Homeserver replaced.
    world.homeserver.files.lock().unwrap().clear();
    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        old.status(),
        SignerStatus::ManagedBy {
            install: new.install_id()
        }
    );
    let sent = world.sent_docs().len();
    assert_eq!(
        old.take_back(confirmed()).await.unwrap_err(),
        SignerError::NotNamed {
            install: new.install_id()
        }
    );
    assert_eq!(world.sent_docs().len(), sent);
    assert!(vault_holds(&world.vault));
}

#[tokio::test]
async fn test_restore_interrupted_after_a_rollback_alarm_leaves_a_newer_own_backup_behind() {
    // A rollback alarm shows an older generation's copy above the mark, and the user clears
    // it. An in-place restore stops after its first commit, and a newer backup of this
    // install's own appears meanwhile: resumed, the records are behind, and that backup is
    // never written over (Dispatch spec 4.3; wire 3.13).
    use pubky_dispatch_client::store::{Fault, FaultStore};

    let world = World::new();
    let (mut old, store, target, service, router) = moved_to_generation_two(&world).await;
    let mark = old.identity_doc().unwrap().unwrap();
    let mut body = mark.body().clone();
    body.generation = 1;
    body.version = mark.version() + 5;
    body.signer = [0x99; 16];
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    service.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(older.signed()).unwrap(),
    });
    assert!(matches!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Alarm(Alert::Rollback { .. })
    ));
    let occurrence = old
        .alert_occurrences()
        .into_iter()
        .find(|o| matches!(o.alert, Alert::Rollback { .. }))
        .unwrap();
    old.clear_alert(&occurrence).await.unwrap();
    let install = old.install_id();
    drop(old);

    let env = |store: Arc<dyn StateStore>| {
        let mut env = world.env(store);
        env.transport = router.clone();
        env
    };
    let fault = Arc::new(FaultStore::new(store.clone(), Fault::FailAfter(1)));
    let mut old = Signer::open(env(fault), world.keyring()).await.unwrap();
    old.restore(confirmed()).await.unwrap_err();
    drop(old);

    let own = mark.version() + 2;
    let backup = install_backup(
        &world.key,
        &mark,
        own,
        world.backup().account_created(),
        std::slice::from_ref(&target.cert),
        mark.hash(),
        install,
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, backup.clone());
    let sent = world.sent_docs().len();
    let mut old = Signer::open(env(store), world.keyring()).await.unwrap();
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::RecordsBehind { version: own })
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_take_back_after_a_rollback_alarm_leaves_a_newer_own_backup_behind() {
    // While handing over, a rollback alarm shows an older generation's copy well above the
    // mark, and the user clears it. The new signer wins without its backup, and a backup of
    // this install's own, newer than the version handed over, is on the Homeserver. The
    // take-back that follows is signed just above the new signer's version, so that backup
    // shows the records behind once it has won, and it is never written over (Dispatch spec
    // 4.3; wire 3.12, 3.13).
    let world = World::new();
    let (mut old, _store, target, service, router) = moved_to_generation_two(&world).await;
    let env = |store: Arc<MemoryStore>| {
        let mut env = world.env(store);
        env.transport = router.clone();
        env
    };
    old.hand_over_to(&asks(&target.keys), confirmed())
        .await
        .unwrap();
    let handed = old.identity_doc().unwrap().unwrap();
    let mut body = handed.body().clone();
    body.generation = 1;
    body.version = handed.version() + 5;
    body.signer = [0x99; 16];
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    service.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(older.signed()).unwrap(),
    });
    assert!(matches!(
        old.resume().await.unwrap_err(),
        SignerError::Alarm(Alert::Rollback { .. })
    ));
    let occurrence = old
        .alert_occurrences()
        .into_iter()
        .find(|o| matches!(o.alert, Alert::Rollback { .. }))
        .unwrap();
    old.clear_alert(&occurrence).await.unwrap();

    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    drop(
        receive(env(Arc::new(MemoryStore::new())), &target, empty_vault())
            .await
            .unwrap(),
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    let own = handed.version() + 3;
    let backup = install_backup(
        &world.key,
        &handed,
        own,
        world.backup().account_created(),
        std::slice::from_ref(&target.cert),
        handed.hash(),
        old.install_id(),
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, backup.clone());

    let back = old.take_back(confirmed()).await.unwrap();
    assert_eq!(back.version(), handed.version() + 2);
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
    assert_eq!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Refused(Refusal::RecordsBehind { version: own })
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
}

#[tokio::test]
async fn test_take_back_carries_an_earlier_time() {
    // The user picks an earlier time for a removed app; the hand-over waits until a version
    // carries it, then goes out, and the new signer is lost before its backup. The old install
    // takes the identity back: its version carries the earlier time, and the Dispatch takes
    // it, also when the take-back stops after any of its commits and goes on after a restart
    // (Dispatch spec 12.2; Dispatch wire 3.12).
    let day = 86_400_000;
    let (first, earlier) = (START_MS + day - 3_600_000, START_MS + day / 2);
    let mut covered = 0;
    for n in 1..=24 {
        let world = World::new();
        let mut s = setup(&world).await;
        let other = App::with_keys(
            AppKeys::from_secrets([5; 32], [6; 32]),
            &["notes"],
            None,
            [8; 32],
        );
        let other_id = approved(&world, &mut s.old, &other).await.app_id();
        world.clock.advance_ms(day);
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        s.old
            .revoke(other_id, Some(first), confirmed())
            .await
            .unwrap_err();
        s.old
            .revoke(other_id, Some(earlier), confirmed())
            .await
            .unwrap_err();
        s.old.resume().await.unwrap();
        s.old.run_due().await.unwrap();
        s.hand_over().await.unwrap();
        *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        let new = receive(
            world.env(Arc::new(MemoryStore::new())),
            &s.target,
            empty_vault(),
        )
        .await
        .unwrap();
        drop(new);
        *world.homeserver.failing_path.lock().unwrap() = None;
        let Setup { old, old_store, .. } = s;
        drop(old);
        let store = Arc::new(pubky_dispatch_client::store::FaultStore::new(
            old_store.clone(),
            pubky_dispatch_client::store::Fault::StopAfter(n),
        ));
        let mut old = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let _ = old.take_back(confirmed()).await;
        let stopped = store.stopped();
        drop(old);
        let mut old = Signer::open(world.env(old_store), world.keyring())
            .await
            .unwrap();
        if old.resume().await.is_err() || old.status() != SignerStatus::Signing {
            old.take_back(confirmed()).await.unwrap();
        }
        let held = world.dispatch.identity_doc().unwrap();
        assert_eq!(held.body().signer, old.install_id(), "stop {n}");
        assert!(
            held.body()
                .removed
                .iter()
                .any(|r| r.app_id == other_id && r.distrust_from == earlier),
            "stop {n}: {:?}",
            held.body().removed
        );
        assert_eq!(world.backup().identity_doc().signed(), held.signed());
        covered = n;
        if !stopped {
            break;
        }
    }
    assert!(covered > 1);
}

#[tokio::test]
async fn test_hand_over_homeserver_conflict_leaves_a_newer_own_backup_behind() {
    // The new signer's take-over (`v + 1`) is backed up but not yet published, and its
    // records are kept as they are then. It goes on to sign `v + 2`, whose backup is written
    // but whose delivery fails, and the kept records come back. The old signer's abort, also
    // at `v + 2`, then sits on the Homeserver's `identity.json`: the alarm is raised. Once the
    // abort is gone and the user clears the alarm, the backup at `v + 2` shows the records
    // behind and is never written over (Dispatch spec 4.3, 12.8; wire 3.13).
    use pubky_dispatch_core::records::abort_body;
    use pubky_dispatch_signer::Source;

    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (ab_body, _) = abort_body(&s.handed).unwrap();
    let ab_doc = IdentityDoc::sign(&world.key, ab_body).unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = empty_vault();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    new.resume().await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let mark = new.identity_doc().unwrap().unwrap();
    assert_eq!(world.backup().identity_doc().signed(), mark.signed());
    let ns = signer_namespace(&world.key.public());
    let kept = store.scan(&ns, b"", None, 10).unwrap();

    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    new.set_record_max_age(Some(60)).await.unwrap_err();
    drop(new);
    let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    assert_eq!(world.backup().identity_doc().version(), ab_doc.version());
    let snapshot = Arc::new(MemoryStore::new());
    let mut batch = WriteBatch::new();
    for (key, value) in kept {
        batch.put(&ns, key, value).unwrap();
    }
    snapshot.commit(batch).unwrap();
    let mut new = Signer::open(world.env(snapshot), IdentityKeyring::open(vault).unwrap())
        .await
        .unwrap();
    assert_eq!(new.identity_doc().unwrap().unwrap().signed(), mark.signed());

    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(ab_doc.signed()).unwrap());
    let alert = Alert::Equivocation {
        source: Source::Homeserver,
        version: ab_doc.version(),
    };
    assert_eq!(
        new.resume().await.unwrap_err(),
        SignerError::Alarm(alert.clone())
    );
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(mark.signed()).unwrap());
    let occurrence = new
        .alert_occurrences()
        .into_iter()
        .find(|o| o.alert == alert)
        .unwrap();
    new.clear_alert(&occurrence).await.unwrap();
    let sent = world.sent_docs().len();
    assert_eq!(
        new.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Refused(Refusal::RecordsBehind {
            version: ab_doc.version()
        })
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_hand_over_carries_an_app_id_held_apart() {
    // The old signer's records hold apart an App ID a recovery couldn't refuse. The hand-over
    // revokes it with the rest, so the new signer keeps it revoked for good and its backup
    // revokes it too (Dispatch spec 12.2; wire 3.12, 3.13).
    let world = World::new();
    let s = setup(&world).await;
    drop(s.old);
    let held_apart = [0x0d; 16];
    let ns = signer_namespace(&IdentityKey::from_secret(SECRET).public());
    let mut records: serde_json::Value =
        serde_json::from_slice(&s.old_store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    records["withheld_removals"] = json!([held_apart]);
    let mut batch = WriteBatch::new();
    batch
        .put(&ns, b"state", serde_json::to_vec(&records).unwrap())
        .unwrap();
    s.old_store.commit(batch).unwrap();
    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    old.hand_over_to(&asks(&s.target.keys), confirmed())
        .await
        .unwrap();
    let store = Arc::new(MemoryStore::new());
    let new = receive(world.env(store.clone()), &s.target, empty_vault())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    let records: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    let tombstones: Vec<[u8; 16]> = serde_json::from_value(records["tombstones"].clone()).unwrap();
    assert!(tombstones.contains(&held_apart));
    assert!(world.backup().revoked_apps().contains(&held_apart));
}

#[tokio::test]
async fn test_hand_over_publication_keeping_a_removal_waits_for_the_backup_read_back() {
    // After a take-over, an older signed copy on the Homeserver removes an app the take-over
    // lists. Publishing again keeps that removal, so the backup is written again first; its
    // write goes through but the read back that confirms it fails. Nothing is written over
    // the copy until the backup is confirmed (Dispatch spec 12.8; wire 3.12, 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    approved(&world, &mut s.old, &other).await;
    s.hand_over().await.unwrap();
    let mut new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    let mark = new.identity_doc().unwrap().unwrap();
    assert_eq!(world.published().unwrap().hash(), mark.hash());
    let id = other.keys.app_id_bytes();
    let mut body = mark.body().clone();
    body.version -= 2;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: id,
        distrust_from: START_MS - 3_600_000,
    });
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let hs = Arc::clone(&world.homeserver);
    *world.homeserver.after_put.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        Box::new(move || {
            *hs.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        }),
    ));
    let _ = new.run_due().await;
    assert!(world.backup().revoked_apps().contains(&id));
    assert_eq!(world.published().unwrap().hash(), older.hash());
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    let _ = new.run_due().await;
    assert_ne!(world.published().unwrap().hash(), older.hash());
}

#[tokio::test]
async fn test_hand_over_publication_keeping_a_removal_waits_for_a_read_back_that_holds_it() {
    // As above, but the read back finds the backup written before, of the same version and
    // without the removal kept. That doesn't confirm the backup: nothing is written over the
    // copy until a read back holds the removal (Dispatch spec 12.8; wire 3.12, 3.13).
    let world = World::new();
    let mut s = setup(&world).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    approved(&world, &mut s.old, &other).await;
    s.hand_over().await.unwrap();
    let mut new = receive(
        world.env(Arc::new(MemoryStore::new())),
        &s.target,
        empty_vault(),
    )
    .await
    .unwrap();
    let mark = new.identity_doc().unwrap().unwrap();
    let id = other.keys.app_id_bytes();
    let mut body = mark.body().clone();
    body.version -= 2;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: id,
        distrust_from: START_MS - 3_600_000,
    });
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let previous = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    assert_eq!(world.backup().identity_doc().hash(), mark.hash());
    assert!(!world.backup().revoked_apps().contains(&id));
    let hs = Arc::clone(&world.homeserver);
    *world.homeserver.after_put.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        Box::new(move || hs.set(SIGNER_BACKUP_PATH, previous)),
    ));
    let _ = new.run_due().await;
    assert!(!world.backup().revoked_apps().contains(&id));
    assert_eq!(world.published().unwrap().hash(), older.hash());
    assert!(new.alerts().contains(&Alert::BackupNotWritten));
    let _ = new.run_due().await;
    assert!(world.backup().revoked_apps().contains(&id));
    assert_ne!(world.published().unwrap().hash(), older.hash());
}

#[tokio::test]
async fn test_hand_over_is_sealed_only_for_a_listed_apps_request_with_a_one_time_key() {
    let world = World::new();
    let mut s = setup(&world).await;
    let same_id = AppKeys::from_secrets([3; 32], [44; 32]);
    assert_eq!(same_id.app_id_bytes(), s.app_id());
    let asks_for_none = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    )
    .request;
    let mut key_changed = asks(&s.target.keys);
    key_changed.sig = asks_with(&s.target.keys, HandoverKey::from_secret([23; 32]).public()).sig;

    let refused = s.old.hand_over_to(&asks_for_none, confirmed()).await;
    assert_eq!(refused, Err(Refusal::NoHandOverAsked.into()));
    for (request, at) in [
        (key_changed, AppRequestStep::Request),
        (asks(&same_id), AppRequestStep::ListedKeys),
    ] {
        let refused = s.old.hand_over_to(&request, confirmed()).await.unwrap_err();
        assert!(
            matches!(&refused, SignerError::Refused(Refusal::AppRequest { step, .. }) if *step == at),
            "{at:?}: {refused:?}"
        );
    }
    assert_eq!(s.old.status(), SignerStatus::Signing);
    assert_eq!(puts(&world, "/handover"), 0);

    s.hand_over().await.unwrap();
    assert_eq!(world.dispatch.stored_handover(), Some(s.app_id()));
}

#[tokio::test]
async fn test_take_over_opens_only_with_the_one_time_key_it_asked_with() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let sends = puts(&world, "/identity");
    let bundle_key = HandoverKey::from_secret(s.target.keys.bundle_secret());
    let earlier = HandoverKey::from_secret([23; 32]);
    for (name, key) in [("the bundle key", bundle_key), ("an earlier key", earlier)] {
        let another = OneTimeVault::holding(key);
        let env = world.env(store.clone());
        let refused = Signer::receive_hand_over(env, &s.target, another, vault.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(refused, SignerError::InvalidData(_)),
            "{name}: {refused:?}"
        );
        assert!(!holds_records(&store).await, "{name}");
        assert!(!vault_holds(&vault), "{name}");
    }
    assert_eq!(puts(&world, "/identity"), sends, "nothing sent");

    let new = receive(world.env(store), &s.target, vault.clone())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert!(vault_holds(&vault));
}

#[tokio::test]
async fn test_take_over_that_ends_deletes_its_one_time_key() {
    // It wins, check 3 refuses it, or an abort that won cancels it. The latter two end only
    // once the key can be deleted: until then the next start finds the same end.
    for end in ["won", "stale", "cancelled"] {
        let world = World::new();
        let mut s = setup(&world).await;
        s.hand_over().await.unwrap();
        let (store, vault, one_time) = (
            Arc::new(MemoryStore::new()),
            empty_vault(),
            one_time_vault(),
        );
        let identity = world.key.public();
        if end == "stale" {
            world.dispatch.lose_identity();
        }
        if end == "cancelled" {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/identity".into(),
                after: 0,
            });
            let env = world.env(store.clone());
            Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
                .await
                .unwrap_err();
            assert!(!one_time.is_empty(), "kept while nothing is decided");
            s.old.abort_hand_over(confirmed()).await.unwrap();
        }
        let refusal = match end {
            "won" => None,
            "stale" => Some(Refusal::StaleHandOver),
            _ => Some(Refusal::TakeOverCancelled),
        };
        if refusal.is_some() {
            *one_time.failing_deletes.lock().unwrap() = true;
            let env = world.env(store.clone());
            let locked = if end == "stale" {
                Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone()).await
            } else {
                Signer::resume_take_over(env, identity, one_time.clone(), vault.clone()).await
            };
            assert_eq!(locked.unwrap_err(), one_time_key_locked(), "{end}");
            assert!(holds_records(&store).await, "{end}");
            *one_time.failing_deletes.lock().unwrap() = false;
        }
        let env = world.env(store.clone());
        let ended = if refusal.is_none() {
            Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone()).await
        } else {
            Signer::resume_take_over(env, identity, one_time.clone(), vault.clone()).await
        };
        assert_eq!(
            ended.map(drop),
            refusal
                .clone()
                .map_or(Ok(()), |refusal| Err(refusal.into())),
            "{end}"
        );
        assert!(one_time.is_empty(), "{end}");
        assert_eq!(vault_holds(&vault), refusal.is_none(), "{end}");
        assert_eq!(holds_records(&store).await, refusal.is_none(), "{end}");
    }
}

/// Where the end of a take-over that check 3 refused, or that an abort cancelled, stops.
#[derive(Clone, Copy, Debug, PartialEq)]
enum EndStops {
    /// The records couldn't say that it ended.
    EndNotKept,
    /// They say so, and the one-time key couldn't be deleted.
    KeyNotDeleted,
    /// The one-time key is deleted, and the records couldn't be.
    RecordsNotDeleted,
}

#[tokio::test]
async fn test_take_over_that_ended_is_finished_after_a_stop() {
    let refused = |refusal: Refusal| SignerError::Refused(refusal);
    for cancelled in [false, true] {
        for stop in [
            EndStops::EndNotKept,
            EndStops::KeyNotDeleted,
            EndStops::RecordsNotDeleted,
        ] {
            let label = format!("{stop:?}, cancelled {cancelled}");
            let world = World::new();
            let mut s = setup(&world).await;
            s.hand_over().await.unwrap();
            let store = FlakyStore::new(Arc::new(MemoryStore::new()));
            let (vault, one_time) = (empty_vault(), one_time_vault());
            let stopped_at = if cancelled { "/identity" } else { "/apps" };
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: stopped_at.into(),
                after: 0,
            });
            let env = world.env(store.clone());
            Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
                .await
                .unwrap_err();
            s.old.abort_hand_over(confirmed()).await.unwrap();
            let end = if cancelled {
                Refusal::TakeOverCancelled
            } else {
                Refusal::StaleHandOver
            };
            let resume = || {
                let env = world.env(store.clone());
                Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
            };
            let before = snapshot(&world, &store.inner);

            let failure = match stop {
                EndStops::EndNotKept => {
                    store.fail_after(Some(0));
                    SignerError::Store(StoreError::Unavailable)
                }
                EndStops::KeyNotDeleted => {
                    *one_time.failing_deletes.lock().unwrap() = true;
                    one_time_key_locked()
                }
                EndStops::RecordsNotDeleted => {
                    store.fail_after(Some(1));
                    SignerError::Store(StoreError::Unavailable)
                }
            };
            assert_eq!(resume().await.unwrap_err(), failure, "{label}");
            store.fail_after(None);
            *one_time.failing_deletes.lock().unwrap() = false;
            let kept = snapshot(&world, &store.inner);
            assert_eq!(kept == before, stop == EndStops::EndNotKept, "{label}");
            let key_deleted = stop == EndStops::RecordsNotDeleted;
            assert_eq!(one_time.is_empty(), key_deleted, "{label}");

            // Any other start shows the take-over still, and changes and sends nothing.
            let requests = world.transport.requests().len();
            let mut opened = Signer::open(world.env(store.clone()), world.keyring())
                .await
                .unwrap();
            assert_eq!(opened.status(), SignerStatus::TakingOver, "{label}");
            let waits = refused(Refusal::TakingOver);
            assert_eq!(opened.resume().await.unwrap_err(), waits, "{label}");
            assert_eq!(opened.run_due().await.unwrap_err(), waits, "{label}");
            let in_progress = refused(Refusal::FlowInProgress);
            let change = opened.set_record_max_age(Some(60)).await;
            assert_eq!(change.unwrap_err(), in_progress, "{label}");
            let revoked = opened.revoke(s.app_id(), None, confirmed()).await;
            assert_eq!(revoked.unwrap_err(), waits, "{label}");
            // Check 3 comes before any version is kept here, and a loss is declared on one.
            let no_loss = if cancelled {
                waits
            } else {
                refused(Refusal::NotSetUp)
            };
            let lost = opened
                .declare_provider_loss("https://recovery.example", confirmed())
                .await;
            assert_eq!(lost.unwrap_err(), no_loss, "{label}");
            assert_eq!(
                opened.restore(confirmed()).await.unwrap_err(),
                in_progress,
                "{label}"
            );
            opened.close().await.unwrap();
            let set_up = refused(Refusal::AlreadySetUp);
            let new = Signer::restore_new(world.env(store.clone()), world.keyring(), confirmed());
            assert_eq!(new.await.unwrap_err(), set_up, "{label}");
            let survey =
                Signer::survey_key_recovery_new(world.env(store.clone()), world.keyring()).await;
            assert_eq!(survey.unwrap_err(), set_up, "{label}");
            let discarded = RecordsDiscarded::shown_and_confirmed();
            let env = world.env(store.clone());
            let over = Signer::restore_over_unusable(env, world.keyring(), discarded).await;
            assert_eq!(over.unwrap_err(), set_up, "{label}");
            assert_eq!(world.transport.requests().len(), requests, "{label}");
            assert_eq!(snapshot(&world, &store.inner), kept, "{label}");

            // Its own call ends it, with the one-time key or without, and says why it ended.
            // Only a take-over not known to have ended asks the Dispatch again.
            assert_eq!(resume().await.unwrap_err(), refused(end), "{label}");
            let asked = world.transport.requests().len() > requests;
            assert_eq!(asked, stop == EndStops::EndNotKept, "{label}");
            assert!(one_time.is_empty(), "{label}");
            assert!(!holds_records(&store.inner).await, "{label}");
            assert!(!vault_holds(&vault), "{label}");
            let nothing = refused(Refusal::NotSetUp);
            assert_eq!(resume().await.unwrap_err(), nothing, "{label}");
            s.old.set_record_max_age(Some(60)).await.unwrap();
            world.assert_no_version_sent_twice();
        }
    }
}

#[tokio::test]
async fn test_take_over_that_ended_gives_way_to_a_new_request() {
    // It ended, and its one-time key or its records couldn't be deleted. A new request replaces
    // the key, and its hand-over the records, without the earlier end being finished first.
    for key_deleted in [false, true] {
        let world = World::new();
        let mut s = setup(&world).await;
        s.hand_over().await.unwrap();
        let store = FlakyStore::new(Arc::new(MemoryStore::new()));
        let (vault, one_time) = (empty_vault(), one_time_vault());
        let start = || {
            let env = world.env(store.clone());
            Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
        };
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        start().await.unwrap_err();
        s.old.abort_hand_over(confirmed()).await.unwrap();
        *one_time.failing_deletes.lock().unwrap() = !key_deleted;
        store.fail_after(key_deleted.then_some(1));
        let env = world.env(store.clone());
        Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
            .await
            .unwrap_err();
        *one_time.failing_deletes.lock().unwrap() = false;
        store.fail_after(None);
        assert_eq!(one_time.is_empty(), key_deleted);
        assert!(holds_records(&store.inner).await);

        let again = asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());
        s.old.hand_over_to(&again, confirmed()).await.unwrap();
        let new = start().await.unwrap();
        assert_eq!(new.status(), SignerStatus::Signing);
        let first = new.identity_doc().unwrap().unwrap();
        assert_eq!(first.version(), s.handed.version() + 3);
        assert!(one_time.is_empty());
        world.assert_no_version_sent_twice();
    }
}

#[tokio::test]
async fn test_take_over_never_signs_at_the_version_of_the_one_it_replaces() {
    // The take-over signed its first delivery and couldn't send it. The old signer's records
    // then go back to before the hand-over, and it hands the same version over again, to the
    // key of a new request.
    let world = World::new();
    let mut s = setup(&world).await;
    let old_records = snapshot(&world, &s.old_store);
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = one_time_vault();
    let start = || {
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
    };
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    start().await.unwrap_err();
    let sends = puts(&world, "/identity");
    drop(s.old);
    replace(&world, &s.old_store, &old_records);
    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    let asked = new_handover_key(one_time.as_ref()).unwrap();
    old.hand_over_to(&asks_with(&s.target.keys, asked), confirmed())
        .await
        .unwrap();

    // Refused however often it is tried: the take-over kept, and what it signed, stay.
    let kept = snapshot(&world, &store);
    let stale = SignerError::Refused(Refusal::StaleHandOver);
    for _ in 0..2 {
        assert_eq!(start().await.unwrap_err(), stale);
        assert_eq!(snapshot(&world, &store), kept);
        assert_eq!(one_time.public(), Some(asked));
        assert_eq!(puts(&world, "/identity"), sends, "nothing signed or sent");
    }

    // The user calls it off, which signs a version above, and starts again.
    old.abort_hand_over(confirmed()).await.unwrap();
    let asked = new_handover_key(one_time.as_ref()).unwrap();
    old.hand_over_to(&asks_with(&s.target.keys, asked), confirmed())
        .await
        .unwrap();
    // The replacement keeps the version spent from the start, before it signs its own.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    start().await.unwrap_err();
    let handle = StoreHandle::inline(store.clone());
    let ns = signer_namespace(&world.key.public());
    let records = handle.get(&ns, b"state").await.unwrap().unwrap();
    let spent = format!("\"signed_through\":{}", s.handed.version() + 1);
    assert!(String::from_utf8_lossy(&records).contains(&spent));
    let env = world.env(store.clone());
    let new = Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
        .await
        .unwrap();
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), s.handed.version() + 3);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_over_never_signs_at_a_version_spent_two_take_overs_before() {
    // The first take-over signed its delivery and couldn't send it. The old signer called it
    // off, and the second one, from above, stopped before it signed. Then the service, the
    // Homeserver and the old signer all go back to before the first hand-over, and the version
    // it was built on is handed over again.
    let world = World::new();
    let mut s = setup(&world).await;
    let old_records = snapshot(&world, &s.old_store);
    let files = [IDENTITY_PATH, SIGNER_BACKUP_PATH].map(|path| {
        let file = world.homeserver.file(path).unwrap();
        (path, file)
    });
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = one_time_vault();
    let start = || {
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
    };
    let ask = || asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());
    let unreachable = |path: &str| DispatchFault::Unreachable {
        path: path.into(),
        after: 0,
    };
    world.dispatch.fail_next(unreachable("/identity"));
    start().await.unwrap_err();
    s.old.abort_hand_over(confirmed()).await.unwrap();
    s.old.hand_over_to(&ask(), confirmed()).await.unwrap();
    world.dispatch.fail_next(unreachable("/apps"));
    start().await.unwrap_err();

    drop(s.old);
    replace(&world, &s.old_store, &old_records);
    world.dispatch.set_back_to(&s.handed);
    for (path, file) in files {
        world.homeserver.set(path, file);
    }
    let mut old = Signer::open(world.env(s.old_store.clone()), world.keyring())
        .await
        .unwrap();
    old.hand_over_to(&ask(), confirmed()).await.unwrap();

    let (kept, sends) = (snapshot(&world, &store), puts(&world, "/identity"));
    let stale = SignerError::Refused(Refusal::StaleHandOver);
    for _ in 0..2 {
        assert_eq!(start().await.err(), Some(stale.clone()));
        assert_eq!(snapshot(&world, &store), kept);
        assert_eq!(puts(&world, "/identity"), sends, "nothing signed or sent");
    }

    // The old signer calls it off, and the next hand-over is above every version signed here.
    old.abort_hand_over(confirmed()).await.unwrap();
    old.hand_over_to(&ask(), confirmed()).await.unwrap();
    let new = start().await.unwrap();
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), s.handed.version() + 3);
}

#[tokio::test]
async fn test_take_over_never_signs_twice_at_a_version_of_another_generation() {
    // The take-over signed its first delivery at generation 2 and couldn't send it. The version
    // handed over next is of generation 3, and its number is that of the first hand-over, or
    // below it. Two bodies at one version are two, whatever their generations.
    for below in [0, 1] {
        let world = World::new();
        let (mut old, old_store, target, service, router) = moved_to_generation_two(&world).await;
        let handed = old.identity_doc().unwrap().unwrap();
        let old_records = snapshot(&world, &old_store);
        let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
        let one_time = one_time_vault();
        let env = |store: &Arc<MemoryStore>| {
            let mut env = world.env(store.clone());
            env.transport = router.clone();
            env
        };
        let start =
            || Signer::receive_hand_over(env(&store), &target, one_time.clone(), vault.clone());
        let ask = || asks_with(&target.keys, new_handover_key(one_time.as_ref()).unwrap());
        old.hand_over_to(&ask(), confirmed()).await.unwrap();
        service.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        start().await.unwrap_err();
        let spent = handed.version() + 1;

        drop(old);
        let mut later = handed.body().clone();
        later.version -= below;
        later.generation = 3;
        later.recovery_from = Some(2);
        let later = IdentityDoc::sign(&world.key, later).unwrap();
        let backup = backup_of(&world, &later);
        replace(&world, &old_store, &old_records);
        let prev = world.backup().identity_doc().hash();
        hold_as_own(&world, &old_store, &later, Some(prev));
        service.set_back_to(&later);
        let published = serde_json::to_vec(later.signed()).unwrap();
        world.homeserver.set(IDENTITY_PATH, published);
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
        let mut old = Signer::open(env(&old_store), world.keyring())
            .await
            .unwrap();
        old.hand_over_to(&ask(), confirmed()).await.unwrap();

        let kept = snapshot(&world, &store);
        let refused = start().await.err();
        let stale = SignerError::Refused(Refusal::StaleHandOver);
        assert_eq!(refused, Some(stale), "{below} below");
        assert_eq!(snapshot(&world, &store), kept, "{below} below");

        // Called off, which signs a version above, and handed over again.
        old.abort_hand_over(confirmed()).await.unwrap();
        old.hand_over_to(&ask(), confirmed()).await.unwrap();
        let first = start().await.unwrap().identity_doc().unwrap().unwrap();
        assert_eq!(first.generation(), 3);
        assert_eq!(first.version(), later.version() + 3);
        assert!(first.version() > spent);
    }
}

/// The version that [`ended_with_a_version_spent`] left behind, and where.
struct Spent {
    /// The new install's store, which holds no more than that version's number.
    store: Arc<MemoryStore>,
    version: u64,
    /// The old signer, opened again on records from before the first hand-over.
    old: Signer,
    target: ReceivingApp,
}

/// A take-over ended without winning, after it or the one it replaced signed a version that
/// was never sent: the second of two, refused by check 3 before it signed, or, with
/// `both_signed`, cancelled once it had. With `stopped`, the deletion of its records failed,
/// and a resume finished it. The service, the Homeserver and the old signer then went back to
/// before the first hand-over, so the next version anyone signs has a number spent already.
async fn ended_with_a_version_spent(world: &World, both_signed: bool, stopped: bool) -> Spent {
    let mut s = setup(world).await;
    let old_records = snapshot(world, &s.old_store);
    let files = [IDENTITY_PATH, SIGNER_BACKUP_PATH].map(|path| {
        let file = world.homeserver.file(path).unwrap();
        (path, file)
    });
    let store = FlakyStore::new(Arc::new(MemoryStore::new()));
    let (vault, one_time) = (empty_vault(), one_time_vault());
    for stopped_at in ["/identity", if both_signed { "/identity" } else { "/apps" }] {
        let ask = asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());
        s.old.hand_over_to(&ask, confirmed()).await.unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: stopped_at.into(),
            after: 0,
        });
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
            .await
            .unwrap_err();
        s.old.abort_hand_over(confirmed()).await.unwrap();
    }
    if !both_signed {
        world.dispatch.set_back_to(&s.handed);
    }

    let resume = || {
        let env = world.env(store.clone());
        Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
    };
    if stopped {
        store.fail_after(Some(1));
        let failed = SignerError::Store(StoreError::Unavailable);
        assert_eq!(resume().await.unwrap_err(), failed);
        store.fail_after(None);
        assert!(holds_records(&store.inner).await);
    }
    let end = if both_signed {
        Refusal::TakeOverCancelled
    } else {
        Refusal::StaleHandOver
    };
    assert_eq!(resume().await.unwrap_err(), SignerError::Refused(end));
    assert!(!holds_records(&store.inner).await);
    assert!(one_time.is_empty() && !vault_holds(&vault));

    drop(s.old);
    replace(world, &s.old_store, &old_records);
    world.dispatch.set_back_to(&s.handed);
    for (path, file) in files {
        world.homeserver.set(path, file);
    }
    let old = Signer::open(world.env(s.old_store), world.keyring())
        .await
        .unwrap();
    Spent {
        store: store.inner.clone(),
        version: s.handed.version() + if both_signed { 3 } else { 1 },
        old,
        target: s.target,
    }
}

#[tokio::test]
async fn test_take_over_never_signs_at_a_version_spent_by_one_that_ended() {
    for (both_signed, stopped) in [(false, false), (false, true), (true, false), (true, true)] {
        let label = format!("both signed {both_signed}, stopped {stopped}");
        let world = World::new();
        let mut s = ended_with_a_version_spent(&world, both_signed, stopped).await;
        let (vault, one_time) = (empty_vault(), one_time_vault());
        let start = || {
            let env = world.env(s.store.clone());
            Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
        };
        let ask = || asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());

        // Refused while its first delivery isn't above that version, with nothing changed. The
        // old signer calls it off each time, which signs a version above, and hands over again.
        let mut refused = 0;
        let new = loop {
            s.old.hand_over_to(&ask(), confirmed()).await.unwrap();
            let (kept, sends) = (snapshot(&world, &s.store), puts(&world, "/identity"));
            let error = match start().await {
                Ok(new) => break new,
                Err(error) => error,
            };
            let stale = SignerError::Refused(Refusal::StaleHandOver);
            assert_eq!(error, stale, "{label}");
            assert_eq!(snapshot(&world, &s.store), kept, "{label}");
            assert_eq!(puts(&world, "/identity"), sends, "{label}");
            refused += 1;
            s.old.abort_hand_over(confirmed()).await.unwrap();
        };
        assert_eq!(refused, if both_signed { 2 } else { 1 }, "{label}");
        let first = new.identity_doc().unwrap().unwrap();
        assert_eq!(first.version(), s.version + 2, "{label}");
    }
}

#[tokio::test]
async fn test_restore_new_signs_above_a_version_spent_by_a_take_over_that_ended() {
    let world = World::new();
    let s = ended_with_a_version_spent(&world, false, false).await;
    let new = Signer::restore_new(world.env(s.store), world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    let own = new.identity_doc().unwrap().unwrap();
    assert_eq!(own.version(), s.version + 1);
}

#[tokio::test]
async fn test_key_recovery_signs_above_a_version_spent_by_a_take_over_that_ended() {
    // With no backup, the identity key alone goes on from the service's copy.
    let world = World::new();
    let s = ended_with_a_version_spent(&world, false, false).await;
    let files = &world.homeserver.files;
    files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
    let env = || world.env(s.store.clone());
    let shown = Signer::survey_key_recovery_new(env(), world.keyring())
        .await
        .unwrap();
    let key = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    let before = world.sent_docs().len();
    let new = Signer::restore_new(env(), world.keyring(), key)
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    let own = &world.sent_docs()[before];
    assert_eq!(own.body().signer, new.install_id());
    assert_eq!(own.version(), s.version + 1);
}

#[tokio::test]
async fn test_take_over_signing_signs_above_a_version_spent_by_a_take_over_that_ended() {
    let world = World::new();
    let s = ended_with_a_version_spent(&world, false, false).await;
    let env = world.env(s.store);
    let new = Signer::take_over_signing(env, world.keyring(), UserAction::started())
        .await
        .unwrap();
    assert!(!new.records_replaced);
    assert_eq!(new.signer.status(), SignerStatus::Signing);
    let own = new.signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.version(), s.version + 1);
}

#[tokio::test]
async fn test_restore_own_signs_above_a_version_spent_by_a_take_over_that_ended() {
    let world = World::new();
    let s = ended_with_a_version_spent(&world, false, false).await;
    let (env, named) = (world.env(s.store), s.old.install_id());
    let new = Signer::restore_own(env, world.keyring(), named, UserAction::started())
        .await
        .unwrap();
    assert_eq!(new.signer.status(), SignerStatus::Signing);
    let own = new.signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.version(), s.version + 1);
}

#[tokio::test]
async fn test_provider_loss_with_key_signs_above_a_version_spent_by_a_take_over_that_ended() {
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch};

    let origin = "https://recovery.example";
    let world = World::new();
    let s = ended_with_a_version_spent(&world, false, false).await;
    let service =
        ScriptedDispatch::unenrolled_at(&world.key, [0x5e; 32], Arc::clone(&world.clock), origin);
    let router = Arc::new(Router::new());
    router.add_dispatch(origin, &service);
    let env = || {
        let mut env = world.env(s.store.clone());
        env.transport = router.clone();
        env
    };
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), origin)
        .await
        .unwrap();
    let key = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    let new = Signer::declare_provider_loss_with_key(env(), world.keyring(), key)
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    let own = service.identity_doc().unwrap();
    assert_eq!((own.generation(), own.version()), (2, s.version + 1));
}

#[tokio::test]
async fn test_spent_version_that_does_not_read_never_holds_the_identity_key_back() {
    // A hand-over is refused, since nothing says what this install signed. Whoever holds the
    // identity key signs here all the same.
    let world = World::new();
    let mut s = ended_with_a_version_spent(&world, false, false).await;
    let mut damaged = snapshot(&world, &s.store);
    assert_eq!(damaged.len(), 1);
    damaged[0].1 = b"{".to_vec();
    replace(&world, &s.store, &damaged);
    s.old
        .hand_over_to(&asks(&s.target.keys), confirmed())
        .await
        .unwrap();
    let refused = receive(world.env(s.store.clone()), &s.target, empty_vault()).await;
    assert!(matches!(
        refused.err(),
        Some(SignerError::Records(RecordsFault::Damaged(_)))
    ));
    assert_eq!(snapshot(&world, &s.store), damaged);

    let env = world.env(s.store);
    let new = Signer::take_over_signing(env, world.keyring(), UserAction::started())
        .await
        .unwrap();
    assert_eq!(new.signer.status(), SignerStatus::Signing);
}

/// An install that handed the identity over once an abort it had signed lost.
struct PastAnAbort {
    store: Arc<MemoryStore>,
    /// The version of that abort, which the new signer never saw: its own is just below.
    abort: u64,
    new: Signer,
    target: ReceivingApp,
}

/// The old signer signs an abort that doesn't arrive, and the new signer's take-over wins. The
/// old one then finds the proof, and deletes its key and its records. With `stopped`, the
/// store fails once it says that they go: the records are left, and the key is gone.
async fn handed_over_past_an_abort(world: &World, stopped: bool) -> PastAnAbort {
    let mut s = setup(world).await;
    s.hand_over().await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    s.old.abort_hand_over(confirmed()).await.unwrap_err();
    let abort = world.sent_docs().last().unwrap().version();
    let env = world.env(Arc::new(MemoryStore::new()));
    let new = receive(env, &s.target, empty_vault()).await.unwrap();
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version() + 1, abort);

    drop(s.old);
    let store = Arc::new(Failing {
        inner: s.old_store.clone(),
        left: Mutex::new(stopped.then_some(1)),
    });
    let mut old = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    let ended = if stopped {
        SignerError::Store(StoreError::Unavailable)
    } else {
        SignerError::HandedOver {
            install: new.install_id(),
        }
    };
    assert_eq!(old.resume().await.unwrap_err(), ended);
    assert!(!vault_holds(&world.vault));
    assert_eq!(holds_records(&s.old_store).await, stopped);
    PastAnAbort {
        store: s.old_store,
        abort,
        new,
        target: s.target,
    }
}

/// The new signer hands the identity back to the install that signed the abort. Its first
/// delivery would have that abort's number: it is refused with nothing changed, and accepted
/// from above once the new signer called it off.
async fn handed_back(world: &World, s: &mut PastAnAbort) {
    let ask = asks(&s.target.keys);
    s.new.hand_over_to(&ask, confirmed()).await.unwrap();
    let kept = snapshot(world, &s.store);
    let start = || receive(world.env(s.store.clone()), &s.target, world.vault.clone());
    let stale = SignerError::Refused(Refusal::StaleHandOver);
    assert_eq!(start().await.err(), Some(stale));
    assert_eq!(snapshot(world, &s.store), kept);

    s.new.abort_hand_over(confirmed()).await.unwrap();
    s.new.hand_over_to(&ask, confirmed()).await.unwrap();
    let back = start().await.unwrap();
    assert_eq!(back.status(), SignerStatus::Signing);
    let first = back.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), s.abort + 2);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_hand_over_back_never_signs_at_the_version_of_an_abort_that_lost() {
    let world = World::new();
    let mut s = handed_over_past_an_abort(&world, false).await;
    handed_back(&world, &mut s).await;
}

#[tokio::test]
async fn test_restore_after_a_hand_over_signs_above_an_abort_that_lost() {
    // The new signer is lost, and the identity key comes back to the install that signed the
    // abort.
    for take_over in [false, true] {
        let world = World::new();
        let s = handed_over_past_an_abort(&world, false).await;
        drop(s.new);
        *world.vault.0.lock().unwrap() = Some(SECRET);
        let (env, keyring) = (world.env(s.store), world.keyring());
        let back = if take_over {
            Signer::take_over_signing(env, keyring, UserAction::started())
                .await
                .unwrap()
                .signer
        } else {
            Signer::restore_new(env, keyring, confirmed())
                .await
                .unwrap()
        };
        assert_eq!(back.status(), SignerStatus::Signing);
        let own = back.identity_doc().unwrap().unwrap();
        assert_eq!(own.version(), s.abort + 1, "take over {take_over}");
        world.assert_no_version_sent_twice();
    }
}

#[tokio::test]
async fn test_records_of_a_hand_over_waiting_for_deletion_keep_their_versions_spent() {
    // The old install stopped before its records went. They count as none, so every way back
    // starts new ones in their place, above what they signed.
    let world = World::new();
    let mut s = handed_over_past_an_abort(&world, true).await;
    handed_back(&world, &mut s).await;

    let world = World::new();
    let s = handed_over_past_an_abort(&world, true).await;
    *world.vault.0.lock().unwrap() = Some(SECRET);
    let left = snapshot(&world, &s.store);
    let env = world.env(s.store.clone());
    let restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let own = restored.identity_doc().unwrap().unwrap();
    assert_eq!(own.version(), s.abort + 1);
    world.assert_no_version_sent_twice();

    drop(restored);
    replace(&world, &s.store, &left);
    let env = world.env(s.store.clone());
    let set_up = Signer::create(env, world.keyring(), DISPATCH_ORIGIN).await;
    drop(set_up.unwrap());
    let records = snapshot(&world, &s.store);
    let (_, state) = records.iter().find(|(key, _)| key == b"state").unwrap();
    let state: serde_json::Value = serde_json::from_slice(state).unwrap();
    assert_eq!(state["signed_through"], s.abort);
}

#[tokio::test]
async fn test_hand_over_never_lowers_a_version_spent_before() {
    // The store keeps a higher version from before, or one that doesn't read, while this
    // install signs and hands the identity over. Neither gives way to what it signed, and
    // whoever holds the identity key signs here again.
    for (row, above) in [("40", Some(41)), ("{", None)] {
        let world = World::new();
        let mut s = setup(&world).await;
        let mut records = snapshot(&world, &s.old_store);
        records.push((b"spent".to_vec(), row.as_bytes().to_vec()));
        drop(s.old);
        replace(&world, &s.old_store, &records);
        s.old = Signer::open(world.env(s.old_store.clone()), world.keyring())
            .await
            .unwrap();
        s.hand_over().await.unwrap();
        let env = world.env(Arc::new(MemoryStore::new()));
        let new = receive(env, &s.target, empty_vault()).await.unwrap();
        let install = new.install_id();
        let ended = SignerError::HandedOver { install };
        assert_eq!(s.old.resume().await.unwrap_err(), ended);
        let kept = vec![(b"spent".to_vec(), row.as_bytes().to_vec())];
        assert_eq!(snapshot(&world, &s.old_store), kept, "row {row}");

        drop(s.old);
        *world.vault.0.lock().unwrap() = Some(SECRET);
        let env = world.env(s.old_store.clone());
        let back = Signer::restore_new(env, world.keyring(), confirmed())
            .await
            .unwrap();
        assert_eq!(back.status(), SignerStatus::Signing);
        let own = back.identity_doc().unwrap().unwrap();
        let first = new.identity_doc().unwrap().unwrap();
        assert_eq!(own.version(), above.unwrap_or(first.version() + 1), "{row}");
    }
}

#[tokio::test]
async fn test_take_over_that_ended_leaves_the_key_of_a_new_request() {
    // It ended with its one-time key still there, and the user asked again before the end was
    // finished: finishing it deletes the records, and not the key of the new request.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = one_time_vault();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let env = world.env(store.clone());
    Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
        .await
        .unwrap_err();
    s.old.abort_hand_over(confirmed()).await.unwrap();
    let resume = || {
        let env = world.env(store.clone());
        Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
    };
    *one_time.failing_deletes.lock().unwrap() = true;
    assert_eq!(resume().await.unwrap_err(), one_time_key_locked());
    *one_time.failing_deletes.lock().unwrap() = false;

    let asked = new_handover_key(one_time.as_ref()).unwrap();
    let cancelled = SignerError::Refused(Refusal::TakeOverCancelled);
    assert_eq!(resume().await.unwrap_err(), cancelled);
    assert!(!holds_records(&store).await);
    assert_eq!(one_time.public(), Some(asked));
}

/// The error of a vault that couldn't delete the one-time key.
fn one_time_key_locked() -> SignerError {
    SignerError::HandoverKey(VaultError("locked".into()).into())
}

#[tokio::test]
async fn test_take_over_that_won_waits_for_its_one_time_keys_deletion() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let (vault, one_time) = (empty_vault(), one_time_vault());
    *one_time.failing_deletes.lock().unwrap() = true;
    let env = world.env(store.clone());
    let locked = Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone()).await;
    assert_eq!(locked.unwrap_err(), one_time_key_locked());
    // The identity key is in its vault, so no alert says otherwise, and nothing is published.
    assert_eq!(*vault.0.lock().unwrap(), Some(SECRET));
    assert!(!new_alert_kept(&store).await);
    assert_eq!(world.published().unwrap().signed(), s.handed.signed());

    let sends = puts(&world, "/identity");
    let resume = || {
        let env = world.env(store.clone());
        Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
    };
    assert_eq!(resume().await.unwrap_err(), one_time_key_locked());
    *one_time.failing_deletes.lock().unwrap() = false;

    // A start as any other, which the identity's vault now allows, ends nothing: it doesn't
    // know the one-time key's vault.
    let kept = snapshot(&world, &store);
    let keyring = IdentityKeyring::open(vault.clone()).unwrap();
    let mut opened = Signer::open(world.env(store.clone()), keyring)
        .await
        .unwrap();
    assert_eq!(opened.status(), SignerStatus::TakingOver);
    let refused = SignerError::Refused(Refusal::TakingOver);
    assert_eq!(opened.resume().await.unwrap_err(), refused);
    assert_eq!(opened.run_due().await.unwrap_err(), refused);
    opened.close().await.unwrap();
    assert_eq!(snapshot(&world, &store), kept);
    assert!(!one_time.is_empty());

    let new = resume().await.unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert!(one_time.is_empty());
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(world.published().unwrap().signed(), first.signed());
    assert_eq!(puts(&world, "/identity"), sends, "nothing sent again");
}

/// The new signer stops at each of its commits in turn, with the effects before it made and
/// none after it: the next start finishes the take-over.
#[tokio::test]
async fn test_take_over_stopped_at_each_commit_is_finished_once() {
    let mut stops = Vec::new();
    for commits in 0.. {
        let world = World::new();
        let mut s = setup(&world).await;
        s.hand_over().await.unwrap();
        let store = FlakyStore::new(Arc::new(MemoryStore::new()));
        let (vault, one_time) = (empty_vault(), one_time_vault());
        let start = || {
            let env = world.env(store.clone());
            Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
        };
        store.fail_after(Some(commits));
        let stopped = start().await;
        store.fail_after(None);
        let finished = stopped.is_ok();
        let new = if let Ok(new) = stopped {
            new
        } else {
            let stop = (
                holds_records(&store.inner).await,
                vault_holds(&vault),
                one_time.is_empty(),
            );
            if stops.last() != Some(&stop) {
                stops.push(stop);
            }
            let env = world.env(store.clone());
            let identity = world.key.public();
            match Signer::resume_take_over(env, identity, one_time.clone(), vault.clone()).await {
                Err(SignerError::Refused(Refusal::NotSetUp)) => start().await.unwrap(),
                resumed => resumed.unwrap(),
            }
        };
        assert_eq!(new.status(), SignerStatus::Signing, "after {commits}");
        assert_eq!(*vault.0.lock().unwrap(), Some(SECRET));
        assert!(one_time.is_empty(), "after {commits} commits");
        let first = new.identity_doc().unwrap().unwrap();
        assert_eq!(first.version(), s.handed.version() + 1);
        assert_eq!(world.published().unwrap().signed(), first.signed());
        world.assert_no_version_sent_twice();
        if finished {
            break;
        }
    }
    // Whether the hand-over was saved, the identity key in its vault, the one-time key gone.
    let expected = [
        (false, false, false),
        (true, false, false),
        (true, true, true),
    ];
    assert_eq!(stops, expected);
}

#[tokio::test]
async fn test_take_over_on_a_restored_device_starts_again_with_a_new_key() {
    // The device is lost while the hand-over waits, and the app is restored from its backup on
    // another one: it has the app's keys, and neither the signer's records nor the one-time key.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = Arc::new(OneTimeVault::default());
    let start = || {
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
    };
    assert_eq!(
        start().await.unwrap_err(),
        SignerError::HandoverKey(KeyError::Missing)
    );

    let again = asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());
    let refused = start().await.unwrap_err();
    assert!(
        matches!(refused, SignerError::InvalidData(_)),
        "the hand-over at the Dispatch is the first request's: {refused:?}"
    );
    assert!(!holds_records(&store).await);
    assert_eq!(
        s.old.hand_over_to(&again, confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::HandingOver { to_app: s.app_id() })
    );
    s.old.abort_hand_over(confirmed()).await.unwrap();
    s.old.hand_over_to(&again, confirmed()).await.unwrap();

    let new = start().await.unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), s.handed.version() + 3);
    assert!(one_time.is_empty());
    assert!(matches!(
        s.old.resume().await.unwrap_err(),
        SignerError::HandedOver { .. }
    ));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_over_saved_is_replaced_only_once_its_one_time_key_is() {
    // The new signer signed its first delivery and couldn't send it. While its one-time key is
    // held, it finishes that take-over; after a new start replaced the key, the next hand-over
    // takes its place.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = one_time_vault();
    let start = || {
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
    };
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    start().await.unwrap_err();
    assert!(holds_records(&store).await);
    assert_eq!(
        start().await.unwrap_err(),
        SignerError::Refused(Refusal::AlreadySetUp)
    );

    let again = asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());
    let env = world.env(store.clone());
    let resumed =
        Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone()).await;
    assert_eq!(
        resumed.unwrap_err(),
        SignerError::HandoverKey(KeyError::Mismatch)
    );
    s.old.abort_hand_over(confirmed()).await.unwrap();
    s.old.hand_over_to(&again, confirmed()).await.unwrap();
    let new = start().await.unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    // Above every version the first take-over could have signed.
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), s.handed.version() + 3);
    assert!(one_time.is_empty());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_over_that_won_goes_on_after_a_new_start_replaced_its_key() {
    // It won and stored the identity key, but couldn't delete its one-time key, which a new
    // start then replaced. No other hand-over takes its place: it only has to end. The new key
    // isn't its own, and stays.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let one_time = one_time_vault();
    let start = || {
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
    };
    *one_time.failing_deletes.lock().unwrap() = true;
    assert_eq!(start().await.unwrap_err(), one_time_key_locked());
    *one_time.failing_deletes.lock().unwrap() = false;
    let (records, sends) = (snapshot(&world, &store), puts(&world, "/identity"));

    let waiting = new_handover_key(one_time.as_ref()).unwrap();
    let requests = world.transport.requests().len();
    assert_eq!(
        start().await.unwrap_err(),
        SignerError::Refused(Refusal::AlreadySetUp)
    );
    assert_eq!(world.transport.requests().len(), requests, "nothing asked");
    assert_eq!(snapshot(&world, &store), records);
    assert_eq!(*vault.0.lock().unwrap(), Some(SECRET));

    let env = world.env(store.clone());
    let new = Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault.clone())
        .await
        .unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert_eq!(one_time.public(), Some(waiting));
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), s.handed.version() + 1);
    assert_eq!(world.published().unwrap().signed(), first.signed());
    assert_eq!(puts(&world, "/identity"), sends, "nothing sent again");
}

#[tokio::test]
async fn test_resume_take_over_leaves_the_key_of_a_request_that_waits() {
    // The host calls it at a start with no take-over in progress, while an app request that
    // names a new one-time key waits for the current signer.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let (store, vault) = (Arc::new(MemoryStore::new()), empty_vault());
    let new = receive(world.env(store.clone()), &s.target, vault.clone())
        .await
        .unwrap();
    drop(new);
    let one_time = Arc::new(OneTimeVault::default());
    let waiting = new_handover_key(one_time.as_ref()).unwrap();
    *one_time.failing_deletes.lock().unwrap() = true;
    let env = world.env(store);
    let again = Signer::resume_take_over(env, world.key.public(), one_time.clone(), vault)
        .await
        .unwrap();
    assert_eq!(again.status(), SignerStatus::Signing);
    assert_eq!(one_time.public(), Some(waiting));
}

#[tokio::test]
async fn test_take_over_that_won_without_storing_the_key_is_replaced() {
    // The Dispatch took its delivery, but the identity's vault didn't take the key before the
    // one-time key was lost. The old signer takes the identity back, and the next hand-over
    // takes the place of the one that can't go on.
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let vault = Arc::new(Flaky {
        inner: Vault(Mutex::new(None)),
        failing: Mutex::new(true),
        failing_delete: Mutex::new(false),
    });
    let one_time = one_time_vault();
    let start = || {
        let env = world.env(store.clone());
        Signer::receive_hand_over(env, &s.target, one_time.clone(), vault.clone())
    };
    assert!(matches!(start().await.unwrap_err(), SignerError::Key(_)));
    *vault.failing.lock().unwrap() = false;
    let again = asks_with(&s.target.keys, new_handover_key(one_time.as_ref()).unwrap());

    s.old.resume().await.unwrap_err();
    let back = s.old.take_back(confirmed()).await.unwrap();
    s.old.hand_over_to(&again, confirmed()).await.unwrap();
    let new = start().await.unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    let first = new.identity_doc().unwrap().unwrap();
    assert_eq!(first.version(), back.version() + 1);
    assert!(one_time.is_empty());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_take_over_records_hold_no_secret() {
    let world = World::new();
    let mut s = setup(&world).await;
    s.hand_over().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    receive(world.env(store.clone()), &s.target, empty_vault())
        .await
        .unwrap_err();
    let ns = signer_namespace(&world.key.public());
    let records = store.scan(&ns, b"", None, 1000).unwrap();
    assert!(!records.is_empty(), "the take-over is kept");
    let one_time = one_time_vault().key.lock().unwrap().clone().unwrap();
    for secret in [*one_time.secret(), SECRET] {
        for spelled in [secret.to_vec(), b64(&secret).into_bytes()] {
            for (key, value) in &records {
                let holds = value.windows(spelled.len()).any(|part| part == spelled);
                assert!(!holds, "{}", String::from_utf8_lossy(key));
            }
        }
    }
}
