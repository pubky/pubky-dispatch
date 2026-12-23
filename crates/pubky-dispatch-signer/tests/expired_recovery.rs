//! A provider loss whose enrollment stayed unsent until its account observation expired
//! (Dispatch spec 12.6; Dispatch account binding 2.2 and 3): the signer renews it on a fresh
//! observation of the same account state, and keeps it in every other case.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, MemoryStore};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault, ScriptedDispatch};
use pubky_dispatch_client::transport::MockTransport;
use pubky_dispatch_client::{ClientError, Credentials, DispatchClient, StoreError, TransportError};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    ACCOUNT_OBSERVATION_VALIDITY_MS, Enrollment, EnrollmentBody, EnrollmentIntent, IDENTITY_PATH,
    IdentityDoc, IdentityPolicy, SIGNER_BACKUP_PATH,
};
use pubky_dispatch_signer::{
    Alert, Refusal, Signer, SignerError, SignerStatus, Source, UserConfirmed,
};

/// The service the signer recovers at.
const NEW_ORIGIN: &str = "https://recovery.example";
const NEW_SECRET: [u8; 32] = [0x5e; 32];
const ENROLL: &str = "/v1/enroll";

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

/// The world's transport reaches the service at [`NEW_ORIGIN`] and nothing else.
fn reach(world: &mut World, service: &Arc<ScriptedDispatch>) {
    let service = Arc::clone(service);
    world.transport = Arc::new(MockTransport::with_handler(move |request| {
        if request.origin == NEW_ORIGIN {
            service.handle(request)
        } else {
            Err(TransportError::Connect("the service is lost".into()))
        }
    }));
}

/// An account of the world's identity at [`NEW_ORIGIN`], not enrolled, in the store
/// `store_id`.
fn service(world: &World, store_id: [u8; 16]) -> Arc<ScriptedDispatch> {
    ScriptedDispatch::unenrolled_at_in_store(
        &world.key,
        NEW_SECRET,
        Arc::clone(&world.clock),
        NEW_ORIGIN,
        store_id,
    )
}

/// A provider loss declared at [`NEW_ORIGIN`], whose enrollment never arrived, at the instant
/// its observation expires.
async fn expired_recovery(store: Arc<MemoryStore>) -> (World, Arc<ScriptedDispatch>, Signer) {
    let mut world = World::new();
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    drop(signer);
    let service = service(&world, [1; 16]);
    reach(&mut world, &service);
    let mut signer = open(&world, store).await;
    service.fail_next(Fault::Unanswered {
        path: ENROLL.into(),
        after: 0,
    });
    let lost = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    assert!(lost.is_err());
    world.clock.advance_ms(ACCOUNT_OBSERVATION_VALIDITY_MS);
    (world, service, signer)
}

async fn open(world: &World, store: Arc<MemoryStore>) -> Signer {
    Signer::open(world.env(store), world.keyring())
        .await
        .unwrap()
}

/// `error` is the service's answer that the enrollment's observation expired.
fn expired(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Dispatch(ClientError::Dispatch { code: ErrorCode::Conflict, current, .. })
            if *current == serde_json::json!({ "binding": "expired" })
    )
}

fn answer_expired(service: &ScriptedDispatch) {
    service.fail_next(Fault::Error {
        path: ENROLL.into(),
        code: ErrorCode::Conflict,
        current: serde_json::json!({ "binding": "expired" }),
    });
}

/// The enrollments sent, in order, each once.
fn enrollments(world: &World) -> Vec<Enrollment> {
    let mut sent: Vec<Enrollment> = Vec::new();
    for request in world.transport.requests() {
        if request.path_and_query.ends_with(ENROLL) {
            let next =
                Enrollment::from_request(&request.body, &world.key.public(), &request.origin)
                    .unwrap();
            if sent.last() != Some(&next) {
                sent.push(next);
            }
        }
    }
    sent
}

/// How many times the signer observed its account.
fn observations(world: &World) -> usize {
    let requests = world.transport.requests();
    let accounts = requests
        .iter()
        .filter(|request| request.path_and_query.ends_with("/account"));
    accounts.count()
}

/// A run in which `service` answers the enrollment as expired, though it isn't: the signer
/// observes the account again, once, and the answer is the run's outcome.
async fn answered_expired(world: &World, service: &ScriptedDispatch, signer: &mut Signer) {
    let before = observations(world);
    answer_expired(service);
    let error = signer.resume().await.unwrap_err();
    assert!(expired(&error), "{error:?}");
    assert_eq!(observations(world), before + 1);
}

/// The recovery ended at `service`, delivered and published.
fn recovered(world: &World, service: &ScriptedDispatch, signer: &Signer) {
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().recovery_from, Some(doc.generation() - 1));
    assert_eq!(service.identity_doc().unwrap().hash(), doc.hash());
    assert_eq!(world.published().unwrap().hash(), doc.hash());
}

#[tokio::test]
async fn test_provider_loss_renews_an_expired_enrollment() {
    let store = Arc::new(MemoryStore::new());
    let (world, service, signer) = expired_recovery(store.clone()).await;
    drop(signer);
    let mut signer = open(&world, store).await;
    signer.resume().await.unwrap();
    recovered(&world, &service, &signer);
    assert!(signer.alerts().is_empty());
    let sent = enrollments(&world);
    assert_eq!(sent.len(), 2);
    let (old, new) = (sent[0].body(), sent[1].body());
    assert!(matches!(old.intent, EnrollmentIntent::Create { .. }));
    assert!(matches!(new.intent, EnrollmentIntent::Create { .. }));
    assert_ne!(old.nonce, new.nonce);
    assert_eq!(
        (&old.policy, &old.revoked_apps),
        (&new.policy, &new.revoked_apps)
    );
}

/// A provider loss at a service that takes no new account from this network for now (Dispatch
/// wire 9.4): the recovery stays as it is, and the next call goes on, with a renewed
/// enrollment where the signed one expired meanwhile.
#[tokio::test]
async fn test_provider_loss_refused_for_now_goes_on_by_itself() {
    for (wait_ms, sent) in [(60_000, 1), (ACCOUNT_OBSERVATION_VALIDITY_MS, 2)] {
        let mut world = World::new();
        let store = Arc::new(MemoryStore::new());
        let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        signer.resume().await.unwrap();
        drop(signer);
        let service = service(&world, [1; 16]);
        reach(&mut world, &service);
        let mut signer = open(&world, store).await;
        service.fail_next(Fault::Error {
            path: ENROLL.into(),
            code: ErrorCode::RateLimited,
            current: serde_json::Value::Null,
        });
        let refused = signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, SignerError::Dispatch(error) if error.code() == Some(ErrorCode::RateLimited)),
            "{refused:?}"
        );
        assert!(matches!(signer.status(), SignerStatus::Recovering { .. }));
        assert_eq!(enrollments(&world).len(), 1);
        world.clock.advance_ms(wait_ms);
        signer.run_due().await.unwrap();
        assert_eq!(enrollments(&world).len(), sent);
        recovered(&world, &service, &signer);
        assert!(signer.alerts().is_empty());
    }
}

#[tokio::test]
async fn test_provider_loss_goes_on_after_its_renewals_commit_failed() {
    for (fault, error) in [
        (StoreFault::FailBefore(1), StoreError::Unavailable),
        (StoreFault::FailAfter(1), StoreError::Unknown),
    ] {
        let store = Arc::new(MemoryStore::new());
        let (world, service, signer) = expired_recovery(store.clone()).await;
        drop(signer);
        // The renewed enrollment's commit is the first one of the call: only what the store
        // holds is sent.
        let faulty = Arc::new(FaultStore::new(store, fault));
        let mut signer = Signer::open(world.env(faulty), world.keyring())
            .await
            .unwrap();
        assert_eq!(signer.resume().await, Err(SignerError::Store(error)));
        assert_eq!(enrollments(&world).len(), 1);
        signer.resume().await.unwrap();
        assert_eq!(enrollments(&world).len(), 2);
        recovered(&world, &service, &signer);
    }
}

#[tokio::test]
async fn test_provider_loss_renews_an_expired_enrollment_once_a_run() {
    let (world, service, mut signer) = expired_recovery(Arc::new(MemoryStore::new())).await;
    answer_expired(&service);
    answer_expired(&service);
    let error = signer.resume().await.unwrap_err();
    assert!(expired(&error), "{error:?}");
    assert_eq!(enrollments(&world).len(), 2);
    signer.resume().await.unwrap();
    assert_eq!(enrollments(&world).len(), 2);
    recovered(&world, &service, &signer);
}

#[tokio::test]
async fn test_provider_loss_keeps_an_enrollment_its_fresh_observation_shows_as_current() {
    // The service answered the enrollment as expired, and its time then stepped back before
    // the expiry: the enrollment can still be applied, so none takes its place.
    let (world, service, mut signer) = expired_recovery(Arc::new(MemoryStore::new())).await;
    world
        .clock
        .set_ms(START_MS + ACCOUNT_OBSERVATION_VALIDITY_MS - 1);
    answered_expired(&world, &service, &mut signer).await;
    signer.resume().await.unwrap();
    assert_eq!(enrollments(&world).len(), 1);
    recovered(&world, &service, &signer);
}

/// The identity's own client of `service`, for the account created at `created`.
fn client(world: &World, service: &ScriptedDispatch, created: Option<u64>) -> DispatchClient {
    let client = DispatchClient::new(
        NEW_ORIGIN,
        world.key.public(),
        Credentials::Signer {
            identity: world.key.public(),
            key: Arc::new(world.key.clone()),
        },
        Some(service.service_key()),
        world.transport.clone(),
        world.clock.clone(),
    )
    .unwrap();
    match created {
        Some(created) => client.with_account_created(created).unwrap(),
        None => client,
    }
}

/// Another install of the identity enrolls at `service`.
async fn enroll_elsewhere(world: &World, service: &ScriptedDispatch) -> u64 {
    let client = client(world, service, None);
    let observation = client.observe_account().await.unwrap();
    let body = EnrollmentBody {
        identity: world.key.public(),
        origin: NEW_ORIGIN.into(),
        nonce: [80; 16],
        intent: EnrollmentIntent::Create {
            observation: observation.carried().clone(),
        },
        policy: IdentityPolicy::default(),
        identity_doc: None,
        revoked_apps: None,
    };
    let enrollment = Enrollment::sign(&world.key, body).unwrap();
    client.enroll(&enrollment).await.unwrap().created
}

/// What changed at the service since the user declared the loss there.
#[derive(Clone, Copy, Debug)]
enum Changed {
    Store,
    Created,
    Erased,
}

#[tokio::test]
async fn test_provider_loss_isnt_renewed_for_another_account_state() {
    for changed in [Changed::Store, Changed::Created, Changed::Erased] {
        let store = Arc::new(MemoryStore::new());
        let (mut world, mut there, signer) = expired_recovery(store.clone()).await;
        drop(signer);
        match changed {
            Changed::Store => {
                there = service(&world, [2; 16]);
                reach(&mut world, &there);
            }
            Changed::Created => {
                enroll_elsewhere(&world, &there).await;
            }
            Changed::Erased => {
                let created = enroll_elsewhere(&world, &there).await;
                let client = client(&world, &there, Some(created));
                client.erase(Some(created), None).await.unwrap();
                world.clock.advance_ms(1000);
            }
        }
        let mut signer = open(&world, store).await;
        let sent = enrollments(&world).len();
        for _ in 0..2 {
            answered_expired(&world, &there, &mut signer).await;
        }
        let origin = NEW_ORIGIN.to_owned();
        assert_eq!(signer.status(), SignerStatus::Recovering { origin });
        // The same enrollment, at most: no other was signed.
        assert!(enrollments(&world).len() <= sent + 1, "{changed:?}");
        // The user declares the loss again, for the account state the service has now.
        signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap();
        recovered(&world, &there, &signer);
    }
}

/// The account at [`NEW_ORIGIN`] in the world's store, created and erased by another install.
async fn erased_service(world: &mut World) -> Arc<ScriptedDispatch> {
    let service = service(world, [1; 16]);
    reach(world, &service);
    let created = enroll_elsewhere(world, &service).await;
    let client = client(world, &service, Some(created));
    client.erase(Some(created), None).await.unwrap();
    world.clock.advance_ms(1000);
    service
}

#[tokio::test]
async fn test_provider_loss_isnt_renewed_for_an_earlier_erasure() {
    // The loss was declared where an erasure had completed. A service whose record of it is
    // gone since still shows the same account state, and one that shows an earlier erasure went
    // back.
    for collected in [true, false] {
        let mut world = World::new();
        let (signer, store) = world.enrolled().await;
        drop(signer);
        let earlier = erased_service(&mut world).await;
        let later = erased_service(&mut world).await;
        assert!(earlier.erasure_record() < later.erasure_record());
        later.fail_next(Fault::Unanswered {
            path: ENROLL.into(),
            after: 0,
        });
        let mut signer = open(&world, store.clone()).await;
        let lost = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
        assert!(lost.is_err());
        drop(signer);
        world.clock.advance_ms(ACCOUNT_OBSERVATION_VALIDITY_MS);
        let there = if collected {
            service(&world, [1; 16])
        } else {
            earlier
        };
        reach(&mut world, &there);
        let mut signer = open(&world, store).await;
        let outcome = signer.resume().await;
        if collected {
            outcome.unwrap();
            assert_eq!(enrollments(&world).len(), 2);
            recovered(&world, &there, &signer);
        } else {
            let error = outcome.unwrap_err();
            assert!(expired(&error), "{error:?}");
            assert_eq!(enrollments(&world).len(), 1);
            assert_eq!(observations(&world), 1);
        }
    }
}

/// A provider loss declared in place, at the service that serves the account or, when it is
/// `lost`, holds only its mark. Its enrollment never arrived, and its observation just expired.
async fn expired_in_place(lost: bool) -> (World, Signer) {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    if lost {
        world.dispatch.lose_account();
    }
    world.dispatch.fail_next(Fault::Unanswered {
        path: ENROLL.into(),
        after: 0,
    });
    let declared = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await;
    assert!(declared.is_err());
    world.clock.advance_ms(ACCOUNT_OBSERVATION_VALIDITY_MS);
    (world, signer)
}

#[tokio::test]
async fn test_provider_loss_renews_an_expired_takeover() {
    let (world, mut signer) = expired_in_place(true).await;
    signer.resume().await.unwrap();
    // The first one set the account up.
    let sent = enrollments(&world);
    assert_eq!(sent.len(), 3);
    let taken = |at: usize| match sent[at].body().intent {
        EnrollmentIntent::Takeover { created, .. } => created,
        _ => panic!("no takeover"),
    };
    assert_eq!(taken(1), taken(2));
    assert_ne!(sent[1].body().nonce, sent[2].body().nonce);
    recovered(&world, &world.dispatch, &signer);
}

#[tokio::test]
async fn test_provider_loss_keeps_its_enrollment_at_an_existing_account() {
    // It carries no observation, so it doesn't expire: a service that says so is wrong, and may
    // still apply it. The signer neither asks for the account nor signs another one.
    let (world, mut signer) = expired_in_place(false).await;
    let observed = observations(&world);
    for _ in 0..2 {
        answer_expired(&world.dispatch);
        let error = signer.resume().await.unwrap_err();
        assert!(expired(&error), "{error:?}");
    }
    assert_eq!(observations(&world), observed);
    signer.resume().await.unwrap();
    let sent = enrollments(&world);
    assert_eq!(sent.len(), 2);
    let kept = &sent[1].body().intent;
    assert!(matches!(kept, EnrollmentIntent::Existing { .. }));
    recovered(&world, &world.dispatch, &signer);
}

#[tokio::test]
async fn test_provider_loss_waits_once_the_identity_was_erased_elsewhere() {
    // Another install erased the identity meanwhile, and the service forgot it: the account
    // is absent again, as when the loss was declared. The Homeserver's copy is gone too, with
    // the backup there or, as an erasure leaves it, without: nothing is signed, sent or
    // published without the user.
    for gone in [
        &[IDENTITY_PATH, SIGNER_BACKUP_PATH][..],
        &[IDENTITY_PATH][..],
    ] {
        let (world, service, mut signer) = expired_recovery(Arc::new(MemoryStore::new())).await;
        for path in gone {
            world.homeserver.files.lock().unwrap().remove(*path);
        }
        for _ in 0..2 {
            let missing = Refusal::HomeserverCopyMissing.into();
            assert_eq!(signer.resume().await, Err(missing));
        }
        assert_eq!(enrollments(&world).len(), 1);
        assert!(service.identity_doc().is_none());
        assert!(world.published().is_none());
        // The user confirms that no other install signs: that declaration goes by the records,
        // and its own enrollment is renewed without the copy.
        service.fail_next(Fault::Unanswered {
            path: ENROLL.into(),
            after: 0,
        });
        let declared = signer
            .declare_provider_loss_confirming_records(NEW_ORIGIN, confirmed())
            .await;
        assert!(declared.is_err());
        world.clock.advance_ms(ACCOUNT_OBSERVATION_VALIDITY_MS);
        signer.resume().await.unwrap();
        assert_eq!(enrollments(&world).len(), 3);
        recovered(&world, &service, &signer);
    }
}

#[tokio::test]
async fn test_provider_loss_stops_once_another_install_published() {
    // Another install signed a newer version meanwhile, which its document or its backup alone
    // shows: this one no longer signs for the identity, and nothing more is sent.
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        let (world, _, mut signer) = expired_recovery(Arc::new(MemoryStore::new())).await;
        let mine = signer.identity_doc().unwrap().unwrap();
        let theirs = world.other_install_version(&mine, [7; 16]);
        let file = if path == IDENTITY_PATH {
            serde_json::to_vec(theirs.signed()).unwrap()
        } else {
            backup_of(&world, &theirs, world.backup().account_created(), &[])
        };
        world.homeserver.set(path, file);
        let install = [7; 16];
        assert_eq!(
            signer.resume().await,
            Err(SignerError::NotNamed { install }),
            "{path}"
        );
        assert_eq!(enrollments(&world).len(), 1, "{path}");
    }
}

#[tokio::test]
async fn test_provider_loss_goes_on_after_an_alarm_during_its_renewal() {
    // Another body at this install's version on the Homeserver raises an alarm, which a
    // recovery passes (Dispatch spec 12.6 step 1). The renewal's commit after it fails: the
    // recovery is still there, and the next run ends it.
    let store = Arc::new(MemoryStore::new());
    let (world, service, signer) = expired_recovery(store.clone()).await;
    let mut body = signer.identity_doc().unwrap().unwrap().body().clone();
    drop(signer);
    body.record_max_age = Some(11);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    let copy = serde_json::to_vec(other.signed()).unwrap();
    world.homeserver.set(IDENTITY_PATH, copy);
    let faulty = Arc::new(FaultStore::new(store.clone(), StoreFault::StopBefore(2)));
    let mut signer = Signer::open(world.env(faulty), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        signer.resume().await,
        Err(SignerError::Store(StoreError::Unavailable))
    );
    drop(signer);
    let mut signer = open(&world, store).await;
    let alarm = Alert::Equivocation {
        source: Source::Homeserver,
        version: other.version(),
    };
    assert_eq!(signer.alerts(), [alarm]);
    let origin = NEW_ORIGIN.to_owned();
    assert_eq!(signer.status(), SignerStatus::Recovering { origin });
    signer.resume().await.unwrap();
    assert_eq!(enrollments(&world).len(), 2);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), doc.hash());
    // It is published once the user cleared the alarm.
    assert_eq!(world.published().unwrap().hash(), other.hash());
}
