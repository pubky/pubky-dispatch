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
    IdentityPolicy, SIGNER_BACKUP_PATH,
};
use pubky_dispatch_signer::{Refusal, Signer, SignerError, SignerStatus, UserConfirmed};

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
                Enrollment::from_request(&request.body, &world.key.public(), NEW_ORIGIN).unwrap();
            if sent.last() != Some(&next) {
                sent.push(next);
            }
        }
    }
    sent
}

/// A run in which `service` answers the enrollment as expired, though it isn't: the signer
/// observes the account again, once, and the answer is the run's outcome.
async fn answered_expired(world: &World, service: &ScriptedDispatch, signer: &mut Signer) {
    let observed = || {
        let requests = world.transport.requests();
        let accounts = requests
            .iter()
            .filter(|request| request.path_and_query.ends_with("/account"));
        accounts.count()
    };
    let before = observed();
    answer_expired(service);
    let error = signer.resume().await.unwrap_err();
    assert!(expired(&error), "{error:?}");
    assert_eq!(observed(), before + 1);
}

/// The recovery ended, delivered and published.
fn recovered(world: &World, service: &ScriptedDispatch, signer: &Signer) {
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.inbox().url, NEW_ORIGIN);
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

#[tokio::test]
async fn test_provider_loss_waits_once_the_identity_was_erased_elsewhere() {
    // Another install erased the identity meanwhile, and the service forgot it: the account
    // is absent again, as when the loss was declared. The Homeserver's copy is gone too, so
    // nothing is signed or published without the user.
    let (world, service, mut signer) = expired_recovery(Arc::new(MemoryStore::new())).await;
    let mut files = world.homeserver.files.lock().unwrap();
    files.remove(IDENTITY_PATH);
    files.remove(SIGNER_BACKUP_PATH);
    drop(files);
    for _ in 0..2 {
        let missing = Refusal::HomeserverCopyMissing.into();
        assert_eq!(signer.resume().await, Err(missing));
    }
    assert!(service.identity_doc().is_none());
    assert!(world.published().is_none());
}
