//! The signer's enrollment and `identity.json` deliveries against the scripted Dispatch
//! (Dispatch spec 4.3, 12.8; Dispatch wire 3.3, 3.7, 3.13, 7.4.1, 7.4.2), with crash tests over
//! every commit.
//!
//! The scripted Dispatch judges each delivery by the core's `check_delivery`, the rule the
//! service applies; the same flows run against the service once it serves enrollment and
//! `PUT /identity`.

// The helpers outside `#[test]` functions build fixed fixtures, where a failure is a test
// failure: the workspace's no-panic lints don't apply to them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use std::sync::Arc;

use pubky_dispatch_client::store::{Fault, FaultStore, MemoryStore, StateStore};
use pubky_dispatch_client::testing::DISPATCH_ORIGIN;
use pubky_dispatch_client::{ClientError, StoreError};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{
    IdentityDoc, Limits, SIGNER_BACKUP_PATH, SignerBackup, SignerRecords,
};
use pubky_dispatch_signer::{
    Alert, Refusal, Signer, SignerError, SignerStatus, Source, UserConfirmed,
};

#[tokio::test]
async fn test_signer_enrollment_delivers_then_publishes_the_first_version() {
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        (doc.version(), doc.generation(), doc.data_epoch()),
        (1, 1, 1)
    );
    // The first version names this Dispatch, its key and this install (Dispatch spec 4.3).
    assert_eq!(doc.inbox().url, DISPATCH_ORIGIN);
    assert_eq!(doc.inbox().service_key, world.dispatch.service_key());
    assert_eq!(doc.body().signer, signer.install_id());
    // Delivered, then published: both copies are the signer's high-water mark.
    let high = signer.high_water().unwrap().unwrap();
    assert_eq!((high.version, high.doc_hash), (1, doc.hash()));
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        doc.signed()
    );
    assert_eq!(world.published().unwrap().signed(), doc.signed());
    // The backup holds that version, for this identity (Dispatch wire 3.13).
    let records = world.backup();
    assert_eq!(records.identity_doc().signed(), doc.signed());
    assert_eq!(records.prev(), None);
    assert!(signer.alerts().is_empty());
}

#[tokio::test]
async fn test_first_enrollment_sends_the_same_creation_once_a_call_after_a_refusal() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    let error = |path: &str, code| DispatchFault::Error {
        path: path.into(),
        code,
        current: serde_json::Value::Null,
    };
    let enroll = "/v1/enroll";
    // Refused for good, refused before the service read the body, for now, and an answer to
    // the discovery that can't be checked (Dispatch account binding 3).
    for (refusal, enrollment) in [
        (error(enroll, ErrorCode::TooLarge), true),
        (
            DispatchFault::BeforeTheBody {
                path: enroll.into(),
                code: ErrorCode::TooLarge,
            },
            true,
        ),
        (error(enroll, ErrorCode::Unavailable), true),
        (error("/account", ErrorCode::BadRequest), false),
    ] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        for calls in 1..=3 {
            world.dispatch.fail_next(refusal.clone());
            assert!(matches!(
                signer.run_due().await,
                Err(SignerError::Dispatch(_))
            ));
            world.assert_request_attempts(0, "POST", enroll, if enrollment { calls } else { 0 });
        }
        drop(signer);
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        assert_eq!(signer.status(), SignerStatus::Enrolling);
        assert!(signer.alerts().is_empty());
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert_eq!(world.distinct_requests("POST", enroll), 1);
    }
}

/// A service that takes no new account from this network for now, and says when to ask again
/// (Dispatch wire 9.4).
#[tokio::test]
async fn test_first_enrollment_refused_for_now_goes_on_by_itself() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::{ErrorCode, Retry};
    use pubky_dispatch_core::records::ACCOUNT_OBSERVATION_VALIDITY_MS;
    // At the next call in time the same creation goes again; past its validity the call that
    // meets it signs a new one.
    for (wait_ms, sent) in [(60_000, 1), (ACCOUNT_OBSERVATION_VALIDITY_MS, 2)] {
        let world = World::new();
        let mut signer = Signer::create(
            world.env(Arc::new(MemoryStore::new())),
            world.keyring(),
            DISPATCH_ORIGIN,
        )
        .await
        .unwrap();
        for calls in 1..=2 {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/v1/enroll".into(),
                code: ErrorCode::RateLimited,
                current: serde_json::Value::Null,
            });
            // The call sends once and answers: the wait is the host's schedule.
            let refused = signer.run_due().await.unwrap_err();
            let SignerError::Dispatch(refused) = &refused else {
                panic!("{refused:?}");
            };
            assert_eq!(refused.code(), Some(ErrorCode::RateLimited));
            assert_eq!(refused.retry(), Some(Retry::AfterRetryAfter));
            world.assert_request_attempts(0, "POST", "/v1/enroll", calls);
            assert_eq!(signer.status(), SignerStatus::Enrolling);
            assert!(signer.alerts().is_empty());
        }
        world.clock.advance_ms(wait_ms);
        signer.run_due().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), sent);
        assert!(signer.alerts().is_empty());
    }
}

/// A signer whose signed first creation got no answer, and wasn't applied.
async fn pending_first_enrollment(world: &World, store: Arc<MemoryStore>) -> Signer {
    use pubky_dispatch_client::testing::Fault as DispatchFault;

    let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unanswered {
        path: "/v1/enroll".into(),
        after: 0,
    });
    assert!(signer.resume().await.is_err());
    signer
}

/// [`pending_first_enrollment`], once that creation expired.
async fn expired_first_enrollment(world: &World, store: Arc<MemoryStore>) -> Signer {
    let signer = pending_first_enrollment(world, store).await;
    world
        .clock
        .advance_ms(pubky_dispatch_core::records::ACCOUNT_OBSERVATION_VALIDITY_MS);
    signer
}

#[tokio::test]
async fn test_first_enrollment_replaces_an_expired_creation_across_an_interruption() {
    for fault in [Fault::StopBefore(1), Fault::StopAfter(1)] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        drop(expired_first_enrollment(&world, store.clone()).await);
        // The commit of the new creation is the first one of the call.
        let faulty = Arc::new(FaultStore::new(store.clone(), fault));
        let mut signer = Signer::open(world.env(faulty), world.keyring())
            .await
            .unwrap();
        assert!(matches!(signer.resume().await, Err(SignerError::Store(_))));
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
        drop(signer);
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 2);
        assert_eq!(world.published().unwrap().version(), 1);
        assert_eq!(signer.status(), SignerStatus::Signing);
    }
}

#[tokio::test]
async fn test_first_enrollment_goes_on_after_the_new_creations_commit_failed_or_is_unknown() {
    for (fault, error) in [
        (Fault::FailBefore(1), StoreError::Unavailable),
        (Fault::FailAfter(1), StoreError::Unknown),
    ] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        drop(expired_first_enrollment(&world, store.clone()).await);
        let mut signer = Signer::open(
            world.env(Arc::new(FaultStore::new(store, fault))),
            world.keyring(),
        )
        .await
        .unwrap();
        // The same open signer goes on: only what the store holds is sent.
        assert_eq!(signer.resume().await, Err(SignerError::Store(error)));
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
        signer.resume().await.unwrap();
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 2);
        assert_eq!(world.published().unwrap().version(), 1);
        assert_eq!(signer.status(), SignerStatus::Signing);
    }
}

#[tokio::test]
async fn test_first_enrollment_replaces_an_expired_creation_once_a_call() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    use pubky_dispatch_core::records::ACCOUNT_OBSERVATION_VALIDITY_MS;
    // A service that answers every creation as expired gets one new creation from a call.
    let world = World::new();
    let mut signer = expired_first_enrollment(&world, Arc::new(MemoryStore::new())).await;
    for calls in 1..=2 {
        for _ in 0..2 {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/v1/enroll".into(),
                code: ErrorCode::Conflict,
                current: serde_json::json!({ "binding": "expired" }),
            });
        }
        assert!(matches!(
            signer.resume().await,
            Err(SignerError::Dispatch(ClientError::Dispatch { .. }))
        ));
        assert_eq!(signer.status(), SignerStatus::Enrolling);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1 + calls);
        world.clock.advance_ms(ACCOUNT_OBSERVATION_VALIDITY_MS);
    }
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 4);
}

#[tokio::test]
async fn test_first_enrollment_takes_on_the_account_an_earlier_creation_made() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    // The service answers the creation as expired and its time then steps back: that creation,
    // still on its way, is applied before the new one, which is answered `changed`.
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = expired_first_enrollment(&world, store.clone()).await;
    for binding in ["expired", "changed"] {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/v1/enroll".into(),
            code: ErrorCode::Conflict,
            current: serde_json::json!({ "binding": binding }),
        });
    }
    assert!(matches!(
        signer.resume().await,
        Err(SignerError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::Conflict,
            ..
        }))
    ));
    assert_eq!(signer.status(), SignerStatus::Enrolling);
    assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 2);
    drop(signer);
    let created = world.create_staged_account().await;
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(signer.alerts().is_empty());
    assert_eq!(world.published().unwrap().version(), 1);
    assert_eq!(world.backup().account_created(), created);
}

/// What changed at a service between the first creation and the next call.
#[derive(Clone, Copy, Debug)]
enum ServiceChange {
    /// The database the service answers from.
    Store,
    /// The service's key.
    Key,
    /// An account of this identity was created and erased there.
    Erasure,
}

/// The same service, holding no account of this identity, after `change`.
async fn change_service(world: &mut World, change: ServiceChange) {
    let (secret, store_id) = match change {
        ServiceChange::Store => (SERVICE_SECRET, [2; 16]),
        ServiceChange::Key => ([23; 32], [1; 16]),
        ServiceChange::Erasure => {
            let created = world.create_staged_account().await;
            world
                .signer_client(Some(created))
                .erase(Some(created), None)
                .await
                .unwrap();
            world.clock.advance_ms(1000);
            return;
        }
    };
    world.dispatch = pubky_dispatch_client::testing::ScriptedDispatch::unenrolled_at_in_store(
        &world.key,
        secret,
        Arc::clone(&world.clock),
        DISPATCH_ORIGIN,
        store_id,
    );
    world.transport = world.dispatch.transport();
}

#[tokio::test]
async fn test_first_enrollment_starts_again_at_a_changed_service() {
    for change in [
        ServiceChange::Store,
        ServiceChange::Key,
        ServiceChange::Erasure,
    ] {
        for expired in [false, true] {
            let mut world = World::new();
            let store = Arc::new(MemoryStore::new());
            drop(if expired {
                expired_first_enrollment(&world, store.clone()).await
            } else {
                pending_first_enrollment(&world, store.clone()).await
            });
            change_service(&mut world, change).await;
            let sent = world.transport.requests().len();
            let mut signer = Signer::open(world.env(store), world.keyring())
                .await
                .unwrap();
            signer.resume().await.unwrap();
            assert_eq!(signer.status(), SignerStatus::Signing, "{change:?}");
            assert!(signer.alerts().is_empty());
            // The creation it had signed, then one new one.
            let enrollments = world.transport.requests()[sent..]
                .iter()
                .filter(|request| request.path_and_query.ends_with("/v1/enroll"))
                .count();
            assert_eq!(enrollments, 2, "{change:?}, expired {expired}");
            let first = world.published().unwrap();
            assert_eq!(first.version(), 1);
            assert_eq!(first.inbox().service_key, world.dispatch.service_key());
        }
    }
}

#[tokio::test]
async fn test_first_setup_takes_on_an_account_no_install_finished() {
    // Another install created the account, and is lost: nothing is on the Homeserver. A stop
    // around the commit of the enrollment's answer leaves the same first version to one call.
    for fault in [None, Some(Fault::StopBefore(1)), Some(Fault::StopAfter(1))] {
        let world = World::new();
        let created = world.create_staged_account().await;
        let store = Arc::new(MemoryStore::new());
        drop(
            Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap(),
        );
        if let Some(fault) = fault {
            let faulty = Arc::new(FaultStore::new(store.clone(), fault));
            let mut signer = Signer::open(world.env(faulty), world.keyring())
                .await
                .unwrap();
            assert!(matches!(signer.resume().await, Err(SignerError::Store(_))));
        }
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert!(signer.alerts().is_empty());
        let first = signer.identity_doc().unwrap().unwrap();
        assert_eq!((first.version(), first.generation()), (1, 1));
        assert_eq!(first.body().signer, signer.install_id());
        assert_eq!(world.published().unwrap().hash(), first.hash());
        assert_eq!(world.backup().identity_doc().hash(), first.hash());
        assert_eq!(world.backup().account_created(), created);
        world.assert_no_version_sent_twice();
        signer.set_record_max_age(Some(86_400)).await.unwrap();
        assert_eq!(world.dispatch.identity_doc().unwrap().version(), 2);
    }
}

#[tokio::test]
async fn test_first_setup_takes_on_no_account_it_cant_read() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // A failed read of the account or of either file shows nothing: it is made again.
    for failing in ["/apps", IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        let world = World::new();
        world.create_staged_account().await;
        let mut signer = Signer::create(
            world.env(Arc::new(MemoryStore::new())),
            world.keyring(),
            DISPATCH_ORIGIN,
        )
        .await
        .unwrap();
        if failing == "/apps" {
            world.dispatch.fail_next(DispatchFault::Error {
                path: failing.into(),
                code: ErrorCode::Unavailable,
                current: serde_json::Value::Null,
            });
        } else {
            *world.homeserver.failing_read_path.lock().unwrap() = Some(failing.into());
        }
        signer.resume().await.unwrap_err();
        assert_eq!(signer.status(), SignerStatus::Enrolling, "{failing}");
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
        *world.homeserver.failing_read_path.lock().unwrap() = None;
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing, "{failing}");
    }
}

#[tokio::test]
async fn test_first_setup_finds_a_finished_account_whatever_it_answers() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // The Homeserver shows it while the account can't be read, and the account's own answer
    // does once nothing is left on the Homeserver.
    for (code, files_left) in [(ErrorCode::Unavailable, true), (ErrorCode::Moved, false)] {
        let world = World::new();
        drop(world.enrolled().await);
        if !files_left {
            let mut files = world.homeserver.files.lock().unwrap();
            files.remove(IDENTITY_PATH);
            files.remove(SIGNER_BACKUP_PATH);
        }
        let sent = world.sent_docs().len();
        let mut signer = Signer::create(
            world.env(Arc::new(MemoryStore::new())),
            world.keyring(),
            DISPATCH_ORIGIN,
        )
        .await
        .unwrap();
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/apps".into(),
            code,
            current: serde_json::Value::Null,
        });
        assert_eq!(
            signer.resume().await,
            Err(Refusal::FirstAccountPresent.into()),
            "{code:?}"
        );
        assert_eq!(signer.status(), SignerStatus::FirstAccountPresent);
        assert_eq!(world.sent_docs().len(), sent);
    }
}

#[tokio::test]
async fn test_first_setup_signs_nothing_for_an_answer_about_another_account() {
    use pubky_dispatch_client::client::SentRequest;
    use pubky_dispatch_client::transport::MockTransport;
    use pubky_dispatch_core::enc::b64;
    use pubky_dispatch_core::http::{ResponseParts, header, sign_response};
    const OTHER_SECRET: [u8; 32] = [23; 32];
    // Each answer verifies with the key it names: another creation's, or another key's.
    let other_key = b64(&IdentityKey::from_secret(OTHER_SECRET).public());
    for (member, value, secret) in [
        (
            "created",
            serde_json::json!("2020-01-01T00:00:00.000Z"),
            SERVICE_SECRET,
        ),
        ("service_key", serde_json::json!(other_key), OTHER_SECRET),
    ] {
        let world = World::new();
        world.create_staged_account().await;
        let store = Arc::new(MemoryStore::new());
        let dispatch = Arc::clone(&world.dispatch);
        let mut env = world.env(store.clone());
        env.transport = Arc::new(MockTransport::with_handler(move |request| {
            let sent = SentRequest::of(request);
            let enrolling = request.path_and_query == "/v1/enroll";
            let mut response = dispatch.handle(request)?;
            if enrolling && response.status == 200 {
                let mut body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                body[member] = value.clone();
                response.body = serde_json::to_vec(&body).unwrap();
                let signature = sign_response(
                    &ed25519_dalek::SigningKey::from_bytes(&secret),
                    &ResponseParts {
                        status: 200,
                        request: sent.received(true),
                        server_time: response.header(header::SERVER_TIME).unwrap(),
                        head: None,
                        body: &response.body,
                    },
                );
                for sent in &mut response.headers {
                    if sent.name.eq_ignore_ascii_case(header::SERVICE_SIGNATURE) {
                        sent.value = b64(&signature);
                    }
                }
            }
            Ok(response)
        }));
        let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        let refused = signer.resume().await.unwrap_err();
        assert!(
            matches!(
                refused,
                SignerError::InvalidData(_) | SignerError::Dispatch(ClientError::Core(_))
            ),
            "{member}: {refused:?}"
        );
        assert_eq!(signer.status(), SignerStatus::Enrolling);
        assert!(world.sent_docs().is_empty());
        // The next call starts at the account again.
        drop(signer);
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing, "{member}");
    }
}

/// `world`'s env, whose service's answers to a `GET` ending with one of `paths` an intermediary
/// replaces with `status` and no signature, until the list is emptied.
fn env_behind_an_intermediary(
    world: &World,
    store: Arc<dyn StateStore>,
    status: u16,
    paths: &Arc<std::sync::Mutex<Vec<&'static str>>>,
) -> pubky_dispatch_signer::SignerEnv {
    use pubky_dispatch_client::transport::{MockTransport, Response};
    let (dispatch, paths) = (Arc::clone(&world.dispatch), Arc::clone(paths));
    let mut env = world.env(store);
    env.transport = Arc::new(MockTransport::with_handler(move |request| {
        let replaced = request.method == "GET"
            && paths
                .lock()
                .unwrap()
                .iter()
                .any(|path| request.path_and_query.ends_with(path));
        if replaced {
            return Ok(Response {
                status,
                headers: Vec::new(),
                body: b"<html></html>".to_vec(),
            });
        }
        dispatch.handle(request)
    }));
    env
}

#[tokio::test]
async fn test_first_setup_goes_on_after_unsigned_answers_about_its_account() {
    // Whether the setup starts at the account another install left, or an expired creation
    // leads it there.
    for (status, expired) in [(502, false), (403, false), (502, true)] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let first = if expired {
            expired_first_enrollment(&world, store.clone()).await
        } else {
            Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap()
        };
        drop(first);
        world.create_staged_account().await;
        let paths = Arc::new(std::sync::Mutex::new(vec!["/apps"]));
        let env = env_behind_an_intermediary(&world, store, status, &paths);
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        for _ in 0..2 {
            assert_eq!(
                signer.resume().await,
                Err(SignerError::Dispatch(ClientError::BadServiceSignature {
                    status
                }))
            );
            assert_eq!(signer.status(), SignerStatus::Enrolling);
            assert!(signer.alerts().is_empty());
        }
        assert!(world.sent_docs().is_empty());
        paths.lock().unwrap().clear();
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert_eq!(world.published().unwrap().version(), 1);
    }
}

#[tokio::test]
async fn test_first_setup_finds_a_finished_account_by_the_document_its_service_holds() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    let world = World::new();
    drop(world.enrolled().await);
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        world.homeserver.files.lock().unwrap().remove(path);
    }
    let sent = world.sent_docs().len();
    // With the document out of reach too, nothing shows what the account is.
    let paths = Arc::new(std::sync::Mutex::new(vec!["/apps", "/identity"]));
    let store = Arc::new(MemoryStore::new());
    let env = env_behind_an_intermediary(&world, store, 502, &paths);
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    assert_eq!(
        signer.resume().await,
        Err(SignerError::Dispatch(ClientError::BadServiceSignature {
            status: 502
        }))
    );
    assert_eq!(signer.status(), SignerStatus::Enrolling);
    *paths.lock().unwrap() = vec!["/apps"];
    // An enrollment sent to the finished account would fail.
    world
        .dispatch
        .fail_next(pubky_dispatch_client::testing::Fault::Error {
            path: "/enroll".into(),
            code: pubky_dispatch_core::http::ErrorCode::Unavailable,
            current: serde_json::Value::Null,
        });
    assert_eq!(
        signer.resume().await,
        Err(Refusal::FirstAccountPresent.into())
    );
    assert_eq!(signer.status(), SignerStatus::FirstAccountPresent);
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_first_setup_goes_on_after_a_document_read_before_its_account_was_created() {
    use pubky_dispatch_client::transport::{MockTransport, Response};
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // An intermediary kept the answer to a public read of the account erased since.
    let world = World::new();
    drop(world.enrolled().await);
    let client = world.signer_client(None);
    client.public_identity_unpinned().await.unwrap();
    let read = world.transport.requests().pop().unwrap();
    let kept = world.dispatch.handle(&read).unwrap();
    world.create_after_erasure().await;
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        world.homeserver.files.lock().unwrap().remove(path);
    }
    let in_the_way = Arc::new(std::sync::Mutex::new(true));
    let mut env = world.env(Arc::new(MemoryStore::new()));
    let (dispatch, replaces) = (Arc::clone(&world.dispatch), Arc::clone(&in_the_way));
    env.transport = Arc::new(MockTransport::with_handler(move |request| {
        let asked = |path| request.method == "GET" && request.path_and_query.ends_with(path);
        let replaces = *replaces.lock().unwrap();
        if replaces && asked("/identity") {
            return Ok(kept.clone());
        }
        if replaces && asked("/apps") {
            return Ok(Response {
                status: 502,
                headers: Vec::new(),
                body: Vec::new(),
            });
        }
        dispatch.handle(request)
    }));
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            signer.resume().await,
            Err(SignerError::Dispatch(ClientError::BadServiceSignature {
                status: 502
            }))
        );
        assert_eq!(signer.status(), SignerStatus::Enrolling);
        assert!(signer.alerts().is_empty());
        assert!(world.dispatch.identity_doc().is_none());
    }
    *in_the_way.lock().unwrap() = false;
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.published().unwrap().version(), 1);
}

#[tokio::test]
async fn test_backup_of_an_account_created_later_stops_the_install_of_the_erased_one() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // The install of the erased account still has a version to deliver, above every version of
    // the account created since.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    old.set_record_max_age(Some(3600)).await.unwrap();
    let erased = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    old.set_record_max_age(Some(7200)).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    world.create_after_erasure().await;
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        world.homeserver.files.lock().unwrap().remove(path);
    }
    let store = Arc::new(MemoryStore::new());
    let mut new = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    new.resume().await.unwrap();
    let install = new.install_id();
    let written = world.homeserver.file(SIGNER_BACKUP_PATH);
    assert_eq!(world.backup().identity_doc().version(), 1);
    assert_eq!(old.resume().await, Err(SignerError::NotNamed { install }));
    assert_eq!(old.status(), SignerStatus::ManagedBy { install });
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), written);
    // The erased account's backup, there again, doesn't stop the install that signs.
    world.homeserver.set(SIGNER_BACKUP_PATH, erased);
    new.set_record_max_age(Some(3600)).await.unwrap();
    assert_eq!(new.status(), SignerStatus::Signing);
    assert!(new.alerts().is_empty());
    let mine = new.identity_doc().unwrap().unwrap();
    assert_eq!(world.backup().identity_doc().hash(), mine.hash());
}

#[tokio::test]
async fn test_first_version_backup_written_only_with_the_second_was_never_missing() {
    // Its first version won at an account another install created, so its backup is written
    // after it. Until then none was there.
    let world = World::new();
    world.create_staged_account().await;
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    signer.resume().await.unwrap();
    assert_eq!(signer.alerts(), [Alert::BackupNotWritten]);
    signer.set_record_max_age(Some(3600)).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert!(signer.alerts().is_empty(), "{:?}", signer.alerts());
    assert_eq!(world.backup().identity_doc().version(), 2);
}

/// The next answer to a delivery is signed with a key the signer doesn't know.
fn next_delivery_unsigned(world: &World) {
    world
        .dispatch
        .fail_next(pubky_dispatch_client::testing::Fault::ErrorSignedWith {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::Unavailable,
            secret: [23; 32],
        });
}

#[tokio::test]
async fn test_first_setup_after_an_unsigned_answer_takes_only_a_set_up_out_of_its_reach() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    const ELSEWHERE: &str = "https://elsewhere.example";
    const OTHER_SECRET: [u8; 32] = [23; 32];
    let world = World::new();
    let first = |origin, secret| other_first_version(&world, [7; 16], origin, secret);
    let second = |doc: IdentityDoc| world.other_install_version(&doc, [7; 16]);
    // At this service under the key it changed to, or a later version at another service.
    // Another body of this install's own first version is no other install's. It is published
    // while this install's first version is on its way, right after that version's backup.
    for (published, own, stops) in [
        (first(DISPATCH_ORIGIN, OTHER_SECRET), false, true),
        (second(first(DISPATCH_ORIGIN, OTHER_SECRET)), false, true),
        (second(first(ELSEWHERE, OTHER_SECRET)), false, true),
        (first(DISPATCH_ORIGIN, OTHER_SECRET), true, false),
        (first(DISPATCH_ORIGIN, SERVICE_SECRET), false, false),
        (second(first(DISPATCH_ORIGIN, SERVICE_SECRET)), false, false),
        (first(ELSEWHERE, OTHER_SECRET), false, false),
    ] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        let mut body = published.body().clone();
        if own {
            body.signer = signer.install_id();
        }
        let case = (body.version, body.inbox.clone(), own);
        let published = IdentityDoc::sign(&world.key, body).unwrap();
        let bytes = serde_json::to_vec(published.signed()).unwrap();
        let homeserver = Arc::clone(&world.homeserver);
        *world.homeserver.after_put.lock().unwrap() = Some((
            SIGNER_BACKUP_PATH.into(),
            Box::new(move || homeserver.set(IDENTITY_PATH, bytes)),
        ));
        next_delivery_unsigned(&world);
        let result = signer.resume().await;
        if stops {
            let install = [7; 16];
            assert_eq!(result, Err(SignerError::NotNamed { install }), "{case:?}");
            continue;
        }
        assert!(
            matches!(
                result,
                Err(SignerError::Dispatch(
                    ClientError::BadServiceSignature { .. }
                ))
            ),
            "{case:?}: {result:?}"
        );
        assert_eq!(signer.status(), SignerStatus::Enrolling, "{case:?}");
        assert!(signer.alerts().is_empty(), "{case:?}");
    }
}

#[tokio::test]
async fn test_first_version_sent_again_after_an_alarm_is_kept_after_an_unsigned_answer() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // The service took this install's first version. Another install's, naming another key of
    // that service, is on the Homeserver before it is published.
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    signer.resume().await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let mine = signer.identity_doc().unwrap().unwrap();
    let other = other_first_version(&world, [7; 16], DISPATCH_ORIGIN, [23; 32]);
    let bytes = serde_json::to_vec(other.signed()).unwrap();
    world.homeserver.set(IDENTITY_PATH, bytes);
    signer.resume().await.unwrap_err();
    let alarm = Alert::Equivocation {
        source: Source::Homeserver,
        version: 1,
    };
    assert_eq!(signer.alerts(), std::slice::from_ref(&alarm));
    next_delivery_unsigned(&world);
    assert!(matches!(
        signer.clear_alert(&occurrence(&signer, &alarm)).await,
        Err(SignerError::Dispatch(
            ClientError::BadServiceSignature { .. }
        ))
    ));
    assert_eq!(signer.identity_doc().unwrap().unwrap().hash(), mine.hash());
    assert!(signer.alerts().is_empty());
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.published().unwrap().hash(), mine.hash());
}

#[tokio::test]
async fn test_first_setup_leaves_an_account_with_a_file_to_the_restore() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    let earlier = World::new();
    let (_signer, _) = earlier.enrolled().await;
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        for readable in [true, false] {
            let world = World::new();
            world.create_staged_account().await;
            let kept = if readable {
                earlier.homeserver.file(path).unwrap()
            } else {
                b"not a document".to_vec()
            };
            world.homeserver.set(path, kept.clone());
            let mut signer = Signer::create(
                world.env(Arc::new(MemoryStore::new())),
                world.keyring(),
                DISPATCH_ORIGIN,
            )
            .await
            .unwrap();
            let (refusal, status) = match (readable, path) {
                (true, _) => (
                    Refusal::FirstAccountPresent,
                    SignerStatus::FirstAccountPresent,
                ),
                (false, IDENTITY_PATH) => {
                    (Refusal::HomeserverCopyUnreadable, SignerStatus::Enrolling)
                }
                (false, _) => (Refusal::UnreadableBackup, SignerStatus::Enrolling),
            };
            assert_eq!(signer.resume().await, Err(refusal.into()), "{path}");
            assert_eq!(signer.status(), status, "{path}");
            assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
            assert_eq!(world.homeserver.file(path), Some(kept));
            assert!(world.homeserver.writes.lock().unwrap().is_empty());
            // One that can't be read may be another install's, until it is gone.
            if !readable {
                world.homeserver.files.lock().unwrap().remove(path);
                signer.resume().await.unwrap();
                assert_eq!(signer.status(), SignerStatus::Signing, "{path}");
            }
        }
    }
}

#[tokio::test]
async fn test_first_enrollment_set_up_elsewhere_holds_at_a_changed_service() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    let earlier = World::new();
    let (_signer, _) = earlier.enrolled().await;
    for change in [
        ServiceChange::Store,
        ServiceChange::Key,
        ServiceChange::Erasure,
    ] {
        for (path, expired) in [
            (IDENTITY_PATH, false),
            (IDENTITY_PATH, true),
            (SIGNER_BACKUP_PATH, false),
            (SIGNER_BACKUP_PATH, true),
        ] {
            let mut world = World::new();
            let store = Arc::new(MemoryStore::new());
            // Answered `changed` before that creation expires, `expired` once it did.
            drop(if expired {
                expired_first_enrollment(&world, store.clone()).await
            } else {
                pending_first_enrollment(&world, store.clone()).await
            });
            change_service(&mut world, change).await;
            let kept = earlier.homeserver.file(path).unwrap();
            world.homeserver.set(path, kept);
            let mut signer = Signer::open(world.env(store), world.keyring())
                .await
                .unwrap();
            assert_eq!(
                signer.resume().await,
                Err(Refusal::FirstEnrollmentHeld.into()),
                "{change:?} {path}, expired {expired}"
            );
            assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
        }
    }
}

#[tokio::test]
async fn test_first_enrollment_holds_before_it_signs_where_the_homeserver_shows_a_set_up() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // The chosen service holds no account, but another install set the identity up: no
    // creation is signed or sent, and the user restores.
    let earlier = World::new();
    let (_signer, _) = earlier.enrolled().await;
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        let world = World::new();
        let kept = earlier.homeserver.file(path).unwrap();
        world.homeserver.set(path, kept.clone());
        let store = Arc::new(MemoryStore::new());
        let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                signer.resume().await,
                Err(Refusal::FirstEnrollmentHeld.into()),
                "{path}"
            );
        }
        assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 0);
        assert_eq!(world.homeserver.file(path), Some(kept));
        // Its restore isn't refused for the setup in progress.
        let refused = signer.restore(UserConfirmed::shown_and_confirmed()).await;
        assert_ne!(refused.unwrap_err(), Refusal::FlowInProgress.into());
    }
}

#[tokio::test]
async fn test_first_enrollment_hold_stays_after_its_alert_is_dismissed() {
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = expired_first_enrollment(&world, store.clone()).await;
    let (other, _) = world.enrolled().await;
    let serving = other.identity_doc().unwrap().unwrap();
    assert_eq!(
        signer.resume().await,
        Err(Refusal::FirstEnrollmentHeld.into())
    );
    let shown = occurrence(&signer, &Alert::FirstEnrollmentHeld);
    signer.clear_alert(&shown).await.unwrap();
    assert_eq!(signer.alert_occurrences(), [shown]);
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
    let requests = world.transport.requests().len();
    assert_eq!(
        signer.resume().await,
        Err(Refusal::FirstEnrollmentHeld.into())
    );
    assert_eq!(world.transport.requests().len(), requests);
    // The restore is still the way on, and takes the alert with it.
    let restored = signer
        .restore(UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert_eq!(restored.version(), serving.version() + 1);
    assert_eq!(restored.body().signer, signer.install_id());
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(signer.alerts().is_empty());
}

#[tokio::test]
async fn test_first_enrollment_waits_for_an_unreadable_file_without_a_hold() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    let earlier = World::new();
    let (_signer, _) = earlier.enrolled().await;
    let garbage = b"not a document".to_vec();
    for (path, refusal, alerts) in [
        (IDENTITY_PATH, Refusal::HomeserverCopyUnreadable, vec![]),
        (
            SIGNER_BACKUP_PATH,
            Refusal::UnreadableBackup,
            vec![Alert::UnreadableBackupBeforeEnrollment],
        ),
    ] {
        // The file is removed, or readable again and so another install's.
        for readable in [false, true] {
            let world = World::new();
            let store = Arc::new(MemoryStore::new());
            let mut signer = expired_first_enrollment(&world, store.clone()).await;
            world.homeserver.set(path, garbage.clone());
            for _ in 0..2 {
                assert_eq!(signer.resume().await, Err(refusal.clone().into()));
            }
            assert_eq!(signer.status(), SignerStatus::Enrolling);
            assert_eq!(signer.alerts(), alerts);
            // Nothing is signed or written over it.
            assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
            assert_eq!(world.homeserver.file(path), Some(garbage.clone()));
            assert!(world.homeserver.writes.lock().unwrap().is_empty());
            drop(signer);
            let mut signer = Signer::open(world.env(store), world.keyring())
                .await
                .unwrap();
            if readable {
                let kept = earlier.homeserver.file(path).unwrap();
                world.homeserver.set(path, kept);
                assert_eq!(
                    signer.resume().await,
                    Err(Refusal::FirstEnrollmentHeld.into())
                );
                assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
            } else {
                world.homeserver.files.lock().unwrap().remove(path);
                signer.resume().await.unwrap();
                assert_eq!(signer.status(), SignerStatus::Signing);
                assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 2);
            }
        }
    }
}

#[tokio::test]
async fn test_first_enrollment_holds_for_one_readable_file_beside_an_unreadable_one() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    let earlier = World::new();
    let (_signer, _) = earlier.enrolled().await;
    for (good, bad) in [
        (IDENTITY_PATH, SIGNER_BACKUP_PATH),
        (SIGNER_BACKUP_PATH, IDENTITY_PATH),
    ] {
        let world = World::new();
        let mut signer = expired_first_enrollment(&world, Arc::new(MemoryStore::new())).await;
        world
            .homeserver
            .set(good, earlier.homeserver.file(good).unwrap());
        world.homeserver.set(bad, b"not a document".to_vec());
        assert_eq!(
            signer.resume().await,
            Err(Refusal::FirstEnrollmentHeld.into()),
            "{good}"
        );
        assert_eq!(signer.alerts(), [Alert::FirstEnrollmentHeld]);
    }
}

#[tokio::test]
async fn test_first_enrollment_isnt_replaced_while_the_homeserver_cant_be_read() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        let world = World::new();
        let mut signer = expired_first_enrollment(&world, Arc::new(MemoryStore::new())).await;
        *world.homeserver.failing_read_path.lock().unwrap() = Some(path.into());
        assert!(matches!(
            signer.resume().await,
            Err(SignerError::Homeserver(_))
        ));
        assert_eq!(signer.status(), SignerStatus::Enrolling);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
        *world.homeserver.failing_read_path.lock().unwrap() = None;
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 2);
    }
}

#[tokio::test]
async fn test_first_enrollment_signs_nothing_over_an_identity_set_up_elsewhere() {
    use pubky_dispatch_core::records::IDENTITY_PATH;

    let earlier = World::new();
    let (_signer, _) = earlier.enrolled().await;
    // The service holds the account, or the Homeserver a document or a signer backup alone.
    for path in [None, Some(IDENTITY_PATH), Some(SIGNER_BACKUP_PATH)] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let mut signer = expired_first_enrollment(&world, store.clone()).await;
        if let Some(path) = path {
            let kept = earlier.homeserver.file(path).unwrap();
            world.homeserver.set(path, kept);
        } else {
            drop(world.enrolled().await);
        }
        let files = [IDENTITY_PATH, SIGNER_BACKUP_PATH].map(|path| world.homeserver.file(path));
        let sent = world.distinct_requests("POST", "/v1/enroll");
        assert_eq!(
            signer.resume().await,
            Err(Refusal::FirstEnrollmentHeld.into())
        );
        drop(signer);
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
        // Neither a call nor an unattended run goes on until the user restores.
        let requests = world.transport.requests().len();
        assert_eq!(
            signer.resume().await,
            Err(Refusal::FirstEnrollmentHeld.into())
        );
        assert_eq!(
            signer.run_due().await.unwrap_err(),
            Refusal::FirstEnrollmentHeld.into()
        );
        assert_eq!(world.transport.requests().len(), requests);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), sent);
        assert_eq!(
            [IDENTITY_PATH, SIGNER_BACKUP_PATH].map(|path| world.homeserver.file(path)),
            files
        );
    }
}

#[tokio::test]
async fn test_signer_create_refuses_an_identity_already_set_up() {
    let world = World::new();
    let (_, store) = world.enrolled().await;
    let error = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::Refused(Refusal::AlreadySetUp));
}

#[tokio::test]
async fn test_signer_open_refuses_an_empty_store() {
    let world = World::new();
    let error = Signer::open(world.env(Arc::new(MemoryStore::new())), world.keyring())
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::Refused(Refusal::NotSetUp));
}

#[tokio::test]
async fn test_signer_create_refuses_an_origin_that_isnt_a_dispatch_origin() {
    let world = World::new();
    for origin in ["http://dispatch.example", "https://dispatch.example/v1"] {
        let error = Signer::create(
            world.env(Arc::new(MemoryStore::new())),
            world.keyring(),
            origin,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, SignerError::InvalidData(_)),
            "{origin}: {error:?}"
        );
    }
}

#[tokio::test]
async fn test_signer_open_keeps_the_install_and_the_high_water_mark() {
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let install = signer.install_id();
    let high = signer.high_water().unwrap();
    drop(signer);
    let opened = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert_eq!(opened.install_id(), install);
    assert_eq!(opened.high_water().unwrap(), high);
    assert_eq!(opened.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_signer_new_version_builds_on_the_newest() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let second = signer.set_record_max_age(Some(2_592_000)).await.unwrap();
    assert_eq!(second.version(), 2);
    assert_eq!(second.body().record_max_age, Some(2_592_000));
    assert_eq!(second.body().signer, signer.install_id());
    assert_eq!(
        signer.high_water().unwrap().unwrap().doc_hash,
        second.hash()
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        second.signed()
    );
    assert_eq!(world.published().unwrap().signed(), second.signed());
    // The backup was written before the delivery, holding the version and its `prev`.
    let records = world.backup();
    assert_eq!(records.identity_doc().signed(), second.signed());
    assert_eq!(records.prev(), Some(first.hash()));
}

#[tokio::test]
async fn test_signer_a_backup_write_that_fails_stops_the_delivery() {
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let predecessor = world.dispatch.identity_doc().unwrap();
    let original = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    // Reads still answer, so the backup check passes and only the write fails.
    *world.homeserver.failing_puts.lock().unwrap() = true;
    let requests = world.transport.requests().len();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    // Nothing reached the Dispatch: the backup comes first (Dispatch wire 3.13).
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), original);
    assert_eq!(world.dispatch.identity_doc().unwrap(), predecessor);
    world.assert_request_attempts(requests, "PUT", "/identity", 0);
    assert_eq!(signer.high_water().unwrap().unwrap().version, 1);
    // The Homeserver takes the retry but loses its answer. The Dispatch still holds the
    // predecessor until the signer can confirm the write of these exact sealed bytes.
    *world.homeserver.failing_puts.lock().unwrap() = false;
    *world.homeserver.losing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    assert!(matches!(
        signer.resume().await,
        Err(SignerError::Homeserver(_))
    ));
    let sealed = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let candidate = world.backup();
    assert_eq!(candidate.prev(), Some(predecessor.hash()));
    assert_eq!(candidate.identity_doc().body().record_max_age, Some(86_400));
    world.assert_request_attempts(requests, "PUT", "/identity", 0);
    drop(signer);
    *world.homeserver.losing_path.lock().unwrap() = None;
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), sealed);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        candidate.identity_doc().signed()
    );
    world.assert_request_attempts(requests, "PUT", "/identity", 1);
}

#[tokio::test]
async fn test_signer_refuses_a_new_version_while_a_flow_is_in_progress() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    *world.homeserver.failing_puts.lock().unwrap() = true;
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert_eq!(error, SignerError::Refused(Refusal::FlowInProgress));
}

#[tokio::test]
async fn test_signer_a_newer_version_by_another_install_stops_signing() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let other = [9; 16];
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&first, other))
        .unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: other });
    assert_eq!(signer.status(), SignerStatus::ManagedBy { install: other });
    assert!(
        signer
            .alerts()
            .contains(&Alert::ManagedByOtherInstall { install: other })
    );
    // The newer copy is adopted as the high-water mark, and this install signs nothing more.
    assert_eq!(signer.high_water().unwrap().unwrap().version, 2);
    let error = signer
        .set_connect_requests(Default::default())
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: other });
    // It never publishes another install's version (Dispatch spec 4.3).
    assert_eq!(world.published().unwrap().version(), 1);
}

#[tokio::test]
async fn test_signer_another_installs_backup_stops_signing_before_the_delivery() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let other = [7; 16];
    let theirs = world.other_install_version(&first, other);
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        theirs,
        world.backup().account_created(),
        &[],
        &[],
        Limits::default(),
        &[],
        Some(first.hash()),
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: other });
    // Nothing was written or delivered (Dispatch wire 3.13 "Another install's backup").
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 1);
    assert_eq!(world.backup().identity_doc().body().signer, other);
}

#[tokio::test]
async fn test_signer_a_losing_first_versions_backup_is_written_over() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let created = world.backup().account_created();
    // The service took this install's first version, so not the other one of that account.
    first_version_backup(&world, [7; 16], created);
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let backup = world.backup();
    assert_eq!(backup.identity_doc().version(), 2);
    assert_eq!(backup.identity_doc().body().signer, signer.install_id());
    // The first version of a later account isn't a losing one.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    first_version_backup(&world, [7; 16], created + 1);
    assert_eq!(
        signer.set_record_max_age(Some(86_400)).await,
        Err(SignerError::NotNamed { install: [7; 16] })
    );
    assert_eq!(world.backup().identity_doc().version(), 1);
}

#[tokio::test]
async fn test_restore_delivers_a_first_version_its_install_never_did() {
    let world = World::new();
    let created = world.create_staged_account().await;
    let lost = first_version_backup(&world, [7; 16], created);
    let mut signer = Signer::create(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    assert_eq!(
        signer.resume().await,
        Err(Refusal::FirstAccountPresent.into())
    );
    // A service that can't be reached shows nothing about the account.
    world
        .dispatch
        .fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
    let confirmed = UserConfirmed::shown_and_confirmed;
    assert!(matches!(
        signer.restore(confirmed()).await,
        Err(SignerError::Dispatch(ClientError::Transport(_)))
    ));
    assert!(world.sent_docs().is_empty());
    let restored = signer.restore(confirmed()).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let sent: Vec<_> = world.sent_docs().iter().map(IdentityDoc::hash).collect();
    assert_eq!(sent, [lost.hash(), restored.hash()]);
    assert_eq!(
        (restored.version(), restored.body().signer),
        (2, signer.install_id())
    );
    assert_eq!(world.published().unwrap().hash(), restored.hash());
    assert_eq!(world.backup().identity_doc().hash(), restored.hash());
}

#[tokio::test]
async fn test_restored_first_version_loses_only_to_another_installs_at_its_account() {
    use pubky_dispatch_core::http::ErrorCode;
    const LOST: [u8; 16] = [7; 16];
    const OTHER: [u8; 16] = [8; 16];
    // The service answers the restored first version with another body at version 1.
    for (install, origin, secret, loses) in [
        (OTHER, DISPATCH_ORIGIN, SERVICE_SECRET, true),
        (LOST, DISPATCH_ORIGIN, SERVICE_SECRET, false),
        (OTHER, DISPATCH_ORIGIN, [23; 32], false),
        (OTHER, "https://elsewhere.example", SERVICE_SECRET, false),
    ] {
        let world = World::new();
        let created = world.create_staged_account().await;
        first_version_backup(&world, LOST, created);
        let mut body = other_first_version(&world, install, origin, secret)
            .body()
            .clone();
        body.record_max_age = Some(77);
        let held = IdentityDoc::sign(&world.key, body).unwrap();
        world
            .dispatch
            .fail_next(pubky_dispatch_client::testing::Fault::Error {
                path: "/identity".into(),
                code: ErrorCode::StaleIdentity,
                current: serde_json::json!({ "identity": held.signed() }),
            });
        let store = Arc::new(MemoryStore::new());
        let restored = Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            UserConfirmed::shown_and_confirmed(),
        )
        .await;
        let alarm = Alert::Equivocation {
            source: Source::Dispatch,
            version: 1,
        };
        let (error, alert) = if loses {
            (
                SignerError::NotNamed { install },
                Alert::ManagedByOtherInstall { install },
            )
        } else {
            (SignerError::Alarm(alarm.clone()), alarm)
        };
        assert_eq!(restored.unwrap_err(), error, "{install:?} at {origin}");
        let signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        assert_eq!(signer.alerts(), [alert], "{install:?} at {origin}");
    }
}

#[tokio::test]
async fn test_restore_delivers_no_first_version_already_published() {
    use pubky_dispatch_core::http::ErrorCode;
    use pubky_dispatch_core::records::IDENTITY_PATH;
    // The service took this first version and lost it since: it isn't delivered again.
    let world = World::new();
    let created = world.create_staged_account().await;
    let lost = first_version_backup(&world, [7; 16], created);
    let published = serde_json::to_vec(lost.signed()).unwrap();
    world.homeserver.set(IDENTITY_PATH, published);
    let error = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        UserConfirmed::shown_and_confirmed(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::Staged,
                ..
            })
        ),
        "{error:?}"
    );
    assert!(world.sent_docs().is_empty());
}

#[tokio::test]
async fn test_restore_at_a_staged_account_refuses_a_backup_that_builds_on_a_version() {
    let earlier = World::new();
    let (mut first, _) = earlier.enrolled().await;
    first.set_record_max_age(Some(86_400)).await.unwrap();
    // The account the second version builds on is gone: this one waits for a first version.
    let world = World::new();
    world.create_staged_account().await;
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        earlier.homeserver.file(SIGNER_BACKUP_PATH).unwrap(),
    );
    assert_eq!(
        world.backup().account_created(),
        world.dispatch.created(),
        "the same creation, so only the missing version refuses it"
    );
    let error = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        UserConfirmed::shown_and_confirmed(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(ClientError::Dispatch {
                code: pubky_dispatch_core::http::ErrorCode::Staged,
                ..
            })
        ),
        "{error:?}"
    );
    assert!(world.sent_docs().is_empty());
}

#[tokio::test]
async fn test_signer_own_earlier_backup_doesnt_stop_signing() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    // The backup of version 1 names this install: the next version goes out.
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    signer.set_record_max_age(None).await.unwrap();
    assert_eq!(signer.high_water().unwrap().unwrap().version, 3);
}

#[tokio::test]
async fn test_signer_an_unreadable_backup_is_replaced_with_an_alert() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        b"{\"envelopes\":[],\"sig\":\"x\"}".to_vec(),
    );
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    assert!(signer.alerts().contains(&Alert::BackupUnreadable));
    assert_eq!(world.backup().identity_doc().version(), 2);
}

#[tokio::test]
async fn test_signer_an_older_copy_at_the_dispatch_is_a_rollback_alarm() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    // The Dispatch goes back to version 1.
    world.dispatch.deliver_identity(&first).unwrap();
    let error = signer.set_record_max_age(None).await.unwrap_err();
    let alert = Alert::Rollback {
        source: Source::Dispatch,
        version: Some(1),
        generation: Some(1),
        high_water_version: 2,
    };
    assert_eq!(error, SignerError::Alarm(alert.clone()));
    assert!(signer.alerts().contains(&alert));
    // The high-water mark doesn't go back.
    assert_eq!(signer.high_water().unwrap().unwrap().version, 2);
}

#[tokio::test]
async fn test_signer_another_body_at_the_high_water_version_is_equivocation() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let second = signer.set_record_max_age(Some(86_400)).await.unwrap();
    // Another version 2, built on the same first version.
    let mut body = first.body().clone();
    body.version = 2;
    body.record_max_age = Some(3_600);
    let forked = IdentityDoc::sign(&world.key, body).unwrap();
    assert_ne!(forked.body_hash(), second.body_hash());
    world.dispatch.deliver_identity(&forked).unwrap();
    let error = signer.set_record_max_age(None).await.unwrap_err();
    let alert = Alert::Equivocation {
        source: Source::Dispatch,
        version: 2,
    };
    assert_eq!(error, SignerError::Alarm(alert.clone()));
    assert_eq!(
        signer.high_water().unwrap().unwrap().doc_hash,
        second.hash()
    );
}

#[tokio::test]
async fn test_signer_a_lost_answer_is_resent_with_the_same_bytes() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/v1/enroll".into(),
    });
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    assert!(signer.resume().await.is_err());
    assert!(signer.resume().await.is_err());
    signer.resume().await.unwrap();
    // The enrollment and the delivery each went out twice, the same bytes both times, and
    // the Dispatch took the retry (Dispatch wire 2.1, 7.4.2).
    world.assert_request_attempts(0, "POST", "/v1/enroll", 2);
    world.assert_request_attempts(0, "PUT", "/identity", 2);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        doc.signed()
    );
}

/// Run the enrollment with the store stopping before or after commit `n`, then reopen the
/// store as a restarted process would and finish.
async fn crash_at(fault: Fault) -> (World, Signer) {
    let world = World::new();
    let memory: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
    let faulty = Arc::new(FaultStore::new(Arc::clone(&memory), fault));
    let created = Signer::create(world.env(faulty.clone()), world.keyring(), DISPATCH_ORIGIN).await;
    if let Ok(mut signer) = created {
        let _ = signer.resume().await;
    }
    let env = world.env(memory);
    let mut signer = match Signer::open(env.clone(), world.keyring()).await {
        Ok(signer) => signer,
        Err(SignerError::Refused(Refusal::NotSetUp)) => {
            Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap()
        }
        Err(error) => panic!("{fault:?}: {error:?}"),
    };
    signer
        .resume()
        .await
        .unwrap_or_else(|e| panic!("{fault:?}: {e:?}"));
    (world, signer)
}

#[tokio::test]
async fn test_signer_enrollment_survives_a_crash_at_every_commit() {
    // Set up, observation kept, enrolled, backup sealed, backup written, delivered,
    // published: seven commits.
    let world = World::new();
    let counting = Arc::new(FaultStore::new(Arc::new(MemoryStore::new()), Fault::None));
    let mut signer = Signer::create(
        world.env(counting.clone()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(counting.commits(), 7);
    for n in 1..=counting.commits() + 1 {
        for fault in [Fault::StopBefore(n), Fault::StopAfter(n)] {
            let (world, signer) = crash_at(fault).await;
            let doc = signer.identity_doc().unwrap().unwrap();
            assert_eq!(doc.version(), 1, "{fault:?}");
            assert_eq!(
                world.dispatch.identity_doc().unwrap().signed(),
                doc.signed()
            );
            assert_eq!(world.published().unwrap().signed(), doc.signed());
            assert_eq!(world.backup().identity_doc().signed(), doc.signed());
            // Nothing signed twice: one enrollment, one document and one backup went out,
            // however often each was sent.
            assert_eq!(
                world.distinct_requests("POST", "/v1/enroll"),
                1,
                "{fault:?}"
            );
            assert_eq!(world.distinct_requests("PUT", "/identity"), 1, "{fault:?}");
            assert_eq!(
                world.homeserver.distinct_writes(SIGNER_BACKUP_PATH),
                1,
                "{fault:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_signer_a_failed_commit_sends_nothing_it_didnt_commit() {
    let world = World::new();
    let memory = Arc::new(MemoryStore::new());
    let flaky = FlakyStore::new(memory.clone());
    let mut signer = Signer::create(world.env(flaky.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    flaky.fail(true);
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::Store(StoreError::Unavailable));
    for _ in 0..3 {
        let _ = signer.resume().await;
    }
    // Nothing that wasn't committed reached the Dispatch or the Homeserver.
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 1);
    assert_eq!(world.backup().identity_doc().version(), 1);
    // A restart finds the store as committed, and the next change is signed once.
    flaky.fail(false);
    drop(signer);
    let mut restarted = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    restarted.set_record_max_age(Some(3_600)).await.unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().body().record_max_age,
        Some(3_600)
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_signer_a_store_that_cant_tell_is_read_again() {
    // The commit of the signed version is applied but answers `Unknown`: the signer reads its
    // state again, so it goes on from what the store holds (Dispatch wire 2.1).
    let world = World::new();
    // The enrollment takes seven commits; the eighth is the new version's first.
    let faulty = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        Fault::FailAfter(8),
    ));
    let mut signer = Signer::create(world.env(faulty), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::Store(StoreError::Unknown));
    signer.resume().await.unwrap();
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 2);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_signer_never_signs_a_version_twice_after_a_dropped_flow() {
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&first).unwrap();
    // Two changes, each refused with a rollback alarm after its document went out.
    for seconds in [3_600, 7_200] {
        let error = signer.set_record_max_age(Some(seconds)).await.unwrap_err();
        assert!(
            matches!(error, SignerError::Alarm(Alert::Rollback { .. })),
            "{error:?}"
        );
    }
    // And once more after a restart.
    drop(signer);
    let mut restarted = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    restarted.set_record_max_age(Some(60)).await.unwrap_err();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_signer_an_unreadable_backup_after_a_take_over_isnt_overwritten() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let other = [5; 16];
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&first, other))
        .unwrap();
    let garbage = b"not a backup".to_vec();
    world.homeserver.set(SIGNER_BACKUP_PATH, garbage.clone());
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: other });
    // Nothing written over the other install's backup, nothing delivered (Dispatch wire 3.13).
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), Some(garbage));
    assert!(world.sent_docs().iter().all(|d| d.version() == 1));
}

#[tokio::test]
async fn test_signer_a_missing_backup_after_a_take_over_isnt_written() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let other = [6; 16];
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&first, other))
        .unwrap();
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: other });
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), None);
}

#[tokio::test]
async fn test_signer_a_missing_backup_at_its_own_mark_is_written_again() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    assert!(signer.alerts().contains(&Alert::BackupMissing));
    assert_eq!(world.backup().identity_doc().version(), 2);
}

#[tokio::test]
async fn test_signer_a_dispatch_holding_nothing_under_a_mark_is_a_rollback() {
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::StaleIdentity,
        current: serde_json::Value::Null,
    });
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    let alert = Alert::Rollback {
        source: Source::Dispatch,
        version: None,
        generation: None,
        high_water_version: 1,
    };
    assert_eq!(error, SignerError::Alarm(alert.clone()));
    assert!(signer.alerts().contains(&alert));
}

#[tokio::test]
async fn test_signer_a_new_version_survives_a_crash_at_every_commit() {
    // Signed, backup sealed, backup written, delivered, published: five commits. Under each
    // fault the signer is asked again on the failing store, then restarted and asked for a
    // different change: no version may go out with two bodies (Dispatch wire 2.1, spec 4.3).
    for n in 1..=6 {
        for fault in [
            Fault::StopBefore(n),
            Fault::StopAfter(n),
            Fault::FailBefore(n),
            Fault::FailAfter(n),
        ] {
            let world = World::new();
            let memory = Arc::new(MemoryStore::new());
            let mut signer =
                Signer::create(world.env(memory.clone()), world.keyring(), DISPATCH_ORIGIN)
                    .await
                    .unwrap();
            signer.resume().await.unwrap();
            let faulty = Arc::new(FaultStore::new(memory.clone(), fault));
            drop(signer);
            let mut signer = Signer::open(world.env(faulty), world.keyring())
                .await
                .unwrap();
            let _ = signer.set_record_max_age(Some(86_400)).await;
            for _ in 0..3 {
                let _ = signer.resume().await;
            }
            drop(signer);
            let mut restarted = Signer::open(world.env(memory), world.keyring())
                .await
                .unwrap();
            restarted
                .resume()
                .await
                .unwrap_or_else(|e| panic!("{fault:?}: {e:?}"));
            let last = restarted.set_record_max_age(Some(3_600)).await.unwrap();
            world.assert_no_version_sent_twice();
            assert_eq!(
                world.dispatch.identity_doc().unwrap().signed(),
                last.signed(),
                "{fault:?}"
            );
            assert_eq!(
                world.published().unwrap().signed(),
                last.signed(),
                "{fault:?}"
            );
            assert_eq!(
                world.backup().identity_doc().signed(),
                last.signed(),
                "{fault:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_signer_an_unreadable_file_before_the_first_version_is_refused_before_it_signs() {
    use pubky_dispatch_core::records::IDENTITY_PATH;
    let garbage = b"not a document".to_vec();
    for (path, refusal, alerts) in [
        (IDENTITY_PATH, Refusal::HomeserverCopyUnreadable, vec![]),
        (
            SIGNER_BACKUP_PATH,
            Refusal::UnreadableBackup,
            vec![Alert::UnreadableBackupBeforeEnrollment],
        ),
    ] {
        let world = World::new();
        world.homeserver.set(path, garbage.clone());
        let store = Arc::new(MemoryStore::new());
        let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        // Every attempt is the same typed refusal, never the staged Dispatch's `503`.
        for _ in 0..2 {
            assert_eq!(signer.resume().await, Err(refusal.clone().into()));
        }
        assert_eq!(signer.alerts(), alerts);
        assert_eq!(signer.status(), SignerStatus::Enrolling);
        // Nothing written over the file, nothing signed or sent.
        assert_eq!(world.homeserver.file(path), Some(garbage.clone()));
        assert!(world.homeserver.writes.lock().unwrap().is_empty());
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 0);
        // Once the user removes it, the enrollment goes on from where it stopped.
        world.homeserver.files.lock().unwrap().remove(path);
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert_eq!(world.backup().identity_doc().version(), 1);
        assert_eq!(world.distinct_requests("POST", "/v1/enroll"), 1);
    }
}

#[tokio::test]
async fn test_signer_a_resumed_publication_never_overwrites_a_newer_identity() {
    // The signer stops after publishing version 2 but before keeping that, another install
    // then delivers and publishes version 3, and the restarted signer resumes: it doesn't
    // publish version 2 again over version 3 (Dispatch spec 4.3).
    let world = World::new();
    let memory = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(memory.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    // A new version takes five commits: signed, backup sealed and written, delivered,
    // published. The store stops before the fifth.
    let faulty = Arc::new(FaultStore::new(memory.clone(), Fault::StopBefore(5)));
    drop(signer);
    let mut signer = Signer::open(world.env(faulty), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(world.published().unwrap().version(), 2);
    let second = world.dispatch.identity_doc().unwrap();
    let theirs = world.other_install_version(&second, [7; 16]);
    world.dispatch.deliver_identity(&theirs).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::IDENTITY_PATH,
        serde_json::to_vec(theirs.signed()).unwrap(),
    );
    drop(signer);
    let mut restarted = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let error = restarted.resume().await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    assert_eq!(world.published().unwrap().signed(), theirs.signed());
}

/// Another body at `doc`'s version, signed with the identity key.
fn other_body(world: &World, doc: &IdentityDoc) -> IdentityDoc {
    let mut body = doc.body().clone();
    body.record_max_age = Some(7);
    IdentityDoc::sign(&world.key, body).unwrap()
}

/// Publish `doc` on the Homeserver, as someone holding the identity key could.
fn plant(world: &World, doc: &IdentityDoc) {
    world.homeserver.set(
        pubky_dispatch_core::records::IDENTITY_PATH,
        serde_json::to_vec(doc.signed()).unwrap(),
    );
}

#[tokio::test]
async fn test_signer_another_body_on_the_homeserver_is_an_alarm_then_republished_over() {
    // Version 2 reaches the Dispatch but not the Homeserver, which then shows another body at
    // version 2. The user is told, claims are held and nothing is signed on top. Once the
    // alert is cleared, the Dispatch's copy, this signer's own, is published over it (Dispatch
    // wire 3.3 "Deliver, then publish"), and signing goes on.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    *world.homeserver.failing_path.lock().unwrap() =
        Some(pubky_dispatch_core::records::IDENTITY_PATH.into());
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    *world.homeserver.failing_path.lock().unwrap() = None;
    let two = world.dispatch.identity_doc().unwrap();
    let other = other_body(&world, &two);
    plant(&world, &other);
    let alert = Alert::Equivocation {
        source: Source::Homeserver,
        version: 2,
    };
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Alarm(alert.clone())
    );
    // While the alert is held: kept as it is, and nothing signed on top.
    assert_eq!(signer.status(), SignerStatus::Alarm);
    let sent = world.sent_docs().len();
    for seconds in [3_600, 60] {
        let error = signer.set_record_max_age(Some(seconds)).await.unwrap_err();
        assert_eq!(error, SignerError::Alarm(alert.clone()));
    }
    assert_eq!(world.sent_docs().len(), sent);
    assert!(signer.alerts().contains(&alert));
    assert_eq!(world.published().unwrap().signed(), other.signed());
    // Cleared: the Dispatch's copy goes over it, and signing goes on.
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    assert!(!signer.alerts().contains(&alert));
    assert_eq!(world.published().unwrap().signed(), two.signed());
    assert_eq!(signer.status(), SignerStatus::Signing);
    let three = signer.set_record_max_age(Some(3_600)).await.unwrap();
    assert_eq!(world.published().unwrap().signed(), three.signed());
    // A third body planted after the clear is another equivocation: the alarm again, and
    // it is kept.
    let third = other_body(&world, &three);
    plant(&world, &third);
    let alert = Alert::Equivocation {
        source: Source::Homeserver,
        version: 3,
    };
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Alarm(alert.clone())
    );
    assert!(signer.alerts().contains(&alert));
    assert_eq!(world.published().unwrap().signed(), third.signed());
}

#[tokio::test]
async fn test_signer_another_body_replacing_a_published_version_is_republished_over_once_seen() {
    // The Homeserver held this signer's version 2, and another body at version 2 replaced
    // it: the next signing call raises the alarm before signing anything.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    let other = other_body(&world, &two);
    plant(&world, &other);
    let SignerError::Alarm(alert) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        two.signed()
    );
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    assert_eq!(world.published().unwrap().signed(), two.signed());
    signer.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_signer_another_body_on_the_homeserver_stays_once_another_install_signs() {
    // Cleared, the alarm leads to publication only when the Dispatch holds this signer's
    // newest version: here another install's newer one stops it instead.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    let other = other_body(&world, &two);
    plant(&world, &other);
    let SignerError::Alarm(alert) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&two, [7; 16]))
        .unwrap();
    let error = signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    assert_eq!(world.published().unwrap().signed(), other.signed());
}

#[tokio::test]
async fn test_signer_a_newer_homeserver_version_of_its_own_stops_signing() {
    // The Homeserver holds a version 9 this install signed, at data epoch 2, as after its
    // records went back. Signing above it with the older records would roll the identity's
    // state back, so the change is refused, and nothing more is signed (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let mut body = first.body().clone();
    body.version = 9;
    body.data_epoch = 2;
    let nine = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::IDENTITY_PATH,
        serde_json::to_vec(nine.signed()).unwrap(),
    );
    let behind = SignerError::Refused(Refusal::RecordsBehind { version: 9 });
    let sent = world.sent_docs().len();
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert_eq!(error, behind);
    // Found before anything was signed: nothing was sent.
    assert_eq!(world.sent_docs().len(), sent);
    let alert = Alert::RecordsBehind {
        source: Source::Homeserver,
        version: 9,
        high_water_version: 1,
    };
    assert!(signer.alerts().contains(&alert));
    assert_eq!(signer.status(), SignerStatus::RecordsBehind { version: 9 });
    // It stays so, cleared alert or not, and the Homeserver keeps version 9.
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    assert!(signer.alerts().contains(&alert));
    for seconds in [60, 120] {
        let error = signer.set_record_max_age(Some(seconds)).await.unwrap_err();
        assert_eq!(error, behind);
    }
    assert_eq!(world.sent_docs().len(), sent);
    assert!(world.sent_docs().iter().all(|d| d.version() < 9));
    assert_eq!(world.published().unwrap().signed(), nine.signed());
}

/// A version `version` of this install's own above `doc`, at data epoch 2, and its signer
/// backup, as the install wrote them before its records went back.
fn own_newer(world: &World, doc: &IdentityDoc, version: u64) -> (IdentityDoc, Vec<u8>) {
    let mut body = doc.body().clone();
    body.version = version;
    body.data_epoch = 2;
    let newer = IdentityDoc::sign(&world.key, body).unwrap();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        newer.clone(),
        world.backup().account_created(),
        &[],
        &[],
        Limits::default(),
        &[],
        None,
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    (newer, serde_json::to_vec(&backup).unwrap())
}

#[tokio::test]
async fn test_signer_records_behind_keep_the_backup_to_restore_from() {
    // The Dispatch and the signer backup hold this install's own version 9, and the store,
    // reopened, holds its records at version 1, as after a restore of an old device backup.
    // A change is refused before anything is signed: no version 2 is backed up or sent, so
    // the backup still holds version 9 to restore from (Dispatch wire 3.13).
    let world = World::new();
    let (signer, memory) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let (nine, backup) = own_newer(&world, &first, 9);
    world.dispatch.deliver_identity(&nine).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let sent = world.sent_docs().len();
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    let behind = SignerError::Refused(Refusal::RecordsBehind { version: 9 });
    assert_eq!(
        signer.set_record_max_age(Some(3_600)).await.unwrap_err(),
        behind
    );
    assert_eq!(world.backup().identity_doc().signed(), nine.signed());
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        nine.signed()
    );
    // Reopened again, it stays behind.
    drop(signer);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    assert_eq!(signer.status(), SignerStatus::RecordsBehind { version: 9 });
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        behind
    );
    assert_eq!(world.backup().identity_doc().signed(), nine.signed());
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_signer_a_newer_own_backup_alone_shows_the_records_behind() {
    // Only the backup holds the newer version: the Dispatch is still at version 1.
    let world = World::new();
    let (signer, memory) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let (nine, backup) = own_newer(&world, &first, 9);
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert_eq!(
        error,
        SignerError::Refused(Refusal::RecordsBehind { version: 9 })
    );
    assert!(signer.alerts().contains(&Alert::RecordsBehind {
        source: Source::Backup,
        version: 9,
        high_water_version: 1,
    }));
    assert_eq!(world.backup().identity_doc().signed(), nine.signed());
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 1);
}

#[tokio::test]
async fn test_signer_a_resumed_backup_write_never_overwrites_a_newer_own_backup() {
    // A version 2 was signed and its backup write failed. Meanwhile the Homeserver shows a
    // backup of this install's own version 9: the resumed write stops there, so the backup
    // to restore from stays, and version 2 is never sent.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    *world.homeserver.failing_path.lock().unwrap() = None;
    let (nine, backup) = own_newer(&world, &first, 9);
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let error = signer.resume().await.unwrap_err();
    assert_eq!(
        error,
        SignerError::Refused(Refusal::RecordsBehind { version: 9 })
    );
    assert_eq!(world.backup().identity_doc().signed(), nine.signed());
    assert!(world.sent_docs().iter().all(|d| d.version() < 2));
}

#[tokio::test]
async fn test_signer_a_newer_dispatch_version_of_its_own_isnt_adopted() {
    // The Dispatch holds a version 2 this install signed, listing an app and a renewal its
    // records don't hold. It isn't adopted, nor built on: this install's records are behind
    // (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let mut body = first.body().clone();
    body.version = 2;
    body.apps.push(pubky_dispatch_core::records::ListedApp {
        app_id: [3; 16],
        cert: [4; 32],
    });
    body.renewed
        .push(pubky_dispatch_core::records::RenewedCert {
            app_id: [3; 16],
            cert: [5; 32],
            until: None,
        });
    let two = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&two).unwrap();
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert_eq!(
        error,
        SignerError::Refused(Refusal::RecordsBehind { version: 2 })
    );
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        first.signed()
    );
    assert!(signer.alerts().contains(&Alert::RecordsBehind {
        source: Source::Dispatch,
        version: 2,
        high_water_version: 1,
    }));
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        two.signed()
    );
    assert!(world.sent_docs().iter().all(|d| d.version() <= 2));
}

#[tokio::test]
async fn test_signer_a_homeserver_copy_at_a_higher_generation_but_lower_version_isnt_adopted() {
    // Only a higher version at no lower generation is newer (Dispatch spec 4.3): a copy that
    // raises the generation but lowers the version, which an honest key never signs, doesn't
    // move the mark back. The newest version is published over it.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let mut body = first.body().clone();
    body.generation += 1;
    body.signer = [7; 16];
    let odd = IdentityDoc::sign(&world.key, body).unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::IDENTITY_PATH,
        serde_json::to_vec(odd.signed()).unwrap(),
    );
    let changed = signer.set_record_max_age(Some(3_600)).await.unwrap();
    assert_eq!(changed.version(), 3);
    assert_eq!(signer.high_water().unwrap().unwrap().version, 3);
    assert_eq!(
        signer.status(),
        pubky_dispatch_signer::SignerStatus::Signing
    );
    assert_eq!(world.published().unwrap().signed(), changed.signed());
}

#[tokio::test]
async fn test_signer_a_newer_homeserver_version_by_another_install_stops_signing() {
    // The reviewer's sequence: the Homeserver holds a verified version 4 that another install
    // signed, the Dispatch is at this signer's version 1. The signer stops at the first
    // publication, so it never signs a version 4 of its own (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let mut body = first.body().clone();
    body.version = 4;
    body.signer = [7; 16];
    let theirs = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::IDENTITY_PATH,
        serde_json::to_vec(theirs.signed()).unwrap(),
    );
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    assert_eq!(
        signer.status(),
        pubky_dispatch_signer::SignerStatus::ManagedBy { install: [7; 16] }
    );
    for seconds in [3_600, 60] {
        let error = signer.set_record_max_age(Some(seconds)).await.unwrap_err();
        assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    }
    // Nothing of this install's at version 4, and the other install's copy stays published.
    assert!(world.sent_docs().iter().all(|d| d.version() < 4));
    assert_eq!(world.published().unwrap().signed(), theirs.signed());
}

#[tokio::test]
async fn test_signer_clearing_an_alarm_once_another_install_signs_delivers_nothing() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&first).unwrap();
    let SignerError::Alarm(alert) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    // Another install then takes over.
    let second = signer.identity_doc().unwrap().unwrap();
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&second, [7; 16]))
        .unwrap();
    signer.set_record_max_age(Some(120)).await.unwrap_err();
    assert_eq!(
        signer.status(),
        pubky_dispatch_signer::SignerStatus::ManagedBy { install: [7; 16] }
    );
    let sent = world.sent_docs().len();
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    assert_eq!(world.sent_docs().len(), sent);
    // No flow is left behind: resuming has nothing to do.
    signer.resume().await.unwrap();
}

#[tokio::test]
async fn test_signer_a_single_answer_without_a_copy_is_cleared_by_the_dispatchs_copy() {
    // One `409 stale_identity` answers that the Dispatch holds no copy: a rollback alarm.
    // Nothing is delivered again for it, since a Dispatch that lost the account's state must
    // not start it afresh (Dispatch spec 6.5). Cleared, the Dispatch's copy is read instead: it
    // is the mark, so the Dispatch is confirmed and signing goes on.
    use pubky_dispatch_client::testing::Fault as DispatchFault;
    use pubky_dispatch_core::http::ErrorCode;
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::StaleIdentity,
        current: serde_json::Value::Null,
    });
    let SignerError::Alarm(alert) = signer.set_record_max_age(Some(86_400)).await.unwrap_err()
    else {
        panic!("no alarm")
    };
    assert!(matches!(alert, Alert::Rollback { version: None, .. }));
    let sent = world.sent_docs().len();
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    assert_eq!(world.sent_docs().len(), sent);
    assert!(signer.alerts().is_empty());
    assert_eq!(signer.status(), SignerStatus::Signing);
    signer.set_record_max_age(Some(3_600)).await.unwrap();
}

#[tokio::test]
async fn test_signer_a_dispatch_that_lost_its_copy_stays_unconfirmed_after_the_clear() {
    // The Dispatch really holds nothing: clearing the alert reads its copy, finds none, and
    // raises the alarm again. Nothing is signed; the way out is a provider loss.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.dispatch.lose_identity();
    let SignerError::Alarm(alert) = signer.set_record_max_age(Some(86_400)).await.unwrap_err()
    else {
        panic!("no alarm")
    };
    assert!(matches!(alert, Alert::Rollback { version: None, .. }));
    assert_eq!(
        signer
            .clear_alert(&occurrence(&signer, &alert))
            .await
            .unwrap_err(),
        SignerError::Alarm(alert.clone())
    );
    assert!(signer.alerts().contains(&alert));
    assert_eq!(signer.status(), SignerStatus::Alarm);
    let sent = world.sent_docs().len();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert_eq!(world.sent_docs().len(), sent);
    assert!(world.dispatch.identity_doc().is_none());
}

#[tokio::test]
async fn test_signer_run_republishes_over_an_older_missing_or_unreadable_copy() {
    // Version 2 was published, then the Homeserver's copy went back to version 1, went
    // missing, or stopped reading: each time, the next run publishes the Dispatch's copy, this
    // signer's own version 2, again (Dispatch wire 3.3 "Deliver, then publish"). A Homeserver
    // that is down fails the run, as it fails every check of the copies, and the next run
    // republishes.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    let path = pubky_dispatch_core::records::IDENTITY_PATH;
    let restore = [
        Some(serde_json::to_vec(first.signed()).unwrap()),
        None,
        Some(b"not a document".to_vec()),
    ];
    for copy in restore {
        match copy {
            Some(bytes) => world.homeserver.set(path, bytes),
            None => {
                world.homeserver.files.lock().unwrap().remove(path);
            }
        }
        signer.run_due().await.unwrap();
        assert_eq!(world.published().unwrap().signed(), two.signed());
    }
    plant(&world, &first);
    *world.homeserver.down.lock().unwrap() = true;
    let error = signer.run_due().await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    *world.homeserver.down.lock().unwrap() = false;
    assert_eq!(world.published().unwrap().signed(), first.signed());
    signer.run_due().await.unwrap();
    assert_eq!(world.published().unwrap().signed(), two.signed());
    // A copy that is the newest version already isn't written again.
    let writes = world.homeserver.writes.lock().unwrap().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.homeserver.writes.lock().unwrap().len(), writes);
    // Republishing signs nothing.
    world.assert_no_version_sent_twice();
    assert_eq!(world.sent_docs().last().unwrap().signed(), two.signed());
}

#[tokio::test]
async fn test_signer_run_never_republishes_over_another_body_or_a_newer_copy() {
    // Another body at version 2 stays the alarm, and the run writes nothing over it until the
    // user clears it. A newer copy by another install stops this install, and stays
    // published.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    let other = other_body(&world, &two);
    plant(&world, &other);
    let error = signer.run_due().await.unwrap_err();
    assert!(matches!(error, SignerError::Alarm(_)), "{error:?}");
    let _ = signer.run_due().await;
    assert_eq!(world.published().unwrap().signed(), other.signed());

    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    let theirs = world.other_install_version(&two, [7; 16]);
    plant(&world, &theirs);
    assert_eq!(
        signer.run_due().await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    let _ = signer.run_due().await;
    assert_eq!(world.published().unwrap().signed(), theirs.signed());
}

#[tokio::test]
async fn test_signer_too_large_that_binds_the_body_is_final() {
    // A `413 too_large` that binds the delivery as sent, its body included, refuses those
    // bytes for good: the version stays spent and isn't sent again (Dispatch wire 7.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world
        .dispatch
        .fail_next(pubky_dispatch_client::testing::Fault::Error {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::TooLarge,
            current: serde_json::Value::Null,
        });
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(ClientError::Dispatch { status: 413, .. })
        ),
        "{error:?}"
    );
    let refused = world.sent_docs().last().unwrap().clone();
    signer.run_due().await.unwrap();
    assert_eq!(
        world
            .sent_docs()
            .iter()
            .filter(|doc| doc.version() == refused.version())
            .count(),
        1,
        "the refused version isn't sent again"
    );
}

#[tokio::test]
async fn test_signer_too_large_before_the_body_isnt_final() {
    // A `413 too_large` the Dispatch gave before it read the body binds no body: it may answer
    // a request whose length was changed on the way, so the delivery isn't refused for good.
    // Its version isn't spent: the next run delivers the same bytes (Dispatch wire 7.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world
        .dispatch
        .fail_next(pubky_dispatch_client::testing::Fault::BeforeTheBody {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::TooLarge,
        });
    let error = signer.set_record_max_age(Some(3_600)).await.unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(ClientError::BodyUnread {
                status: 413,
                code: pubky_dispatch_core::http::ErrorCode::TooLarge,
                ..
            })
        ),
        "{error:?}"
    );
    let refused = world.sent_docs().last().unwrap().clone();
    signer.run_due().await.unwrap();
    let sent = world.sent_docs();
    assert_eq!(
        sent.iter()
            .filter(|doc| doc.version() == refused.version())
            .count(),
        2,
        "the same version sent again"
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_signer_pending_delivery_keeps_the_original_account() {
    use pubky_dispatch_client::{ClientError, testing::Fault as DispatchFault};
    use pubky_dispatch_core::http::{ErrorCode, header};
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let created = world.dispatch.created();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    assert!(signer.set_record_max_age(Some(60)).await.is_err());
    let original = world
        .transport
        .requests()
        .into_iter()
        .rfind(|request| request.method == "PUT" && request.path_and_query.ends_with("/identity"))
        .unwrap();
    assert_eq!(world.backup().account_created(), created);
    drop(signer);
    let replacement = world.create_after_erasure().await;
    let start = world.transport.requests().len();
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    let error = signer.resume().await.unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::Conflict,
                ..
            })
        ),
        "{error:?}"
    );
    let requests = world.transport.requests();
    assert_eq!(requests.len() - start, 1);
    let retry = &requests[start];
    assert_eq!(retry.body, original.body);
    assert_eq!(
        retry.header(header::CREATED),
        original.header(header::CREATED)
    );
    assert_eq!(
        retry.header(header::CREATED),
        Some(pubky_dispatch_core::time::rfc3339(created).as_str())
    );
    assert_eq!(world.dispatch.created(), replacement);
    assert!(world.dispatch.identity_doc().is_none());
    assert_eq!(world.backup().account_created(), created);
}
