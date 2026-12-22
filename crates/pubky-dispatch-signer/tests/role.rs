//! The two calls with which an app that holds the identity key signs, against the scripted
//! Dispatch (Dispatch spec 4.3, 12.8): going on by itself only while its own install is named,
//! taking over when the user starts it, both past a refused backup with the key alone, never
//! past a failure, and finished by calling again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pubky_dispatch_client::StoreError;
use pubky_dispatch_client::store::{MemoryStore, StateStore, WriteBatch};
use pubky_dispatch_client::testing::Fault;
use pubky_dispatch_client::transport::MockTransport;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    AppCert, IDENTITY_PATH, IdentityDoc, SIGNER_BACKUP_PATH, app_record_path,
};
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    KeyRecoveryStop, Refusal, RestoredSigner, Signer, SignerEnv, SignerError, SignerStatus,
    UserConfirmed,
};

const OTHER: [u8; 16] = [9; 16];

/// The call that goes on by itself with the signer ID it holds, or the user's take-over.
#[derive(Clone, Copy, Debug)]
enum Call {
    Own([u8; 16]),
    TakeOver,
}

impl Call {
    async fn with(self, world: &World, env: SignerEnv) -> Result<RestoredSigner, SignerError> {
        let confirmed = UserConfirmed::by_own_action();
        match self {
            Self::Own(id) => Signer::restore_own(env, world.keyring(), id, confirmed).await,
            Self::TakeOver => Signer::take_over_signing(env, world.keyring(), confirmed).await,
        }
    }

    async fn on(
        self,
        world: &World,
        store: &Arc<MemoryStore>,
    ) -> Result<RestoredSigner, SignerError> {
        self.with(world, world.env(store.clone())).await
    }
}

fn empty() -> Arc<MemoryStore> {
    Arc::new(MemoryStore::new())
}

fn not_named(install: [u8; 16]) -> SignerError {
    SignerError::NotNamed { install }
}

/// A store holding the signer's records as `store` holds them now, as a device backup of the
/// app does.
fn copy_of(world: &World, store: &Arc<MemoryStore>) -> Arc<MemoryStore> {
    let ns = signer_namespace(&world.key.public());
    let copy = empty();
    let mut batch = WriteBatch::new();
    for (key, value) in store.scan(&ns, b"", None, 1_000).unwrap() {
        batch.put(&ns, key, value).unwrap();
    }
    copy.commit(batch).unwrap();
    copy
}

fn remove(world: &World, path: &str) {
    world.homeserver.files.lock().unwrap().remove(path);
}

/// An install that signs, with an app whose certificate its public record shows and one with
/// no public record, whose certificate only this install and its backup hold.
struct Enrolled {
    world: World,
    store: Arc<MemoryStore>,
    install: [u8; 16],
    kept: [u8; 16],
    lost: App,
    lost_cert: AppCert,
    /// The backup from before either app.
    older_backup: Vec<u8>,
}

impl Enrolled {
    async fn new() -> Self {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let older_backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        let (kept, _) = joined(&world, &mut signer, 3).await;
        let (lost, lost_cert) = joined(&world, &mut signer, 5).await;
        remove(&world, &app_record_path(&lost.keys.app_id_bytes()));
        Self {
            install: signer.install_id(),
            kept: kept.keys.app_id_bytes(),
            lost,
            lost_cert,
            older_backup,
            store,
            world,
        }
    }

    fn lost_id(&self) -> [u8; 16] {
        self.lost.keys.app_id_bytes()
    }

    /// Leave the Homeserver with a backup that is missing, unreadable or stale.
    fn lose_backup(&self, how: &str) {
        match how {
            "missing" => remove(&self.world, SIGNER_BACKUP_PATH),
            "unreadable" => self
                .world
                .homeserver
                .set(SIGNER_BACKUP_PATH, b"{}".to_vec()),
            _ => self
                .world
                .homeserver
                .set(SIGNER_BACKUP_PATH, self.older_backup.clone()),
        }
    }

    /// The version the Dispatch holds, and what the Homeserver does.
    fn held(&self) -> (IdentityDoc, Option<Vec<u8>>, Option<Vec<u8>>) {
        let files = &self.world.homeserver;
        (
            self.world.dispatch.identity_doc().unwrap(),
            files.file(IDENTITY_PATH),
            files.file(SIGNER_BACKUP_PATH),
        )
    }

    /// The records of an install whose app list was read, `restored`, signs on with `kept`
    /// listed, and a new app joins.
    async fn signs_with_kept(&self, restored: &mut RestoredSigner) {
        let signer = &mut restored.signer;
        let doc = signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&self.kept).is_some());
        self.world.assert_no_version_sent_twice();
        signs_on(&self.world, signer).await;
        joined(&self.world, signer, 7).await;
    }
}

/// The env of `store` where `run` happens once, right before the first request to `method` at
/// `path`.
fn env_with_event(
    world: &World,
    store: Arc<dyn StateStore>,
    method: &'static str,
    path: &'static str,
    run: impl FnOnce() + Send + 'static,
) -> SignerEnv {
    let dispatch = world.dispatch.clone();
    let run = Mutex::new(Some(run));
    let mut env = world.env(store);
    env.transport = Arc::new(MockTransport::with_handler(move |request| {
        if request.method == method && request.path_and_query.ends_with(path) {
            let run = run.lock().unwrap().take();
            if let Some(run) = run {
                run();
            }
        }
        dispatch.handle(request)
    }));
    env
}

#[tokio::test]
async fn test_restore_own_goes_on_while_its_own_install_is_named() {
    let case = Enrolled::new().await;
    let store = empty();
    let own = Call::Own(case.install);
    let restored = own.on(&case.world, &store).await.unwrap();
    let install = restored.signer.install_id();
    assert_ne!(install, case.install);
    assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new());
    drop(restored);

    // Again on that store, with the ID kept before or the new one, and as a take-over: it
    // signs already, so nothing is sent.
    let held = case.held();
    let sent = case.world.sent_docs().len();
    for call in [own, Call::Own(install), Call::TakeOver] {
        let restored = call.on(&case.world, &store).await.unwrap();
        assert_eq!(restored.signer.install_id(), install);
        assert_eq!(case.world.sent_docs().len(), sent);
        assert_eq!(case.held(), held);
    }

    let mut restored = own.on(&case.world, &store).await.unwrap();
    let doc = restored.signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&case.lost_id()).is_some());
    case.signs_with_kept(&mut restored).await;
}

#[tokio::test]
async fn test_restore_own_leaves_the_role_with_another_install() {
    // Another install took over. The install it took over from, and an empty store with that
    // one's signer ID, leave the role there, whatever the Homeserver shows, and write nothing.
    for files in ["current", "older", "no backup", "unreadable backup"] {
        let case = Enrolled::new().await;
        let (_, older_doc, older_backup) = case.held();
        let other_store = empty();
        let other = Call::TakeOver.on(&case.world, &other_store).await.unwrap();
        let other_id = other.signer.install_id();
        drop(other);
        match files {
            "older" => {
                let homeserver = &case.world.homeserver;
                homeserver.set(IDENTITY_PATH, older_doc.unwrap());
                homeserver.set(SIGNER_BACKUP_PATH, older_backup.unwrap());
            }
            "no backup" => case.lose_backup("missing"),
            "unreadable backup" => case.lose_backup("unreadable"),
            _ => {}
        }
        let held = case.held();
        let sent = case.world.transport.requests().len();
        for store in [case.store.clone(), empty()] {
            for _ in 0..2 {
                let refused = Call::Own(case.install).on(&case.world, &store).await;
                assert_eq!(refused.unwrap_err(), not_named(other_id), "{files}");
            }
        }
        assert_eq!(case.held(), held, "{files}");
        case.world
            .assert_request_attempts(sent, "PUT", "/identity", 0);
        case.world
            .assert_request_attempts(sent, "POST", "/enroll", 0);

        // The other install signs on, and the user can take over from it in place.
        let mut other = Signer::open(case.world.env(other_store), case.world.keyring())
            .await
            .unwrap();
        other.set_record_max_age(Some(60)).await.unwrap();
        drop(other);
        let mut taken = Call::TakeOver.on(&case.world, &case.store).await.unwrap();
        assert_eq!(taken.signer.install_id(), case.install);
        assert_eq!(taken.cut_off, Vec::<[u8; 16]>::new(), "{files}");
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_goes_on_with_the_key_alone_past_a_refused_backup() {
    for how in ["missing", "unreadable", "stale"] {
        for own in [true, false] {
            let case = Enrolled::new().await;
            case.lose_backup(how);
            let call = if own {
                Call::Own(case.install)
            } else {
                Call::TakeOver
            };
            let mut restored = call.on(&case.world, &empty()).await.unwrap();
            // The app whose certificate no copy shows is cut off, and no other.
            assert_eq!(restored.cut_off, [case.lost_id()], "{how}, {call:?}");
            let doc = restored.signer.identity_doc().unwrap().unwrap();
            assert!(doc.listed_cert(&case.lost_id()).is_none());
            assert!(
                case.world
                    .dispatch
                    .app(&case.lost_id())
                    .revoked_at
                    .is_some()
            );
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_in_place_goes_on_with_the_key_alone_past_a_refused_backup() {
    for how in ["missing", "unreadable", "stale"] {
        // Records put back behind a newer version of this install's own.
        let case = Enrolled::new().await;
        let earlier = copy_of(&case.world, &case.store);
        let mut signer = Signer::open(case.world.env(case.store.clone()), case.world.keyring())
            .await
            .unwrap();
        signer.set_record_max_age(Some(60)).await.unwrap();
        drop(signer);
        case.lose_backup(how);
        let own = Call::Own(case.install);
        let mut restored = own.on(&case.world, &earlier).await.unwrap();
        // Its own records hold every certificate.
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{how}");
        assert_eq!(restored.signer.install_id(), case.install);
        case.signs_with_kept(&mut restored).await;

        // Another install took over, and an app joined there.
        let case = Enrolled::new().await;
        let mut other = Call::TakeOver.on(&case.world, &empty()).await.unwrap();
        let (app, _) = joined(&case.world, &mut other.signer, 11).await;
        let app = app.keys.app_id_bytes();
        remove(&case.world, &app_record_path(&app));
        drop(other);
        case.lose_backup(how);
        let taken = Call::TakeOver.on(&case.world, &case.store).await;
        let mut taken = taken.unwrap();
        assert_eq!(taken.cut_off, [app], "{how}");
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_restores_an_earlier_copy_with_a_version_unsent() {
    // A copy of this install's records from while it still had a version to send, behind two
    // versions it delivered since: one call of either kind goes on from the newest version.
    for own in [true, false] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let mut signer = Signer::open(world.env(case.store.clone()), world.keyring())
            .await
            .unwrap();
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        signer.set_record_max_age(Some(60)).await.unwrap_err();
        let earlier = copy_of(world, &case.store);
        signer.resume().await.unwrap();
        signer.set_record_max_age(Some(120)).await.unwrap();
        drop(signer);
        let newest = world.dispatch.identity_doc().unwrap();
        let call = if own {
            Call::Own(case.install)
        } else {
            Call::TakeOver
        };
        let mut restored = call.on(world, &earlier).await.unwrap();
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{call:?}");
        let doc = restored.signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.version(), newest.version() + 1, "{call:?}");
        assert_eq!(doc.body().signer, case.install);
        case.signs_with_kept(&mut restored).await;
    }
}

#[tokio::test]
async fn test_role_repeated_call_writes_what_the_homeserver_refused() {
    // The version is delivered and the Homeserver takes neither the backup nor
    // `identity.json`, or not the backup alone: the call made again writes them, with no
    // other version.
    for own in [true, false] {
        for all in [true, false] {
            let case = Enrolled::new().await;
            let world = &case.world;
            let call = if own {
                Call::Own(case.install)
            } else {
                Call::TakeOver
            };
            if all {
                *world.homeserver.failing_puts.lock().unwrap() = true;
            } else {
                *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
            }
            let store = empty();
            let first = call.on(world, &store).await;
            assert_eq!(first.is_err(), all, "{call:?}: {first:?}");
            drop(first);
            let held = world.dispatch.identity_doc().unwrap();
            assert_ne!(held.body().signer, case.install);
            let sent = world.sent_docs().len();
            *world.homeserver.failing_puts.lock().unwrap() = false;
            *world.homeserver.failing_path.lock().unwrap() = None;

            let mut restored = call.on(world, &store).await.unwrap();
            assert_eq!(restored.signer.install_id(), held.body().signer);
            assert_eq!(world.sent_docs().len(), sent, "{call:?}, all {all}");
            assert_eq!(world.backup().identity_doc().signed(), held.signed());
            assert_eq!(world.published().unwrap().signed(), held.signed());
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_failure_never_leads_to_the_key_alone() {
    // With no backup, only what every copy shows lets the recovery go on. A failure is the
    // error, with nothing signed, and the same call goes through later.
    let calls = [Some(()), None];
    for fault in [
        "backup",
        "identity.json",
        "account",
        "apps",
        "refused",
        "store",
    ] {
        for own in calls {
            let case = Enrolled::new().await;
            case.lose_backup("missing");
            let call = own.map_or(Call::TakeOver, |()| Call::Own(case.install));
            let world = &case.world;
            let store = FlakyStore::new(empty());
            let unreachable = |path: &str| Fault::Unreachable {
                path: path.into(),
                after: 0,
            };
            match fault {
                "backup" => {
                    *world.homeserver.failing_read_path.lock().unwrap() =
                        Some(SIGNER_BACKUP_PATH.into());
                }
                "identity.json" => {
                    *world.homeserver.failing_read_path.lock().unwrap() =
                        Some(IDENTITY_PATH.into());
                }
                "account" => world.dispatch.fail_next(unreachable("/account")),
                "apps" => world.dispatch.fail_next(unreachable("/apps")),
                "refused" => world.dispatch.fail_next(Fault::Error {
                    path: "/apps".into(),
                    code: ErrorCode::Unavailable,
                    current: serde_json::Value::Null,
                }),
                _ => store.fail(true),
            }
            let sent = world.transport.requests().len();
            let failed = call.with(world, world.env(store.clone())).await;
            let error = failed.unwrap_err();
            let expected = match fault {
                "backup" | "identity.json" => matches!(error, SignerError::Homeserver(_)),
                "account" | "apps" => matches!(error, SignerError::Dispatch(_)),
                "refused" => {
                    error == SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::NotServing))
                }
                _ => error == SignerError::Store(StoreError::Unavailable),
            };
            assert!(expected, "{fault}, {call:?}: {error:?}");
            world.assert_request_attempts(sent, "PUT", "/identity", 0);
            world.assert_request_attempts(sent, "POST", "/enroll", 0);

            *world.homeserver.failing_read_path.lock().unwrap() = None;
            store.fail(false);
            let mut restored = call.with(world, world.env(store)).await.unwrap();
            assert_eq!(restored.cut_off, [case.lost_id()], "{fault}, {call:?}");
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_stopped_call_is_finished_by_either() {
    // Stopped at each request that changes the Dispatch, unsent or with its answer lost, the
    // call is finished by itself again or by the other one, as one install, and still names
    // the app cut off.
    let stops = [
        ("/enroll", 0, true),
        ("/identity", 0, true),
        ("/identity", 1, true),
        ("/identity", 0, false),
    ];
    for (path, after, key_alone) in stops {
        for taken in [false, true] {
            for (first_own, again_own) in [(true, true), (true, false), (false, true)] {
                let case = Enrolled::new().await;
                if key_alone {
                    case.lose_backup("missing");
                }
                let world = &case.world;
                let call = |own: bool| {
                    if own {
                        Call::Own(case.install)
                    } else {
                        Call::TakeOver
                    }
                };
                let path = path.to_owned();
                let label = format!("{path} {after} {key_alone} {taken} {first_own} {again_own}");
                world.dispatch.fail_next(if taken {
                    Fault::LoseAnswerAfter { path, after }
                } else {
                    Fault::Unreachable { path, after }
                });
                let store = empty();
                let stopped = call(first_own).on(world, &store).await;
                assert!(
                    matches!(stopped, Err(SignerError::Dispatch(_))),
                    "{label}: {stopped:?}"
                );
                let mut restored = call(again_own).on(world, &store).await.unwrap();
                let expected = if key_alone {
                    vec![case.lost_id()]
                } else {
                    Vec::new()
                };
                assert_eq!(restored.cut_off, expected, "{label}");
                let named: Vec<_> = world
                    .sent_docs()
                    .iter()
                    .map(|doc| doc.body().signer)
                    .filter(|signer| *signer != case.install)
                    .collect();
                let install = restored.signer.install_id();
                assert!(named.iter().all(|signer| *signer == install), "{label}");
                case.signs_with_kept(&mut restored).await;
            }
        }
    }
}

#[tokio::test]
async fn test_role_another_install_takes_over_during_the_call() {
    // Another install's version arrives after this call read the copies and before it sent its
    // own version, or its enrollment: the call that goes on by itself loses, and leaves the
    // role there. The user's take-over loses at most once.
    for (method, path) in [("PUT", "/identity"), ("POST", "/enroll")] {
        for how in ["matching", "missing"] {
            if how == "matching" && path == "/enroll" {
                continue;
            }
            for own in [true, false] {
                let case = Enrolled::new().await;
                if how == "missing" {
                    case.lose_backup(how);
                }
                let world = &case.world;
                let before = world.dispatch.identity_doc().unwrap();
                let theirs = world.other_install_version(&before, OTHER);
                let (dispatch, delivered) = (world.dispatch.clone(), theirs.clone());
                let store = empty();
                let env = env_with_event(world, store.clone(), method, path, move || {
                    dispatch.deliver_identity(&delivered).unwrap();
                });
                let label = format!("{path}, {how}, own {own}");
                if own {
                    let call = Call::Own(case.install);
                    let refused = call.with(world, env).await.unwrap_err();
                    assert_eq!(refused, not_named(OTHER), "{label}");
                    let refused = call.on(world, &store).await.unwrap_err();
                    assert_eq!(refused, not_named(OTHER), "{label}");
                    let held = world.dispatch.identity_doc().unwrap();
                    assert_eq!(held.signed(), theirs.signed(), "{label}");
                    continue;
                }
                let taken = match Call::TakeOver.with(world, env).await {
                    Err(error) => {
                        assert_eq!((error, path), (not_named(OTHER), "/identity"), "{label}");
                        Call::TakeOver.on(world, &store).await
                    }
                    taken => taken,
                };
                case.signs_with_kept(&mut taken.unwrap()).await;
            }
        }
    }
}

#[tokio::test]
async fn test_role_pending_recovery_goes_on_after_what_it_read_changed() {
    // A recovery stopped before its enrollment arrived, and the certificate it hadn't found
    // is published since: the call reads again and cuts nothing off.
    for own in [true, false] {
        let case = Enrolled::new().await;
        case.lose_backup("missing");
        let call = if own {
            Call::Own(case.install)
        } else {
            Call::TakeOver
        };
        case.world.dispatch.fail_next(Fault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        });
        let store = empty();
        call.on(&case.world, &store).await.unwrap_err();
        publish_record(&case.world, &case.lost, &case.lost_cert);
        let mut restored = call.on(&case.world, &store).await.unwrap();
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{call:?}");
        case.signs_with_kept(&mut restored).await;
    }
}

#[tokio::test]
async fn test_role_pending_recovery_goes_on_at_a_service_that_changed_its_key() {
    // As above, with the enrollment taken and the service's key changed since: that recovery
    // can't be dropped, so it goes on under what the call reads now.
    let case = Enrolled::new().await;
    case.lose_backup("missing");
    case.world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    let store = empty();
    let call = Call::Own(case.install);
    call.on(&case.world, &store).await.unwrap_err();
    publish_record(&case.world, &case.lost, &case.lost_cert);
    let env = env_answering_enrollments_with_a_new_key(&case.world, store);
    let restored = call.with(&case.world, env).await.unwrap();
    assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new());
    assert_eq!(restored.signer.status(), SignerStatus::Signing);
    let held = case.world.dispatch.identity_doc().unwrap();
    assert_eq!(held.body().signer, restored.signer.install_id());
    assert!(held.listed_cert(&case.lost_id()).is_some());
}
