//! The two calls with which an app that holds the identity key signs, against the scripted
//! Dispatch (Dispatch spec 4.3, 12.8): going on by itself only while its own install is named,
//! taking over when the user starts it, both past a refused backup with the key alone and over
//! records that don't read or verify, never past a failure, and finished by calling again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pubky_dispatch_client::StoreError;
use pubky_dispatch_client::store::{MemoryStore, StateStore, WriteBatch};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault, Router};
use pubky_dispatch_client::transport::MockTransport;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    AppCert, IDENTITY_PATH, IdentityDoc, Inbox, SIGNER_BACKUP_PATH, app_record_path,
};
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    Alert, CertChange, KeyRecoveryStop, ReceivingApp, Refusal, RestoredSigner, Signer, SignerEnv,
    SignerError, SignerStatus, UserAction, UserConfirmed,
};
use serde_json::Value;

const OTHER: [u8; 16] = [9; 16];

/// The call that goes on by itself with the signer ID it holds, or the user's take-over.
#[derive(Clone, Copy, Debug)]
enum Call {
    Own([u8; 16]),
    TakeOver,
}

impl Call {
    async fn with(self, world: &World, env: SignerEnv) -> Result<RestoredSigner, SignerError> {
        let action = UserAction::started();
        match self {
            Self::Own(id) => Signer::restore_own(env, world.keyring(), id, action).await,
            Self::TakeOver => Signer::take_over_signing(env, world.keyring(), action).await,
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

    fn call(&self, own: bool) -> Call {
        if own {
            Call::Own(self.install)
        } else {
            Call::TakeOver
        }
    }

    /// An empty store, or one with a copy of this install's records that no longer read.
    fn store(&self, damaged: bool) -> Arc<MemoryStore> {
        if damaged {
            self.damaged("state")
        } else {
            empty()
        }
    }

    /// A store with a copy of this install's records, whose state no longer reads, or whose
    /// first certificate no longer verifies.
    fn damaged(&self, what: &str) -> Arc<MemoryStore> {
        let store = copy_of(&self.world, &self.store);
        let records = snapshot(&self.world, &store);
        let records = match what {
            "state" => unreadable_state(&records),
            _ => damaged_certificate(&records),
        };
        replace(&self.world, &store, &records);
        store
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

    /// This install signs and delivers its next version.
    async fn signs_ahead(&self) {
        let env = self.world.env(self.store.clone());
        let mut signer = Signer::open(env, self.world.keyring()).await.unwrap();
        signer.set_record_max_age(Some(60)).await.unwrap();
    }

    /// The records in `store` find `named` signing: neither their signer nor the call an app
    /// makes by itself, with the ID `kept`, goes on, and nothing is sent or written over.
    async fn is_not_named(&self, store: &Arc<MemoryStore>, kept: [u8; 16], named: [u8; 16]) {
        let world = &self.world;
        let (held, sent) = (self.held(), world.sent_docs().len());
        let mut signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let refused = signer.set_record_max_age(Some(90)).await.unwrap_err();
        assert_eq!(refused, not_named(named));
        drop(signer);
        for _ in 0..2 {
            let refused = Call::Own(kept).on(world, store).await.unwrap_err();
            assert_eq!(refused, not_named(named));
        }
        assert_eq!(self.held(), held);
        assert_eq!(world.sent_docs().len(), sent);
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

/// The env of `store` where `run` happens once, right before request number `nth` to `method`
/// at `path`, counted from 1.
fn env_with_event(
    world: &World,
    store: Arc<dyn StateStore>,
    (method, path, nth): (&'static str, &'static str, usize),
    run: impl FnOnce() + Send + 'static,
) -> SignerEnv {
    let dispatch = world.dispatch.clone();
    let event = Mutex::new((nth, Some(run)));
    let mut env = world.env(store);
    env.transport = Arc::new(MockTransport::with_handler(move |request| {
        if request.method == method && request.path_and_query.ends_with(path) {
            let run = {
                let (left, run) = &mut *event.lock().unwrap();
                *left = left.saturating_sub(1);
                if *left == 0 { run.take() } else { None }
            };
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
        assert!(![case.install, other_id].contains(&taken.signer.install_id()));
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
        case.signs_ahead().await;
        case.lose_backup(how);
        let own = Call::Own(case.install);
        let mut restored = own.on(&case.world, &earlier).await.unwrap();
        // Its own records hold every certificate.
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{how}");
        assert_ne!(restored.signer.install_id(), case.install);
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
        assert_eq!(doc.body().signer, restored.signer.install_id());
        assert_ne!(doc.body().signer, case.install);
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
    // error, with nothing signed and the records as they were, also ones that no longer read,
    // and the same call goes through later.
    for fault in [
        "backup",
        "identity.json",
        "account",
        "apps",
        "unavailable",
        "refused",
        "store",
    ] {
        for (own, damaged) in [(true, false), (true, true), (false, false), (false, true)] {
            let case = Enrolled::new().await;
            case.lose_backup("missing");
            let call = case.call(own);
            let world = &case.world;
            let store = FlakyStore::new(case.store(damaged));
            let records = snapshot(world, &store.inner);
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
                "unavailable" | "refused" => world.dispatch.fail_next(Fault::Error {
                    path: "/apps".into(),
                    code: if fault == "refused" {
                        ErrorCode::Staged
                    } else {
                        ErrorCode::Unavailable
                    },
                    current: serde_json::Value::Null,
                }),
                _ => store.fail(true),
            }
            let sent = world.transport.requests().len();
            let failed = call.with(world, world.env(store.clone())).await;
            let error = failed.unwrap_err();
            let expected = match fault {
                "backup" | "identity.json" => matches!(error, SignerError::Homeserver(_)),
                "account" | "apps" | "unavailable" => matches!(error, SignerError::Dispatch(_)),
                "refused" => {
                    error == SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::NotServing))
                }
                _ => error == SignerError::Store(StoreError::Unavailable),
            };
            assert!(expected, "{fault}, {call:?}: {error:?}");
            assert_eq!(snapshot(world, &store.inner), records, "{fault}, {call:?}");
            world.assert_request_attempts(sent, "PUT", "/identity", 0);
            // Over unusable records the enrollment, which changes nothing at an account that
            // exists, is answered before the first write.
            let enrolled = usize::from(damaged && fault == "store");
            world.assert_request_attempts(sent, "POST", "/enroll", enrolled);

            *world.homeserver.failing_read_path.lock().unwrap() = None;
            store.fail(false);
            let mut restored = call.with(world, world.env(store)).await.unwrap();
            assert_eq!(restored.cut_off, [case.lost_id()], "{fault}, {call:?}");
            assert_eq!(restored.records_replaced, damaged);
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_stopped_call_is_finished_by_either() {
    // Stopped at each request that changes the Dispatch, unsent or with its answer lost, the
    // call is finished by itself again or by the other one, as one install, and still names
    // the app cut off and says that records were replaced.
    let stops = [
        ("/enroll", 0, true),
        ("/identity", 0, true),
        ("/identity", 1, true),
        ("/identity", 0, false),
    ];
    for (path, after, key_alone) in stops {
        for (taken, damaged) in [(false, false), (true, false), (false, true), (true, true)] {
            for (first_own, again_own) in [(true, true), (true, false), (false, true)] {
                let case = Enrolled::new().await;
                if key_alone {
                    case.lose_backup("missing");
                }
                let world = &case.world;
                let path = path.to_owned();
                let label =
                    format!("{path} {after} {key_alone} {taken} {damaged} {first_own} {again_own}");
                world.dispatch.fail_next(if taken {
                    Fault::LoseAnswerAfter { path, after }
                } else {
                    Fault::Unreachable { path, after }
                });
                let store = case.store(damaged);
                let stopped = case.call(first_own).on(world, &store).await;
                assert!(
                    matches!(stopped, Err(SignerError::Dispatch(_))),
                    "{label}: {stopped:?}"
                );
                let mut restored = case.call(again_own).on(world, &store).await.unwrap();
                let expected = if key_alone {
                    vec![case.lost_id()]
                } else {
                    Vec::new()
                };
                assert_eq!(restored.cut_off, expected, "{label}");
                assert_eq!(restored.records_replaced, damaged, "{label}");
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
    // Another install's version arrives after this call read the published copies, between its
    // survey and the recovery, or before it sent its own version or enrollment: the call that
    // goes on by itself leaves the role there and writes nothing to the Homeserver. The user's
    // take-over loses at most once.
    let events = [
        ("GET", "/apps", 1),
        ("GET", "/apps", 2),
        ("PUT", "/identity", 1),
        ("POST", "/enroll", 1),
    ];
    for event in events {
        let (_, path, nth) = event;
        for how in ["matching", "missing"] {
            if how == "matching" && (path == "/enroll" || nth == 2) {
                continue;
            }
            for (own, damaged) in [(true, false), (true, true), (false, false), (false, true)] {
                let case = Enrolled::new().await;
                if how == "missing" {
                    case.lose_backup(how);
                }
                let world = &case.world;
                let before = world.dispatch.identity_doc().unwrap();
                let (_, published, backup) = case.held();
                let theirs = world.other_install_version(&before, OTHER);
                let (dispatch, delivered) = (world.dispatch.clone(), theirs.clone());
                let store = case.store(damaged);
                let env = env_with_event(world, store.clone(), event, move || {
                    dispatch.deliver_identity(&delivered).unwrap();
                });
                let label = format!("{event:?}, {how}, own {own}, damaged {damaged}");
                let call = case.call(own);
                if own {
                    let records = snapshot(world, &store);
                    let refused = call.with(world, env).await.unwrap_err();
                    assert_eq!(refused, not_named(OTHER), "{label}");
                    if path == "/apps" {
                        assert_eq!(snapshot(world, &store), records, "{label}");
                    }
                    let refused = call.on(world, &store).await.unwrap_err();
                    assert_eq!(refused, not_named(OTHER), "{label}");
                    let (held, files, saved) = case.held();
                    assert_eq!(held.signed(), theirs.signed(), "{label}");
                    assert!((files, saved) == (published, backup), "{label}");
                    continue;
                }
                let taken = match call.with(world, env).await {
                    Err(error) => {
                        assert_eq!((error, path), (not_named(OTHER), "/identity"), "{label}");
                        call.on(world, &store).await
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
    // can't be dropped, so it goes on under what the call reads now, at the service it
    // selected, also when the Homeserver names none any more.
    for (own, published) in [(true, true), (false, true), (true, false), (false, false)] {
        let label = format!("own {own}, published {published}");
        let case = Enrolled::new().await;
        case.lose_backup("missing");
        case.world.dispatch.fail_next(Fault::LoseAnswer {
            path: "/enroll".into(),
        });
        let store = empty();
        let call = case.call(own);
        call.on(&case.world, &store).await.unwrap_err();
        publish_record(&case.world, &case.lost, &case.lost_cert);
        if !published {
            remove(&case.world, IDENTITY_PATH);
        }
        let mut env = case.world.env(store);
        env.transport = other_enrollment_key(&case.world, true);
        let restored = call.with(&case.world, env).await.expect(&label);
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
        assert_eq!(restored.signer.status(), SignerStatus::Signing);
        let held = case.world.dispatch.identity_doc().unwrap();
        assert_eq!(held.body().signer, restored.signer.install_id());
        assert!(held.listed_cert(&case.lost_id()).is_some(), "{label}");
    }
}

#[tokio::test]
async fn test_role_repairs_unusable_records() {
    // Records that don't read or verify are replaced with no question asked, from the backup
    // or with the key alone. The signer says so until the user has seen it.
    for damage in ["state", "certificate"] {
        for backup in ["matching", "missing", "unreadable", "stale"] {
            for own in [true, false] {
                let label = format!("{damage}, {backup}, own {own}");
                let case = Enrolled::new().await;
                if backup != "matching" {
                    case.lose_backup(backup);
                }
                let world = &case.world;
                let store = case.damaged(damage);
                let opened = Signer::open(world.env(store.clone()), world.keyring()).await;
                assert!(
                    matches!(
                        opened,
                        Err(SignerError::Records(_) | SignerError::StoredData(_))
                    ),
                    "{label}"
                );
                let mut restored = case.call(own).on(world, &store).await.unwrap();
                assert!(restored.records_replaced, "{label}");
                let install = restored.signer.install_id();
                assert_ne!(install, case.install, "{label}");
                // Only the certificate that neither the backup nor the damaged records show
                // is gone.
                let expected = if backup != "matching" && damage == "state" {
                    vec![case.lost_id()]
                } else {
                    Vec::new()
                };
                assert_eq!(restored.cut_off, expected, "{label}");
                case.signs_with_kept(&mut restored).await;
                drop(restored);

                let again = Call::Own(install);
                let mut restored = again.on(world, &store).await.unwrap();
                assert!(restored.records_replaced, "{label}");
                assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
                let signer = &mut restored.signer;
                let seen = occurrence(signer, &Alert::RecordsReplaced);
                signer.clear_alert(&seen).await.unwrap();
                drop(restored);
                let restored = again.on(world, &store).await.unwrap();
                assert!(!restored.records_replaced, "{label}");
            }
        }
    }
}

#[tokio::test]
async fn test_restore_own_over_unusable_records_needs_its_own_install_named() {
    // Another install took over: the records stay as they are, and nothing is sent. The
    // user's take-over replaces them.
    for damage in ["state", "certificate"] {
        for backup in ["matching", "missing", "unreadable"] {
            let label = format!("{damage}, {backup}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let other = Call::TakeOver.on(world, &empty()).await.unwrap();
            let other_id = other.signer.install_id();
            drop(other);
            if backup != "matching" {
                case.lose_backup(backup);
            }
            let store = case.damaged(damage);
            let records = snapshot(world, &store);
            let held = case.held();
            let sent = world.transport.requests().len();
            let refused = case.call(true).on(world, &store).await.unwrap_err();
            assert_eq!(refused, not_named(other_id), "{label}");
            assert_eq!(snapshot(world, &store), records, "{label}");
            assert_eq!(case.held(), held, "{label}");
            world.assert_request_attempts(sent, "PUT", "/identity", 0);
            world.assert_request_attempts(sent, "POST", "/enroll", 0);
            let mut taken = Call::TakeOver.on(world, &store).await.unwrap();
            assert!(taken.records_replaced, "{label}");
            case.signs_with_kept(&mut taken).await;
        }
    }

    // The app kept an ID from before: the records still show this install's own while their
    // state reads, and nothing does once it doesn't.
    let case = Enrolled::new().await;
    let kept_before = Call::Own([1; 16]);
    let store = case.damaged("state");
    let records = snapshot(&case.world, &store);
    let refused = kept_before.on(&case.world, &store).await.unwrap_err();
    assert_eq!(refused, not_named(case.install));
    assert_eq!(snapshot(&case.world, &store), records);
    let store = case.damaged("certificate");
    let mut restored = kept_before.on(&case.world, &store).await.unwrap();
    assert!(restored.records_replaced);
    case.signs_with_kept(&mut restored).await;
}

#[tokio::test]
async fn test_role_repair_goes_on_with_this_installs_own_records() {
    // A renewal under way whose predecessor lost its account: the same install finishes it,
    // with nothing replaced.
    let lose_account = |state: &mut Value| state["newest"]["account"] = Value::Null;
    for own in [true, false] {
        let world = World::new();
        let (store, records) = interrupted_renewal(&world).await;
        let install = world.backup().identity_doc().body().signer;
        replace(&world, &store, &change(&records, b"state", lose_account));
        let call = if own {
            Call::Own(install)
        } else {
            Call::TakeOver
        };
        let mut restored = call.on(&world, &store).await.unwrap();
        assert_eq!(restored.signer.install_id(), install, "{call:?}");
        assert!(!restored.records_replaced, "{call:?}");
        world.assert_no_version_sent_twice();
        signs_on(&world, &mut restored.signer).await;
    }

    // An alarm stays the user's to clear: the call is refused with it, and the repaired
    // records open as the same install.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let install = signer.install_id();
    let earlier = world.dispatch.identity_doc().unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap();
    let current = world.dispatch.identity_doc().unwrap();
    world.dispatch.deliver_identity(&earlier).unwrap();
    let alarm = signer.set_record_max_age(Some(61)).await.unwrap_err();
    assert!(matches!(alarm, SignerError::Alarm(_)), "{alarm:?}");
    world.dispatch.deliver_identity(&current).unwrap();
    drop(signer);
    let damaged = change(&snapshot(&world, &store), b"state", lose_account);
    for call in [Call::Own(install), Call::TakeOver] {
        replace(&world, &store, &damaged);
        assert_eq!(call.on(&world, &store).await.unwrap_err(), alarm);
        assert_ne!(snapshot(&world, &store), damaged, "{call:?}");
    }
    let signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert_eq!(signer.install_id(), install);
    assert_eq!(signer.status(), SignerStatus::Alarm);
}

#[tokio::test]
async fn test_role_goes_on_with_a_first_setup_whose_service_no_longer_reads() {
    // This install's first creation, signed, whose saved service was damaged since. The
    // account is its own, further on by now, or another install's.
    for (own, theirs) in [(true, false), (false, false), (true, true), (false, true)] {
        let label = format!("own {own}, theirs {theirs}");
        let world = World::new();
        let store = empty();
        let mut first = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        let install = first.install_id();
        let path = "/enroll".to_owned();
        world.dispatch.fail_next(if theirs {
            Fault::Unreachable { path, after: 0 }
        } else {
            Fault::LoseAnswer { path }
        });
        first.resume().await.unwrap_err();
        let signed = snapshot(&world, &store);
        let mut signing = if theirs {
            drop(first);
            world.enrolled().await.0
        } else {
            first.resume().await.unwrap();
            first
        };
        signing.set_record_max_age(Some(60)).await.unwrap();
        let named = signing.install_id();
        drop(signing);
        let damaged = change(&signed, b"flow", |flow| {
            flow["Enroll"]["origin"] = "https://different.example".into();
        });
        replace(&world, &store, &damaged);
        let call = if own {
            Call::Own(install)
        } else {
            Call::TakeOver
        };
        if own && theirs {
            let sent = world.transport.requests().len();
            let refused = call.on(&world, &store).await.unwrap_err();
            assert_eq!(refused, not_named(named), "{label}");
            assert_eq!(snapshot(&world, &store), damaged, "{label}");
            world.assert_request_attempts(sent, "POST", "/enroll", 0);
            continue;
        }
        let mut restored = call.on(&world, &store).await.expect(&label);
        assert_ne!(restored.signer.install_id(), install, "{label}");
        assert!(!restored.records_replaced, "{label}");
        signs_on(&world, &mut restored.signer).await;
    }
}

#[tokio::test]
async fn test_role_one_failed_read_never_counts_as_damage() {
    // Each read of the store up to the call's first write fails once, while every later read
    // answers: the failure is the error, no record is replaced, and the same call goes through.
    for what in ["signing", "taken over", "empty", "damaged"] {
        let mut nth = 0;
        loop {
            nth += 1;
            let case = Enrolled::new().await;
            let world = &case.world;
            let call = case.call(what != "taken over");
            if what == "taken over" {
                call.on(world, &empty()).await.unwrap();
            }
            let kept = matches!(what, "signing" | "taken over");
            let store = FlakyStore::new(if kept {
                copy_of(world, &case.store)
            } else {
                case.store(what == "damaged")
            });
            let records = snapshot(world, &store.inner);
            store.fail_read(nth);
            let failed = call.with(world, world.env(store.clone())).await;
            if *store.failing_read.lock().unwrap() > 0 {
                break;
            }
            let label = format!("{what}, read {nth}");
            assert_eq!(
                failed.expect_err(&label),
                SignerError::Store(StoreError::Unavailable),
                "{label}"
            );
            let written = snapshot(world, &store.inner) != records;
            let restored = call.with(world, world.env(store)).await.expect(&label);
            assert_eq!(restored.records_replaced, what == "damaged", "{label}");
            assert!(restored.cut_off.is_empty(), "{label}");
            assert_eq!(
                restored.signer.install_id() == case.install,
                what == "signing",
                "{label}"
            );
            if written {
                break;
            }
        }
        assert!(nth > 2, "{what}: {nth} reads");
    }
}

#[tokio::test]
async fn test_role_goes_on_past_a_backup_its_service_cannot_check() {
    // The backup names a service that is gone, or an account that was created again since, so
    // no restore of it ever ends in a stale backup: the survey of the service that serves the
    // account now decides.
    for gone in [true, false] {
        for (own, damaged) in [(true, false), (true, true), (false, false), (false, true)] {
            let label = format!("gone {gone}, own {own}, damaged {damaged}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let store = case.store(damaged);
            let older = world.sent_docs().remove(0);
            let created = world.backup().account_created();
            let backup = if gone {
                let mut body = older.body().clone();
                body.inbox = Inbox::new("https://former.example", older.inbox().service_key);
                let former = IdentityDoc::sign(&world.key, body).unwrap();
                backup_of(world, &former, created, &[])
            } else {
                backup_of(world, &older, created - 1_000, &[])
            };
            world.homeserver.set(SIGNER_BACKUP_PATH, backup);
            let router = Arc::new(Router::new());
            router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
            let mut env = world.env(store);
            env.transport = router;
            let mut restored = case.call(own).with(world, env).await.expect(&label);
            assert_eq!(restored.cut_off, [case.lost_id()], "{label}");
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_backup_back_during_the_call_keeps_every_app() {
    // The matching backup is back after any of the call's reads but the last, which the
    // version is signed under: no app is cut off that an earlier read didn't find.
    for read in 1..=3 {
        for (own, damaged) in [(true, false), (true, true), (false, false), (false, true)] {
            let label = format!("read {read}, own {own}, damaged {damaged}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
            case.lose_backup("missing");
            let homeserver = world.homeserver.clone();
            let back = move || homeserver.set(SIGNER_BACKUP_PATH, backup);
            *world.homeserver.after_get.lock().unwrap() =
                Some((SIGNER_BACKUP_PATH.into(), read, Box::new(back)));
            let store = case.store(damaged);
            let mut restored = case.call(own).on(world, &store).await.expect(&label);
            assert!(world.homeserver.after_get.lock().unwrap().is_none());
            assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
            let doc = restored.signer.identity_doc().unwrap().unwrap();
            assert!(doc.listed_cert(&case.lost_id()).is_some(), "{label}");
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_backup_ahead_of_the_dispatch_back_during_the_call_is_restored() {
    // This install backed up a version that withdraws a scope and stopped before delivering
    // it. A first read that misses that backup loses nothing of it, also at a service whose
    // enrollment answers come under another key by now: with the backup back, none is sent.
    for (own, damaged, rotated) in [
        (true, false, false),
        (true, true, false),
        (false, false, false),
        (false, true, false),
        (true, false, true),
        (true, true, true),
        (false, false, true),
        (false, true, true),
    ] {
        let label = format!("own {own}, damaged {damaged}, rotated {rotated}");
        let case = Enrolled::new().await;
        let world = &case.world;
        let store = case.store(damaged);
        let mut signer = Signer::open(world.env(case.store.clone()), world.keyring())
            .await
            .unwrap();
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        let reduced = CertChange {
            scopes: Some(vec!["notes_sync".into()]),
            expires_at: None,
        };
        signer.renew(case.kept, reduced).await.unwrap_err();
        drop(signer);
        let ahead = world.backup().identity_doc().clone();
        let held = world.dispatch.identity_doc().unwrap();
        assert!(ahead.version() > held.version());
        assert_ne!(ahead.listed_cert(&case.kept), held.listed_cert(&case.kept));

        let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        case.lose_backup("missing");
        let homeserver = world.homeserver.clone();
        let back = move || homeserver.set(SIGNER_BACKUP_PATH, backup);
        *world.homeserver.after_get.lock().unwrap() =
            Some((SIGNER_BACKUP_PATH.into(), 1, Box::new(back)));
        let mut env = world.env(store);
        let transport = if rotated {
            other_enrollment_key(world, true)
        } else {
            world.transport.clone()
        };
        env.transport = transport.clone();
        let enrollments = || {
            let requests = transport.requests();
            let enroll = |path: &str| path.ends_with("/enroll");
            requests
                .iter()
                .filter(|r| enroll(&r.path_and_query))
                .count()
        };
        let before = enrollments();
        let restored = case.call(own).with(world, env).await;
        let mut restored = restored.expect(&label);
        assert_eq!(enrollments(), before, "{label}");
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
        assert_eq!(restored.records_replaced, damaged, "{label}");
        let doc = restored.signer.identity_doc().unwrap().unwrap();
        for app in [case.kept, case.lost_id()] {
            assert_eq!(doc.listed_cert(&app), ahead.listed_cert(&app), "{label}");
        }
        case.signs_with_kept(&mut restored).await;
    }
}

#[tokio::test]
async fn test_restore_own_leaves_the_role_with_the_install_a_backup_read_late_names() {
    // The Dispatch and `identity.json` were set back to before another install's take-over,
    // whose backup is read only by the survey, with a recovery pending or not.
    for (pending, damaged) in [(false, false), (false, true), (true, false)] {
        let label = format!("pending {pending}, damaged {damaged}");
        let case = Enrolled::new().await;
        let world = &case.world;
        let (before, published, backup) = case.held();
        let store = case.store(damaged);
        let own = Call::Own(case.install);
        if pending {
            case.lose_backup("missing");
            world.dispatch.fail_next(Fault::LoseAnswer {
                path: "/enroll".into(),
            });
            own.on(world, &store).await.unwrap_err();
            world.homeserver.set(SIGNER_BACKUP_PATH, backup.unwrap());
        }
        let other = Call::TakeOver.on(world, &empty()).await.unwrap();
        let other_id = other.signer.install_id();
        drop(other);
        let theirs = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world.dispatch.deliver_identity(&before).unwrap();
        world.homeserver.set(IDENTITY_PATH, published.unwrap());
        let homeserver = world.homeserver.clone();
        let mut env = world.env(store);
        if pending {
            world.homeserver.set(SIGNER_BACKUP_PATH, theirs);
            env.transport = other_enrollment_key(world, true);
        } else {
            case.lose_backup("missing");
            let back = move || homeserver.set(SIGNER_BACKUP_PATH, theirs);
            *world.homeserver.after_get.lock().unwrap() =
                Some((SIGNER_BACKUP_PATH.into(), 1, Box::new(back)));
        }
        let sent = world.transport.requests().len();
        let refused = own.with(world, env).await.unwrap_err();
        assert_eq!(refused, not_named(other_id), "{label}");
        world.assert_request_attempts(sent, "PUT", "/identity", 0);
        assert_eq!(
            world.dispatch.identity_doc().unwrap().signed(),
            before.signed()
        );
    }
}

#[tokio::test]
async fn test_restore_own_never_builds_on_another_installs_copy() {
    // This install took the role back from another one, and the service was set back to the
    // other's version since, its enrollment answers now under another key. The backup read
    // late is this install's own, on the version after. With nothing pending it is restored
    // from. A pending recovery that can't stop would build on the service's copy, which names
    // the other install: the call that goes on by itself leaves the role there.
    for pending in [false, true] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let other = Call::TakeOver.on(world, &empty()).await.unwrap();
        let other_id = other.signer.install_id();
        drop(other);
        let (theirs, published, _) = case.held();
        drop(Call::TakeOver.on(world, &case.store).await.unwrap());
        let (mine, _, backup) = case.held();
        assert_eq!(theirs.body().signer, other_id);
        assert_ne!(mine.body().signer, case.install);

        let own = Call::Own(mine.body().signer);
        let store = empty();
        case.lose_backup("missing");
        if pending {
            world.dispatch.fail_next(Fault::LoseAnswer {
                path: "/enroll".into(),
            });
            own.on(world, &store).await.unwrap_err();
        }
        world.dispatch.deliver_identity(&theirs).unwrap();
        world.homeserver.set(IDENTITY_PATH, published.unwrap());
        let homeserver = world.homeserver.clone();
        let backup = backup.unwrap();
        if pending {
            homeserver.set(SIGNER_BACKUP_PATH, backup);
        } else {
            let back = move || homeserver.set(SIGNER_BACKUP_PATH, backup);
            *world.homeserver.after_get.lock().unwrap() =
                Some((SIGNER_BACKUP_PATH.into(), 1, Box::new(back)));
        }
        let mut env = world.env(store);
        env.transport = other_enrollment_key(world, true);
        let restored = own.with(world, env).await;
        let held = world.dispatch.identity_doc().unwrap();
        if pending {
            assert_eq!(restored.unwrap_err(), not_named(other_id));
            assert_eq!(held.signed(), theirs.signed());
            continue;
        }
        let mut restored = restored.unwrap();
        assert_eq!(held.body().signer, restored.signer.install_id());
        assert!(held.version() > mine.version());
        signs_on(world, &mut restored.signer).await;
    }
}

/// An operation that only its own calls continue or end.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Operation {
    Erasure,
    UnansweredErasure,
    HandOver,
    TakeOver,
    FirstSetup,
}

/// Records with `operation` pending, as a device backup keeps them. With `ended`, the install
/// they were copied from ended that operation since and signed a version after it.
struct Pending {
    world: World,
    store: Arc<MemoryStore>,
    install: [u8; 16],
    /// The receiving app, where an app takes over.
    app: Option<ReceivingApp>,
}

impl Pending {
    async fn new(operation: Operation, ended: bool) -> Self {
        let world = World::new();
        let confirmed = UserConfirmed::shown_and_confirmed;
        let unreachable = |path: &str| {
            world.dispatch.fail_next(Fault::Unreachable {
                path: path.into(),
                after: 0,
            });
        };
        if operation == Operation::FirstSetup {
            let store = empty();
            let env = world.env(store.clone());
            let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap();
            unreachable("/enroll");
            signer.resume().await.unwrap_err();
            let copy = copy_of(&world, &store);
            if ended {
                signer.resume().await.unwrap();
                signer.set_record_max_age(Some(60)).await.unwrap();
            }
            let install = signer.install_id();
            drop(signer);
            return Self {
                world,
                store: copy,
                install,
                app: None,
            };
        }
        let (mut signer, store) = world.enrolled().await;
        let (app, cert) = joined(&world, &mut signer, 3).await;
        let app = ReceivingApp {
            cert,
            origin: DISPATCH_ORIGIN.into(),
            service_key: world.dispatch.service_key(),
            keys: app.keys,
        };
        let received = empty();
        let taking = operation == Operation::TakeOver;
        match operation {
            Operation::Erasure => {
                let failing = &world.homeserver.failing_deletes;
                failing.lock().unwrap().insert(IDENTITY_PATH.into());
                signer.close_account(confirmed()).await.unwrap_err();
                failing.lock().unwrap().clear();
            }
            Operation::UnansweredErasure => {
                unreachable("/erase");
                signer.close_account(confirmed()).await.unwrap_err();
            }
            _ => {
                let to_app = app.cert.app_id();
                signer.hand_over_to(to_app, confirmed()).await.unwrap();
            }
        }
        if taking {
            unreachable("/identity");
            let env = world.env(received.clone());
            let taken = Signer::receive_hand_over(env, &app, world.vault.clone()).await;
            taken.map(|_| ()).unwrap_err();
        }
        let copy = copy_of(&world, if taking { &received } else { &store });
        if ended {
            match operation {
                Operation::Erasure => signer.abort_erasure().await.unwrap(),
                Operation::UnansweredErasure => {
                    world.dispatch.fail_next(Fault::Error {
                        path: "/erase".into(),
                        code: ErrorCode::BadRequest,
                        current: Value::Null,
                    });
                    signer.resume().await.unwrap_err();
                    signer.abort_erasure().await.unwrap();
                }
                Operation::HandOver => {
                    signer.abort_hand_over(confirmed()).await.unwrap();
                }
                _ => {
                    let env = world.env(received.clone());
                    let (identity, vault) = (world.key.public(), world.vault.clone());
                    let taken = Signer::resume_take_over(env, identity, &app.keys, vault).await;
                    signer = taken.unwrap();
                }
            }
            signer.set_record_max_age(Some(60)).await.unwrap();
        }
        drop(signer);
        let opened = Signer::open(world.env(copy.clone()), world.keyring()).await;
        Self {
            install: opened.unwrap().install_id(),
            world,
            store: copy,
            app: taking.then_some(app),
        }
    }

    /// The operation's own call, which the host guide names for it. Returns its refusal.
    async fn end(&self, operation: Operation) -> Option<SignerError> {
        let world = &self.world;
        let env = world.env(self.store.clone());
        if let Some(app) = &self.app {
            let (identity, vault) = (world.key.public(), world.vault.clone());
            let taken = Signer::resume_take_over(env, identity, &app.keys, vault).await;
            return taken.err();
        }
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        match operation {
            Operation::Erasure => signer.abort_erasure().await.err(),
            Operation::UnansweredErasure => {
                let refused = signer.abort_erasure().await.unwrap_err();
                assert_eq!(refused, Refusal::ErasureUnanswered.into());
                signer.resume().await.err()
            }
            Operation::HandOver => {
                let confirmed = UserConfirmed::shown_and_confirmed();
                signer.abort_hand_over(confirmed).await.err()
            }
            _ => signer.resume().await.err(),
        }
    }
}

#[tokio::test]
async fn test_role_leaves_an_operation_to_its_own_calls() {
    // Only its own calls continue or end an erasure, a hand-over in either direction or a
    // first setup: both calls refuse the records as a restore in place does, and send, delete
    // and change nothing. Once the operation's own call ended it, the same call goes on, also
    // on records put back from a copy taken before this install ended the operation and signed
    // on. Two of those end no more in place: a separate, empty store needs nothing of them
    // (Dispatch spec 12.8).
    for operation in [
        Operation::Erasure,
        Operation::UnansweredErasure,
        Operation::HandOver,
        Operation::TakeOver,
        Operation::FirstSetup,
    ] {
        for (own, ended) in [(true, false), (false, false), (true, true), (false, true)] {
            let label = format!("{operation:?}, own {own}, ended {ended}");
            let case = Pending::new(operation, ended).await;
            let (world, store) = (&case.world, &case.store);
            let call = if own {
                Call::Own(case.install)
            } else {
                Call::TakeOver
            };
            let env = world.env(store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            let confirmed = UserConfirmed::shown_and_confirmed();
            let refused = signer.restore(confirmed).await.unwrap_err();
            drop(signer);
            let expected = match (operation, &refused) {
                (Operation::HandOver, SignerError::Refused(Refusal::HandingOver { .. })) => true,
                (_, refused) => *refused == Refusal::FlowInProgress.into(),
            };
            assert!(expected, "{label}: {refused:?}");
            let outside = || {
                (
                    world.transport.requests().len(),
                    world.homeserver.writes.lock().unwrap().len(),
                    world.homeserver.deletes.lock().unwrap().len(),
                    *world.vault.0.lock().unwrap(),
                    snapshot(world, store),
                )
            };
            let before = outside();
            let error = call.on(world, store).await.unwrap_err();
            assert_eq!(error, refused, "{label}");
            assert!(outside() == before, "{label}");

            let stopped = case.end(operation).await;
            let behind = matches!(
                stopped,
                Some(SignerError::Refused(Refusal::RecordsBehind { .. }))
            );
            assert_eq!(behind, ended, "{label}: {stopped:?}");
            if operation == Operation::UnansweredErasure && !ended {
                // The erasure was still to be sent, and is what the user confirmed.
                assert_eq!(stopped, None, "{label}");
                let error = call.on(world, store).await.unwrap_err();
                assert_eq!(error, Refusal::Erased.into(), "{label}");
                continue;
            }
            let left = ended
                && matches!(
                    operation,
                    Operation::HandOver | Operation::UnansweredErasure
                );
            let mut restored = if left {
                let error = call.on(world, store).await.unwrap_err();
                assert_eq!(error, refused, "{label}");
                call.on(world, &empty()).await
            } else {
                assert!(ended || stopped.is_none(), "{label}: {stopped:?}");
                call.on(world, store).await
            }
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
            signs_on(world, &mut restored.signer).await;
        }
    }
}

#[tokio::test]
async fn test_role_names_the_apps_cut_off_in_order() {
    // The version lists apps in the order they were approved; the call names those it cut off
    // by App ID.
    for damaged in [false, true] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let mut signer = Signer::open(world.env(case.store.clone()), world.keyring())
            .await
            .unwrap();
        for seed in [21, 23, 25] {
            let (app, _) = joined(world, &mut signer, seed).await;
            remove(world, &app_record_path(&app.keys.app_id_bytes()));
        }
        drop(signer);
        case.lose_backup("missing");
        let listed: Vec<[u8; 16]> = case
            .held()
            .0
            .body()
            .apps
            .iter()
            .map(|app| app.app_id)
            .filter(|app| *app != case.kept)
            .collect();
        assert!(!listed.is_sorted(), "approved in another order");
        let store = case.store(damaged);
        let mut restored = Call::TakeOver.on(world, &store).await.unwrap();
        let mut ascending = listed;
        ascending.sort_unstable();
        assert_eq!(restored.cut_off, ascending, "damaged {damaged}");
        case.signs_with_kept(&mut restored).await;
    }
}

#[tokio::test]
async fn test_role_with_nothing_published_shows_no_signer() {
    // No copy of the identity's record anywhere is neither another install nor a failure. A
    // set-up at the service the user knows, on an empty store or over records that don't read,
    // finds the account there, and either call goes on from its copy (Dispatch spec 12.8).
    let no_copy = SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::NoCopy));
    for damaged in [false, true] {
        let case = Enrolled::new().await;
        let world = &case.world;
        case.lose_backup("missing");
        remove(world, IDENTITY_PATH);
        let store = case.store(damaged);
        let records = snapshot(world, &store);
        for own in [true, false] {
            let refused = case.call(own).on(world, &store).await.unwrap_err();
            assert_eq!(refused, no_copy, "own {own}, damaged {damaged}");
            assert_eq!(snapshot(world, &store), records);
        }
        let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        let found = signer.resume().await.unwrap_err();
        assert_eq!(found, Refusal::FirstAccountPresent.into());
        drop(signer);
        let mut restored = case.call(true).on(world, &store).await.unwrap();
        assert_eq!(restored.cut_off, [case.lost_id()]);
        case.signs_with_kept(&mut restored).await;
    }
}

/// The install that created the account and was lost before its first version was delivered.
const LOST: [u8; 16] = [7; 16];

#[tokio::test]
async fn test_role_delivers_a_first_version_its_install_never_did() {
    for call in [Call::Own(LOST), Call::TakeOver, Call::Own(OTHER)] {
        let world = World::new();
        let created = world.create_staged_account().await;
        let first = first_version_backup(&world, LOST, created);
        let store = empty();
        let restored = call.on(&world, &store).await;
        if let Call::Own(OTHER) = call {
            assert_eq!(restored.unwrap_err(), not_named(LOST));
            assert!(world.sent_docs().is_empty());
            assert_eq!(snapshot(&world, &store), []);
            continue;
        }
        let mut signer = restored.unwrap().signer;
        let next = signer.identity_doc().unwrap().unwrap();
        let sent: Vec<_> = world.sent_docs().iter().map(IdentityDoc::hash).collect();
        assert_eq!(sent, [first.hash(), next.hash()], "{call:?}");
        assert_eq!((next.version(), next.generation()), (2, 1), "{call:?}");
        assert_eq!(signer.alerts(), [], "{call:?}");
        signs_on(&world, &mut signer).await;
    }
}

/// The enrollments sent over `world`'s own transport. Going on with the key alone sends one.
fn enrollments(world: &World) -> usize {
    let requests = world.transport.requests();
    let enroll = |path: &str| path.ends_with("/enroll");
    requests
        .iter()
        .filter(|request| enroll(&request.path_and_query))
        .count()
}

#[tokio::test]
async fn test_role_first_version_loses_to_another_installs() {
    for call in [Call::Own(LOST), Call::TakeOver] {
        let world = World::new();
        let created = world.create_staged_account().await;
        let theirs = first_version_backup(&world, OTHER, created);
        let their_backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        first_version_backup(&world, LOST, created);
        // The other install finishes its first setup before this call's delivery arrives.
        let (dispatch, homeserver) = (world.dispatch.clone(), world.homeserver.clone());
        let (delivered, backup) = (theirs.clone(), their_backup.clone());
        let store = empty();
        let env = env_with_event(&world, store.clone(), ("PUT", "/identity", 1), move || {
            dispatch.deliver_identity(&delivered).unwrap();
            let published = serde_json::to_vec(delivered.signed()).unwrap();
            homeserver.set(IDENTITY_PATH, published);
            homeserver.set(SIGNER_BACKUP_PATH, backup);
        });
        let refused = call.with(&world, env).await.unwrap_err();
        assert_eq!(refused, not_named(OTHER), "{call:?}");
        let signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let managed = Alert::ManagedByOtherInstall { install: OTHER };
        assert_eq!(signer.alerts(), [managed], "{call:?}");
        drop(signer);
        // The app's own call leaves the role there on every try; the user's takes it from the
        // winner's backup.
        let refused = Call::Own(LOST).on(&world, &store).await.unwrap_err();
        assert_eq!(refused, not_named(OTHER), "{call:?}");
        assert_eq!(world.published().unwrap().hash(), theirs.hash());
        assert_eq!(
            world.homeserver.file(SIGNER_BACKUP_PATH),
            Some(their_backup)
        );
        let enrolled = enrollments(&world);
        let mut signer = Call::TakeOver.on(&world, &store).await.unwrap().signer;
        assert_eq!(enrollments(&world), enrolled, "from the backup");
        let next = signer.identity_doc().unwrap().unwrap();
        assert_eq!((next.version(), next.generation()), (2, 1), "{call:?}");
        assert_eq!(signer.alerts(), [], "{call:?}");
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_unfinished_setup_with_nothing_left_goes_on_with_create() {
    let refused_with = |stop: KeyRecoveryStop| SignerError::Refused(Refusal::KeyRecovery(stop));
    for call in [Call::Own(LOST), Call::TakeOver] {
        for account_found in [true, false] {
            let world = World::new();
            let created = world.create_staged_account().await;
            let store = empty();
            // Only an install that found the account knows its service.
            let stop = if account_found {
                first_version_backup(&world, LOST, created);
                let env = world.env(store.clone());
                let mut found = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
                    .await
                    .unwrap();
                assert_eq!(
                    found.resume().await,
                    Err(Refusal::FirstAccountPresent.into())
                );
                remove(&world, SIGNER_BACKUP_PATH);
                KeyRecoveryStop::NotServing
            } else {
                KeyRecoveryStop::NoCopy
            };
            let records = snapshot(&world, &store);
            for _ in 0..2 {
                let refused = call.on(&world, &store).await.unwrap_err();
                assert_eq!(refused, refused_with(stop), "{call:?}");
                assert_eq!(snapshot(&world, &store), records, "{call:?}");
            }
            let surveyed = Signer::survey_key_recovery_new_at(
                world.env(empty()),
                world.keyring(),
                DISPATCH_ORIGIN,
            )
            .await;
            assert_eq!(
                surveyed.unwrap_err(),
                refused_with(KeyRecoveryStop::NotServing)
            );
            let env = world.env(empty());
            let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap();
            signer.resume().await.unwrap();
            let first = signer.identity_doc().unwrap().unwrap();
            assert_eq!(first.version(), 1, "{call:?}");
            assert_eq!(signer.alerts(), [], "{call:?}");
            signs_on(&world, &mut signer).await;
        }
    }
}

#[tokio::test]
async fn test_role_running_signer_behind_its_records_is_closed_first() {
    // A signer that runs and finds its records behind stops, and no call restores under it.
    // Its own restore in place does, or either call once it is closed.
    for closed in [true, false] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let earlier = copy_of(world, &case.store);
        case.signs_ahead().await;
        let mut behind = Signer::open(world.env(earlier.clone()), world.keyring())
            .await
            .unwrap();
        let refused = behind.run_due().await.unwrap_err();
        assert!(
            matches!(refused, SignerError::Refused(Refusal::RecordsBehind { .. })),
            "{refused:?}"
        );
        let is_behind = |alert: &Alert| matches!(alert, Alert::RecordsBehind { .. });
        assert!(behind.alerts().iter().any(is_behind));
        let held = case.held();
        for own in [true, false] {
            let refused = case.call(own).on(world, &earlier).await.unwrap_err();
            assert_eq!(refused, SignerError::Store(StoreError::InUse));
        }
        assert_eq!(case.held(), held);
        if closed {
            drop(behind);
            behind = case.call(true).on(world, &earlier).await.unwrap().signer;
        } else {
            let confirmed = UserConfirmed::shown_and_confirmed();
            behind.restore(confirmed).await.unwrap();
        }
        assert_ne!(behind.install_id(), case.install);
        signs_on(world, &mut behind).await;
    }
}

#[tokio::test]
async fn test_role_restore_of_another_copys_version_at_a_spent_number_takes_a_new_signer_id() {
    // One copy's next version was refused for good, so its number is spent, and the other copy
    // of the install then signed its own version under that number. The first one's restore in
    // place, before it saw that version, still builds on a version it didn't sign itself.
    let case = Enrolled::new().await;
    let world = &case.world;
    let second = copy_of(world, &case.store);
    let mut first = Signer::open(world.env(case.store.clone()), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    first.set_record_max_age(Some(30)).await.unwrap_err();
    let ns = signer_namespace(&world.key.public());
    let state = case.store.get(&ns, b"state").unwrap().unwrap();
    let state: Value = serde_json::from_slice(&state).unwrap();
    // The backup written for it is lost, so nothing shows the other copy that version.
    case.lose_backup("missing");
    let mut signer = Signer::open(world.env(second.clone()), world.keyring())
        .await
        .unwrap();
    let theirs = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(theirs.body().signer, case.install);
    assert_eq!(
        state["signed_through"],
        theirs.version(),
        "one number, two documents"
    );
    drop(signer);
    let confirmed = UserConfirmed::shown_and_confirmed();
    first.restore(confirmed).await.unwrap();
    assert_ne!(first.install_id(), case.install);
}

#[tokio::test]
async fn test_role_two_copies_of_one_install_take_no_turns() {
    // A device backup was put back beside the app it was taken from, so both hold one signer
    // ID. The copy that is behind restores by itself, once, and ends the other's role. The
    // other one's call with the same ID, and its signer, then find another install named and
    // change nothing. Only the user takes the role back there, which ends the first one's.
    for backup in ["current", "missing"] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let (first, second) = (&case.store, copy_of(world, &case.store));
        case.signs_ahead().await;
        if backup == "missing" {
            case.lose_backup("missing");
        }
        let own = Call::Own(case.install);
        let restored = own.on(world, &second).await.unwrap();
        let second_id = restored.signer.install_id();
        assert_ne!(second_id, case.install, "{backup}");
        drop(restored);
        case.is_not_named(first, case.install, second_id).await;

        let taken = Call::TakeOver.on(world, first).await.unwrap();
        let first_id = taken.signer.install_id();
        assert!(![case.install, second_id].contains(&first_id), "{backup}");
        drop(taken);
        case.is_not_named(&second, second_id, first_id).await;
        case.is_not_named(&second, case.install, first_id).await;

        let mut signing = Call::Own(first_id).on(world, first).await.unwrap();
        assert_eq!(signing.signer.install_id(), first_id, "{backup}");
        case.signs_with_kept(&mut signing).await;
    }
}
