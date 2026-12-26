//! The two calls with which an app that holds the identity key signs, against the scripted
//! Dispatch (Dispatch spec 4.3, 12.8): going on by itself only while its own install is named,
//! taking over when the user starts it, both past a refused backup with the key alone, over
//! records that don't read or verify and over a take-over that hasn't won, never past a failure,
//! and finished by calling again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pubky_dispatch_client::clock::Clock as _;
use pubky_dispatch_client::store::{
    Fault as StoreFault, FaultStore, MemoryStore, StateStore, WriteBatch,
};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault, Router, ScriptedDispatch};
use pubky_dispatch_client::transport::MockTransport;
use pubky_dispatch_client::{ClientError, StoreError, TransportError};
use pubky_dispatch_core::chain::{ChainTip, SignedHead};
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, CLOCK_TOLERANCE_MS, IDENTITY_PATH, IdentityDoc, Inbox,
    RenewedCert, SIGNER_BACKUP_PATH, app_record_path,
};
use pubky_dispatch_core::time::rfc3339;
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    Alert, AppFate, CertChange, FirstEnrollmentRestore, KeyError, KeyRecoveryConfirmed,
    KeyRecoveryStop, ReceivingApp, RecordsDiscarded, Refusal, RestoredSigner, Signer, SignerEnv,
    SignerError, SignerStatus, Source, UserAction, UserConfirmed,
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

/// The records in `store`, read again as after a restart, say that `named` signs, not this
/// install, and it takes no request to know that.
async fn says_who_signs(world: &World, store: &Arc<MemoryStore>, named: [u8; 16], label: &str) {
    let sent = world.transport.requests().len();
    let env = world.env(store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let status = SignerStatus::ManagedBy { install: named };
    assert_eq!(signer.status(), status, "{label}");
    let managed = Alert::ManagedByOtherInstall { install: named };
    assert!(signer.alerts().contains(&managed), "{label}");
    let refused = signer.run_due().await.unwrap_err();
    assert_eq!(refused, not_named(named), "{label}");
    assert_eq!(world.transport.requests().len(), sent, "{label}");
}

fn empty() -> Arc<MemoryStore> {
    Arc::new(MemoryStore::new())
}

fn not_named(install: [u8; 16]) -> SignerError {
    SignerError::NotNamed { install }
}

/// Whether `error` is the service's answer that it holds another account of the identity.
fn names_another_account(error: &SignerError) -> bool {
    matches!(error, SignerError::Dispatch(error) if error.is_creation_conflict())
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

/// How a service lost the account for good: it keeps the mark and answers a permanent notice,
/// or hosts nothing of the identity any more.
#[derive(Clone, Copy, Debug)]
enum Gone {
    Notice,
    NotHosted,
}

const GONE: [Gone; 2] = [Gone::Notice, Gone::NotHosted];

impl Gone {
    /// The service loses the account, and a second passes.
    async fn lose(self, world: &World) {
        let (created, doc) = (world.dispatch.created(), world.dispatch.identity_doc());
        match self {
            Self::Notice => {
                world.dispatch.lose_account();
                world
                    .dispatch
                    .retire(doc.as_ref().map_or(1, IdentityDoc::generation));
            }
            Self::NotHosted => world
                .signer_client(Some(created))
                .erase(Some(created), doc.as_ref().map(IdentityDoc::hash))
                .await
                .unwrap(),
        }
        world.clock.advance_ms(1_000);
    }
}

/// The service loses the account for good, and another install that holds the identity key
/// starts it again there, in a store of its own. Returns that store and its signer ID.
async fn started_again(world: &World, gone: Gone) -> (Arc<MemoryStore>, [u8; 16]) {
    let created = world.dispatch.created();
    gone.lose(world).await;
    let started = start_again(world).await;
    assert!(world.dispatch.created() > created, "{gone:?}");
    started
}

/// Another install that holds the identity key starts the account the service lost again
/// there, in a store of its own. Returns that store and its signer ID.
async fn start_again(world: &World) -> (Arc<MemoryStore>, [u8; 16]) {
    let store = empty();
    let signer = declared_with_key(world, &store).await;
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.body().signer, signer.install_id());
    (store, signer.install_id())
}

/// The signer of `store` once a provider loss was declared there with the key alone.
async fn declared_with_key(world: &World, store: &Arc<MemoryStore>) -> Signer {
    let env = || world.env(store.clone());
    let survey = Signer::survey_provider_loss_with_key(env(), world.keyring(), DISPATCH_ORIGIN);
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey.await.unwrap(), &[]);
    Signer::declare_provider_loss_with_key(env(), world.keyring(), shown)
        .await
        .unwrap()
}

/// The env of `store` where the service answers `times` requests that name an account,
/// after the first `after`, with `code` and `current`, signed with its key, and with a head
/// only for `headed`.
fn env_refusing(
    world: &World,
    store: Arc<dyn StateStore>,
    times: (usize, usize),
    answer: (ErrorCode, Value),
    headed: bool,
) -> SignerEnv {
    env_refusing_seen(world, store, times, answer, headed, |_, _, _| {})
}

/// [`env_refusing`], where `seen` is told the method and path of each request from the first
/// refused on, right before its answer, and whether it is refused.
fn env_refusing_seen(
    world: &World,
    store: Arc<dyn StateStore>,
    (after, times): (usize, usize),
    (code, current): (ErrorCode, Value),
    headed: bool,
    seen: impl Fn(&str, &str, bool) + Send + Sync + 'static,
) -> SignerEnv {
    use pubky_dispatch_client::client::SentRequest;
    use pubky_dispatch_client::transport::{Header, Response};
    use pubky_dispatch_core::http::{ResponseParts, header, sign_response};

    let dispatch = world.dispatch.clone();
    let clock = world.clock.clone();
    let service = IdentityKey::from_secret(SERVICE_SECRET);
    let tip = ChainTip {
        generation: 1,
        seq: 1,
        chain_hash: [3; 32],
    };
    let head = SignedHead::sign(&service, &world.key.public(), &tip).to_header();
    let asked = Mutex::new(0);
    let mut env = world.env(store);
    env.transport = Arc::new(MockTransport::with_handler(move |request| {
        let named = usize::from(request.header(header::CREATED).is_some());
        let before = {
            let mut asked = asked.lock().unwrap();
            *asked += named;
            *asked - named
        };
        let refused = named == 1 && before >= after && before - after < times;
        if before + named > after {
            seen(&request.method, &request.path_and_query, refused);
        }
        if !refused {
            return dispatch.handle(request);
        }
        let body = serde_json::json!({ "code": code.as_str(), "message": "m", "current": current });
        let body = serde_json::to_vec(&body).unwrap();
        let server_time = rfc3339(clock.now_ms());
        let signature = sign_response(
            &service,
            &ResponseParts {
                status: code.status(),
                request: SentRequest::of(request).received(true),
                server_time: &server_time,
                head: headed.then_some(head.as_str()),
                body: &body,
            },
        );
        let mut headers = vec![
            Header::new(header::SERVER_TIME, &server_time),
            Header::new(header::SERVICE_SIGNATURE, &b64(&signature)),
        ];
        if headed {
            headers.push(Header::new(header::HEAD, &head));
        }
        Ok(Response {
            status: code.status(),
            headers,
            body,
        })
    }));
    env
}

fn remove(world: &World, path: &str) {
    world.homeserver.files.lock().unwrap().remove(path);
}

/// An install that signs, with an app whose certificate its public record shows and one with
/// no public record, whose certificate only this install and its backup show.
struct Enrolled {
    world: World,
    store: Arc<MemoryStore>,
    install: [u8; 16],
    kept: [u8; 16],
    kept_keys: AppKeys,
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
        withhold_certificate(&world, lost.keys.app_id_bytes());
        Self {
            install: signer.install_id(),
            kept: kept.keys.app_id_bytes(),
            kept_keys: kept.keys,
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
    // one's signer ID, leave the role there, whatever the Homeserver shows. The records say so
    // from then on, and an empty store stays empty.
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
            let mut left = Vec::new();
            for _ in 0..2 {
                let refused = Call::Own(case.install).on(&case.world, &store).await;
                assert_eq!(refused.unwrap_err(), not_named(other_id), "{files}");
                left.push(snapshot(&case.world, &store));
            }
            assert_eq!(left[0], left[1], "{files}");
            assert_eq!(left[0].is_empty(), !Arc::ptr_eq(&store, &case.store));
        }
        says_who_signs(&case.world, &case.store, other_id, files).await;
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
async fn test_restore_own_goes_on_after_a_refused_one_with_the_id_of_the_signer() {
    // The records say that another install signs since a restore was refused. That keeps
    // nobody out: with the ID of the install that signs, the same call goes on over them.
    for files in ["current", "no backup"] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let other = Call::TakeOver.on(world, &empty()).await.unwrap();
        let other_id = other.signer.install_id();
        drop(other);
        if files == "no backup" {
            case.lose_backup("missing");
        }
        let refused = Call::Own(case.install).on(world, &case.store).await;
        assert_eq!(refused.unwrap_err(), not_named(other_id), "{files}");
        says_who_signs(world, &case.store, other_id, files).await;

        let own = Call::Own(other_id);
        let mut restored = own.on(world, &case.store).await.expect(files);
        assert_eq!(restored.signer.status(), SignerStatus::Signing, "{files}");
        let managed = |alert: &Alert| matches!(alert, Alert::ManagedByOtherInstall { .. });
        assert!(!restored.signer.alerts().iter().any(managed), "{files}");
        case.signs_with_kept(&mut restored).await;
    }
}

#[tokio::test]
async fn test_restore_own_refused_keeps_what_a_first_setup_found() {
    // A first setup found the account of another install. Its records hold what goes on from
    // there and don't say that this install signs, so a refused restore leaves them as they are.
    let case = Enrolled::new().await;
    let world = &case.world;
    let store = empty();
    let env = world.env(store.clone());
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    let found = signer.resume().await.unwrap_err();
    assert_eq!(found, Refusal::FirstAccountPresent.into());
    drop(signer);
    let records = snapshot(world, &store);
    let refused = Call::Own(OTHER).on(world, &store).await.unwrap_err();
    assert_eq!(refused, not_named(case.install));
    assert_eq!(snapshot(world, &store), records);
    let mut taken = Call::TakeOver.on(world, &store).await.unwrap();
    case.signs_with_kept(&mut taken).await;
}

#[tokio::test]
async fn test_restore_own_refused_past_a_key_recovery_says_who_signs() {
    // A recovery with the key alone waits for the service, and another install takes over
    // meanwhile. The next call ends the recovery, since what it was confirmed on changed, and
    // finds the other install in the survey it reads after that.
    let case = Enrolled::new().await;
    let world = &case.world;
    let store = copy_of(world, &case.store);
    case.signs_ahead().await;
    case.lose_backup("missing");
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    let own = Call::Own(case.install);
    let stopped = own.on(world, &store).await.unwrap_err();
    assert!(matches!(stopped, SignerError::Dispatch(_)), "{stopped:?}");
    let other = Call::TakeOver.on(world, &empty()).await.unwrap();
    let other_id = other.signer.install_id();
    drop(other);
    let refused = own.on(world, &store).await.unwrap_err();
    assert_eq!(refused, not_named(other_id));
    says_who_signs(world, &store, other_id, "ended").await;
    let mut taken = Call::TakeOver.on(world, &store).await.unwrap();
    case.signs_with_kept(&mut taken).await;
}

/// What a first setup held for the account of another install shows its host: its status and
/// alerts, the service it chose, the restore bound to its signed creation, and whether a
/// recovery with the key alone finds the account.
async fn held_setup(
    world: &World,
    store: &Arc<MemoryStore>,
) -> (
    SignerStatus,
    Vec<Alert>,
    Option<String>,
    Result<FirstEnrollmentRestore, SignerError>,
    bool,
) {
    let env = world.env(store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let survey = signer.survey_first_enrollment_restore(DISPATCH_ORIGIN);
    let bound = Box::pin(survey).await;
    let found = signer.survey_key_recovery().await.is_ok();
    let origin = signer.first_enrollment_origin().unwrap();
    (
        signer.status(),
        signer.alerts().to_vec(),
        origin.map(str::to_owned),
        bound,
        found,
    )
}

#[tokio::test]
async fn test_restore_own_refused_keeps_a_first_setup_that_is_held() {
    // A first setup is held for the account another install set up: after it signed its
    // creation, whose answer never came, or before it signed one. Its records locate the
    // account, also where the Homeserver holds nothing, and keep the signed creation, which
    // the restore the user confirms is bound to. A refused restore takes none of that.
    for signed in [true, false] {
        for files in [true, false] {
            let label = format!("signed {signed}, files {files}");
            let world = World::new();
            let store = empty();
            if !signed {
                drop(world.enrolled().await);
                Gone::NotHosted.lose(&world).await;
            }
            let env = world.env(store.clone());
            let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap();
            let other = if signed {
                world.dispatch.fail_next(Fault::Unreachable {
                    path: "/enroll".into(),
                    after: 0,
                });
                signer.resume().await.unwrap_err();
                world.enrolled().await.0.install_id()
            } else {
                signer.resume().await.unwrap_err();
                start_again(&world).await.1
            };
            let held = Refusal::FirstEnrollmentHeld.into();
            assert_eq!(signer.resume().await.unwrap_err(), held, "{label}");
            drop(signer);
            if !files {
                remove(&world, IDENTITY_PATH);
                remove(&world, SIGNER_BACKUP_PATH);
            }

            let before = held_setup(&world, &store).await;
            let (status, alerts, origin, bound, found) = before.clone();
            assert_eq!(status, SignerStatus::FirstEnrollmentHeld, "{label}");
            assert_eq!(alerts, [Alert::FirstEnrollmentHeld], "{label}");
            assert_eq!(origin.as_deref(), Some(DISPATCH_ORIGIN), "{label}");
            assert!(found, "{label}");
            let records = snapshot(&world, &store);
            for _ in 0..2 {
                let refused = Call::Own(OTHER).on(&world, &store).await.unwrap_err();
                assert_eq!(refused, not_named(other), "{label}");
                assert_eq!(snapshot(&world, &store), records, "{label}");
            }
            assert_eq!(held_setup(&world, &store).await, before, "{label}");

            // The restore the user confirmed before the refused call goes on after it, and so
            // does the take-over.
            let taken = copy_of(&world, &store);
            if signed {
                let env = world.env(store);
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                let confirmed = UserConfirmed::shown_and_confirmed();
                let shown = bound.unwrap();
                let restore = signer.restore_first_enrollment(&shown, &[], confirmed);
                Box::pin(restore).await.expect(&label);
                signs_on(&world, &mut signer).await;
            } else {
                let none = Refusal::FirstEnrollmentUnavailable.into();
                assert_eq!(bound.unwrap_err(), none, "{label}");
            }
            let mut taken = Call::TakeOver.on(&world, &taken).await.expect(&label);
            signs_on(&world, &mut taken.signer).await;
        }
    }
}

/// Where a recovery with the key alone starts: on an empty store, on the records of an install
/// that signed, or on those of a first setup that found the account.
#[derive(Clone, Copy, Debug, PartialEq)]
enum StartsOn {
    Empty,
    Records,
    FirstSetup,
}

#[tokio::test]
async fn test_restore_own_refused_keeps_a_key_recovery_whose_enrollment_isnt_settled() {
    // The enrollment of a recovery with the key alone was sent and its answer lost, and another
    // install takes over meanwhile. The service answers it under another key since, which its
    // discovery doesn't show, so the recovery can't end yet: the refused call leaves it to the
    // calls that settle it, which bring back what was there before.
    for on in [StartsOn::Empty, StartsOn::Records, StartsOn::FirstSetup] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let store = match on {
            StartsOn::Records => copy_of(world, &case.store),
            _ => empty(),
        };
        let mut found = None;
        match on {
            StartsOn::Empty => {}
            // Behind the version its install signs next, so a restore is what goes on.
            StartsOn::Records => case.signs_ahead().await,
            StartsOn::FirstSetup => {
                let env = world.env(store.clone());
                let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
                    .await
                    .unwrap();
                signer.resume().await.unwrap_err();
                found = Some(SignerStatus::FirstAccountPresent);
                assert_eq!(Some(signer.status()), found);
            }
        }
        case.lose_backup("missing");
        let start = snapshot(world, &store);
        world.dispatch.fail_next(Fault::LoseAnswer {
            path: "/enroll".into(),
        });
        let own = Call::Own(case.install);
        let stopped = own.on(world, &store).await.unwrap_err();
        assert!(matches!(stopped, SignerError::Dispatch(_)), "{on:?}");
        let other = Call::TakeOver.on(world, &empty()).await.unwrap();
        let other_id = other.signer.install_id();
        drop(other);

        let pending = snapshot(world, &store);
        assert_ne!(pending, start, "{on:?}");
        let mut env = world.env(store.clone());
        env.transport = other_enrollment_key(world, true);
        let refused = own.with(world, env).await.unwrap_err();
        assert_eq!(refused, not_named(other_id), "{on:?}");
        assert_eq!(snapshot(world, &store), pending, "{on:?}");

        // The user's take-over goes on with it at once.
        let taken = copy_of(world, &store);
        // The holder stops it, now that the service answers under the key it selected.
        let env = world.env(store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        assert_eq!(signer.pending_key_recovery(), Some(DISPATCH_ORIGIN));
        let confirmed = UserConfirmed::shown_and_confirmed();
        signer.cancel_key_recovery(confirmed).await.unwrap();
        assert_eq!(signer.pending_key_recovery(), None, "{on:?}");
        drop(signer);
        if on == StartsOn::Empty {
            assert_eq!(snapshot(world, &store), [], "{on:?}");
        } else {
            let env = world.env(store.clone());
            let signer = Signer::open(env, world.keyring()).await.unwrap();
            if let Some(found) = found {
                assert_eq!(signer.status(), found, "{on:?}");
            }
            drop(signer);
            // Nothing pending is left to keep: the next refused call has the records say it,
            // but for the first setup's, which hold what it found.
            let refused = own.on(world, &store).await.unwrap_err();
            assert_eq!(refused, not_named(other_id), "{on:?}");
            if on == StartsOn::Records {
                says_who_signs(world, &store, other_id, "stopped").await;
            }
        }
        let mut taken = Call::TakeOver.on(world, &taken).await.unwrap();
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_keeps_the_records_until_the_restore_replaces_them() {
    // The service shows a newer version of this install's own, or another install's, and
    // can't be reached once the restore asks it again. The records are as they were, and the
    // same call then restores them.
    for own in [true, false] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let earlier = copy_of(world, &case.store);
        if own {
            case.signs_ahead().await;
        } else {
            drop(Call::TakeOver.on(world, &empty()).await.unwrap());
        }
        let (held, records) = (case.held(), snapshot(world, &earlier));
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/apps".into(),
            after: 1,
        });
        let stopped = case.call(own).on(world, &earlier).await.unwrap_err();
        assert!(matches!(stopped, SignerError::Dispatch(_)), "{stopped:?}");
        assert_eq!(snapshot(world, &earlier), records, "own {own}");
        assert_eq!(case.held(), held, "own {own}");
        let mut restored = case.call(own).on(world, &earlier).await.unwrap();
        case.signs_with_kept(&mut restored).await;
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
        withhold_certificate(&case.world, app);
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

/// An operation that only its own calls continue or end. The take-over has won, and couldn't
/// delete its one-time key yet.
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
    /// Whether the records are those of a take-over.
    taking: bool,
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
                taking: false,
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
                signer
                    .hand_over_to(&asks(&app.keys), confirmed())
                    .await
                    .unwrap();
            }
        }
        if taking {
            let one_time = one_time_vault();
            *one_time.failing_deletes.lock().unwrap() = true;
            let env = world.env(received.clone());
            let taken = Signer::receive_hand_over(env, &app, one_time, world.vault.clone()).await;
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
                    let taken =
                        Signer::resume_take_over(env, identity, one_time_vault(), vault).await;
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
            taking,
        }
    }

    /// The operation's own call, which the host guide names for it. Returns its refusal.
    async fn end(&self, operation: Operation) -> Option<SignerError> {
        let world = &self.world;
        let env = world.env(self.store.clone());
        if self.taking {
            let (identity, vault) = (world.key.public(), world.vault.clone());
            let taken = Signer::resume_take_over(env, identity, one_time_vault(), vault).await;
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
    // Only its own calls continue or end an erasure, a hand-over, a take-over that has won or a
    // first setup: both calls refuse the records as a restore in place does, and send, delete
    // and change nothing. Once the operation's own call ended it, the same call goes on, also
    // on records put back from a copy taken before this install ended the operation and signed
    // on. Two of those end no more in place: a separate, empty store needs nothing of them. Such
    // records of a first setup hold nothing back, nor a restore in place: the Homeserver shows
    // the identity set up (Dispatch spec 12.8).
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
            let env = world.env(copy_of(world, store));
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            let confirmed = UserConfirmed::shown_and_confirmed();
            if operation == Operation::FirstSetup && ended {
                let mut restored = call.on(world, store).await.expect(&label);
                signs_on(world, &mut restored.signer).await;
                signer.restore(confirmed).await.expect(&label);
                signs_on(world, &mut signer).await;
                continue;
            }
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
            withhold_certificate(world, app.keys.app_id_bytes());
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

/// A service that is gone, or that never was one.
const GONE_ORIGIN: &str = "https://gone.example";

/// A first setup that stopped at [`GONE_ORIGIN`], with its creation `signed` and sent there or
/// before anything was signed. The other env reaches only [`DISPATCH_ORIGIN`].
async fn stopped_at_a_gone_service(world: &World, signed: bool) -> (Arc<MemoryStore>, SignerEnv) {
    let (store, router) = (empty(), Arc::new(Router::new()));
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let mut env = world.env(store.clone());
    env.transport = router.clone();
    if signed {
        let clock = world.clock.clone();
        let gone = ScriptedDispatch::unenrolled_at(&world.key, [5; 32], clock, GONE_ORIGIN);
        gone.fail_next(Fault::Unanswered {
            path: "/enroll".into(),
            after: 0,
        });
        router.add_dispatch(GONE_ORIGIN, &gone);
    }
    let mut signer = Signer::create(env.clone(), world.keyring(), GONE_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap_err();
    router.remove(GONE_ORIGIN);
    assert_eq!(signer.status(), SignerStatus::Enrolling);
    assert_eq!(signer.first_enrollment_origin(), Ok(Some(GONE_ORIGIN)));
    (store, env)
}

#[tokio::test]
async fn test_role_first_setup_at_a_gone_service_goes_on_where_the_identity_was_set_up() {
    // Another install set the identity up at another service meanwhile, which only the
    // Homeserver shows. The first setup says so, and both calls restore from there, whether or
    // not it was asked first (Dispatch account binding 3, spec 12.8).
    for signed in [false, true] {
        for asked in [false, true] {
            for own in [false, true] {
                let label = format!("signed {signed}, asked {asked}, own {own}");
                let world = World::new();
                let (store, env) = stopped_at_a_gone_service(&world, signed).await;
                let (other, _) = world.enrolled().await;
                let other = other.install_id();
                if asked {
                    let opened = Signer::open(env.clone(), world.keyring()).await;
                    let mut signer = opened.unwrap();
                    let held = Refusal::FirstEnrollmentHeld.into();
                    assert_eq!(signer.resume().await.unwrap_err(), held, "{label}");
                }
                let refused = Call::Own(OTHER).with(&world, env.clone()).await;
                assert_eq!(refused.unwrap_err(), not_named(other), "{label}");
                let call = if own {
                    Call::Own(other)
                } else {
                    Call::TakeOver
                };
                let mut restored = call.with(&world, env).await.expect(&label);
                assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
                assert_eq!(restored.signer.alerts(), [], "{label}");
                signs_on(&world, &mut restored.signer).await;
                drop(restored);
                let reopened = Signer::open(world.env(store), world.keyring()).await;
                assert_eq!(reopened.unwrap().status(), SignerStatus::Signing, "{label}");
            }
        }
    }
}

#[tokio::test]
async fn test_role_first_setup_without_its_key_tells_so() {
    // The vault gives no key, so the service was asked nothing. The first setup tells that,
    // and is held only once it was asked, though another install set the identity up meanwhile
    // (Dispatch account binding 3).
    let world = World::new();
    let (store, env) = stopped_at_a_gone_service(&world, false).await;
    drop(world.enrolled().await);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let records = snapshot(&world, &store);
    let secret = world.vault.0.lock().unwrap().take();
    let failed = signer.resume().await.unwrap_err();
    assert_eq!(failed, SignerError::Key(KeyError::Missing));
    assert_eq!(snapshot(&world, &store), records);
    *world.vault.0.lock().unwrap() = secret;
    let held = Refusal::FirstEnrollmentHeld.into();
    assert_eq!(signer.resume().await.unwrap_err(), held);
}

#[tokio::test]
async fn test_role_first_setup_at_a_gone_service_waits_where_nothing_is_set_up() {
    // Nothing shows the identity set up, so there is nothing to restore: the first setup stays
    // as it is, and these calls leave it to its own.
    for signed in [false, true] {
        let world = World::new();
        let (store, env) = stopped_at_a_gone_service(&world, signed).await;
        let records = snapshot(&world, &store);
        for call in [Call::Own(OTHER), Call::TakeOver] {
            let refused = call.with(&world, env.clone()).await.unwrap_err();
            assert_eq!(refused, Refusal::FlowInProgress.into(), "{call:?}");
        }
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let waits = signer.resume().await.unwrap_err();
        assert!(matches!(waits, SignerError::Dispatch(_)), "{waits:?}");
        assert_eq!(snapshot(&world, &store), records);
    }
}

#[tokio::test]
async fn test_restore_in_place_of_a_first_setup_at_a_gone_service() {
    // The signer is open, and nothing asked it to go on since another install set the identity
    // up elsewhere: the restore the user confirms finds that itself, and refuses only where
    // nothing is set up. So does the survey of a recovery with the key alone, which writes
    // nothing (Dispatch account binding 3, spec 12.8).
    for signed in [false, true] {
        for set_up in [false, true] {
            let label = format!("signed {signed}, set up {set_up}");
            let world = World::new();
            let (store, env) = stopped_at_a_gone_service(&world, signed).await;
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            let records = snapshot(&world, &store);
            if !set_up {
                let refused = signer.survey_key_recovery().await;
                let in_progress = Refusal::FlowInProgress.into();
                assert_eq!(refused.unwrap_err(), in_progress, "{label}");
                let refused = signer.restore(UserConfirmed::shown_and_confirmed()).await;
                assert_eq!(
                    refused.unwrap_err(),
                    Refusal::FlowInProgress.into(),
                    "{label}"
                );
                assert_eq!(snapshot(&world, &store), records, "{label}");
                continue;
            }
            let (other, _) = world.enrolled().await;
            let shown = signer.survey_key_recovery().await.expect(&label);
            assert_eq!(shown.signer, other.install_id(), "{label}");
            assert_eq!(snapshot(&world, &store), records, "{label}");
            drop(other);
            let restored = signer.restore(UserConfirmed::shown_and_confirmed()).await;
            restored.expect(&label);
            assert_eq!(signer.alerts(), [], "{label}");
            signs_on(&world, &mut signer).await;
        }
    }
}

#[tokio::test]
async fn test_create_at_another_service_goes_on_with_a_first_setup() {
    // The address was wrong, or the service is gone: the user picks another one, and the first
    // setup goes on there (Dispatch account binding 3).
    for signed in [false, true] {
        let world = World::new();
        let (store, env) = stopped_at_a_gone_service(&world, signed).await;
        let again = Signer::create(env.clone(), world.keyring(), GONE_ORIGIN).await;
        assert_eq!(again.unwrap_err(), Refusal::AlreadySetUp.into());
        let created = Signer::create(env, world.keyring(), DISPATCH_ORIGIN).await;
        let mut signer = created.unwrap();
        signer.resume().await.unwrap();
        signs_on(&world, &mut signer).await;
        drop(signer);
        // Once it signed a version, only its records say where it is.
        let env = world.env(store);
        let refused = Signer::create(env, world.keyring(), GONE_ORIGIN).await;
        assert_eq!(refused.unwrap_err(), Refusal::AlreadySetUp.into());
    }
}

#[tokio::test]
async fn test_create_at_another_service_never_over_an_account_that_was_found() {
    // The first setup found the identity set up: another service doesn't start it anew.
    for files in [false, true] {
        let world = World::new();
        drop(world.enrolled().await);
        let store = empty();
        let env = || world.env(store.clone());
        let created = Signer::create(env(), world.keyring(), DISPATCH_ORIGIN).await;
        created.unwrap().resume().await.unwrap_err();
        if !files {
            remove(&world, IDENTITY_PATH);
            remove(&world, SIGNER_BACKUP_PATH);
        }
        let records = snapshot(&world, &store);
        let refused = Signer::create(env(), world.keyring(), GONE_ORIGIN).await;
        assert_eq!(refused.unwrap_err(), Refusal::AlreadySetUp.into());
        assert_eq!(snapshot(&world, &store), records);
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

#[tokio::test]
async fn test_role_account_started_again_elsewhere_is_taken_over() {
    // The account these records name is gone, and another install started it again: this one
    // never goes on by itself, its records say who signs, and it signs once the user takes
    // over, with the other's backup or without any it can use. The other then finds it named.
    for gone in GONE {
        for backup in ["current", "missing", "unreadable", "stale"] {
            let label = format!("{gone:?}, {backup}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let (other_store, other) = started_again(world, gone).await;
            if backup != "current" {
                case.lose_backup(backup);
            }
            let held = case.held();
            let sent = world.transport.requests().len();
            for _ in 0..2 {
                let refused = Call::Own(case.install).on(world, &case.store).await;
                assert_eq!(refused.unwrap_err(), not_named(other), "{label}");
            }
            says_who_signs(world, &case.store, other, &label).await;
            assert_eq!(case.held(), held, "{label}");
            for (method, path) in [("POST", "/enroll"), ("PUT", "/identity"), ("POST", "/ops")] {
                world.assert_request_attempts(sent, method, path, 0);
            }

            let mut taken = Call::TakeOver.on(world, &case.store).await.expect(&label);
            let install = taken.signer.install_id();
            assert_ne!(install, other, "{label}");
            assert_eq!(world.published().unwrap().body().signer, install, "{label}");
            assert_eq!(taken.cut_off, Vec::<[u8; 16]>::new(), "{label}");
            let managed = |alert: &Alert| matches!(alert, Alert::ManagedByOtherInstall { .. });
            assert!(!taken.signer.alerts().iter().any(managed), "{label}");
            case.signs_with_kept(&mut taken).await;
            drop(taken);
            case.is_not_named(&other_store, other, install).await;
        }
    }
}

/// What this install's records hold when the account they name is lost.
const HELD: [&str; 7] = [
    "a version not sent",
    "a version not answered",
    "a renewal",
    "a removal",
    "a key recovery",
    "a provider loss",
    "a provider loss not enrolled",
];

impl Enrolled {
    /// A store of this install stopped part way through `held`.
    async fn stopped_in(&self, held: &str) -> Arc<MemoryStore> {
        let world = &self.world;
        let unsent = |path: &str| Fault::Unreachable {
            path: path.into(),
            after: 0,
        };
        if held == "a key recovery" {
            let (store, backup) = (empty(), world.homeserver.file(SIGNER_BACKUP_PATH).unwrap());
            self.lose_backup("missing");
            world.dispatch.fail_next(unsent("/enroll"));
            Call::Own(self.install).on(world, &store).await.unwrap_err();
            world.homeserver.set(SIGNER_BACKUP_PATH, backup);
            return store;
        }
        if held == "a provider loss" {
            Gone::Notice.lose(world).await;
        }
        let env = world.env(self.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let stopped = match held {
            "a version not sent" => {
                world.dispatch.fail_next(unsent("/identity"));
                signer.set_record_max_age(Some(60)).await
            }
            "a version not answered" => {
                world.dispatch.fail_next(Fault::LoseAnswer {
                    path: "/identity".into(),
                });
                signer.set_record_max_age(Some(60)).await
            }
            "a renewal" => {
                world.dispatch.fail_next(unsent("/ops"));
                let change = CertChange {
                    scopes: None,
                    expires_at: Some(START_MS + 400 * 86_400_000),
                };
                signer.renew(self.kept, change).await
            }
            "a removal" => {
                world.dispatch.fail_next(unsent("/revoke"));
                let confirmed = UserConfirmed::shown_and_confirmed();
                let stopped = signer.revoke(self.lost_id(), None, confirmed).await;
                // The next run writes the backup that holds it.
                signer.resume().await.unwrap();
                stopped
            }
            _ => {
                let not_enrolled = held == "a provider loss not enrolled";
                let path = if not_enrolled { "/enroll" } else { "/identity" };
                world.dispatch.fail_next(unsent(path));
                let confirmed = UserConfirmed::shown_and_confirmed();
                signer
                    .declare_provider_loss(DISPATCH_ORIGIN, confirmed)
                    .await
            }
        };
        assert!(
            matches!(stopped, Err(SignerError::Dispatch(_))),
            "{held}: {stopped:?}"
        );
        self.store.clone()
    }
}

/// What the Homeserver shows once another install started the account again: all of that
/// one's, its `identity.json` with a backup that is missing, unreadable or stale, or only what
/// was there before, as where that install stopped before it wrote either.
const SHOWN: [&str; 5] = ["all", "missing", "unreadable", "stale", "neither"];

impl Enrolled {
    /// Another install starts the account again, and the Homeserver then shows `shown`.
    async fn started_again(&self, gone: Gone, shown: &str) -> (Arc<MemoryStore>, [u8; 16]) {
        let homeserver = &self.world.homeserver;
        let before = [IDENTITY_PATH, SIGNER_BACKUP_PATH].map(|path| (path, homeserver.file(path)));
        let started = started_again(&self.world, gone).await;
        match shown {
            "all" => {}
            "neither" => {
                for (path, bytes) in before {
                    homeserver.set(path, bytes.unwrap());
                }
            }
            backup => self.lose_backup(backup),
        }
        started
    }
}

#[tokio::test]
async fn test_role_account_started_again_replaces_what_the_records_still_held() {
    // Nothing the records still had to do for the account that is gone holds the take-over
    // back, whatever backup is there. The call an app makes by itself asks for nothing they
    // held, and has the records say who signs, but for a provider loss whose enrollment has no
    // answer yet: that one stays.
    for gone in GONE {
        for held in HELD {
            for shown in SHOWN {
                let label = format!("{gone:?}, {held}, {shown}");
                let case = Enrolled::new().await;
                let world = &case.world;
                let store = case.stopped_in(held).await;
                let (other_store, other) = case.started_again(gone, shown).await;
                let own = || Call::Own(case.install).on(world, &store);
                if held == "a key recovery" {
                    // It ends by itself at an account that is gone, and says so.
                    let ended = Refusal::KeyRecovery(KeyRecoveryStop::NotServing);
                    assert_eq!(own().await.unwrap_err(), ended.into(), "{label}");
                }
                let at_service = case.held();
                let records = snapshot(world, &store);
                let (sent, asked) = (world.sent_docs().len(), world.transport.requests().len());
                assert_eq!(own().await.unwrap_err(), not_named(other), "{label}");
                match held {
                    // It started on an empty store.
                    "a key recovery" => assert_eq!(snapshot(world, &store), [], "{label}"),
                    // Its enrollment may have been applied: only its answer or the user ends it.
                    "a provider loss not enrolled" => {
                        assert_eq!(snapshot(world, &store), records, "{label}");
                        let env = world.env(store.clone());
                        let signer = Signer::open(env, world.keyring()).await.unwrap();
                        let origin = DISPATCH_ORIGIN.to_owned();
                        let status = SignerStatus::Recovering { origin };
                        assert_eq!(signer.status(), status, "{label}");
                        drop(signer);
                        // Going on with it finds who signs, where the Homeserver shows it.
                        let copy = copy_of(world, &store);
                        let env = world.env(copy.clone());
                        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                        let stopped = signer.resume().await.unwrap_err();
                        drop(signer);
                        if shown == "neither" {
                            assert!(names_another_account(&stopped), "{label}: {stopped:?}");
                            assert_eq!(snapshot(world, &copy), records, "{label}");
                        } else {
                            assert_eq!(stopped, not_named(other), "{label}");
                            says_who_signs(world, &copy, other, &label).await;
                        }
                    }
                    _ => says_who_signs(world, &store, other, &label).await,
                }
                world.assert_request_attempts(asked, "POST", "/revoke", 0);
                if held != "a provider loss not enrolled" {
                    world.assert_request_attempts(asked, "POST", "/enroll", 0);
                }
                assert_eq!(case.held(), at_service, "{label}");
                // A version signed before is sent again, and no other.
                let resent = &world.sent_docs()[sent..];
                let signers = resent.iter().map(|doc| doc.body().signer);
                assert_eq!(
                    signers.filter(|id| *id != case.install).count(),
                    0,
                    "{label}"
                );

                let mut taken = Call::TakeOver.on(world, &store).await.expect(&label);
                let install = taken.signer.install_id();
                assert_eq!(world.published().unwrap().body().signer, install, "{label}");
                case.signs_with_kept(&mut taken).await;
                drop(taken);
                case.is_not_named(&other_store, other, install).await;
            }
        }
    }
}

#[tokio::test]
async fn test_restore_own_with_a_removal_not_backed_up_leaves_the_role() {
    // The backup on the Homeserver still lacks the removal, so it is read to be written again
    // before the service is asked for anything: the other install it shows, or the service's
    // conflict where it shows none, ends the call. The records say who signs, and still hold
    // the removal for the take-over.
    for shown in ["all", "missing", "unreadable"] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let env = world.env(case.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        let confirmed = UserConfirmed::shown_and_confirmed();
        let pending = signer.revoke(case.lost_id(), None, confirmed).await;
        assert!(matches!(pending, Err(SignerError::Dispatch(_))), "{shown}");
        drop(signer);
        let (_, other) = case.started_again(Gone::Notice, shown).await;
        let held = case.held();
        let refused = case.call(true).on(world, &case.store).await.unwrap_err();
        assert_eq!(refused, not_named(other), "{shown}");
        says_who_signs(world, &case.store, other, shown).await;
        assert_eq!(case.held(), held, "{shown}");
        let mut taken = Call::TakeOver.on(world, &case.store).await.expect(shown);
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_account_started_again_during_a_provider_loss_waits_for_the_homeserver() {
    // While the Homeserver can't be read, neither call hands back a signer whose provider loss
    // waits at an account that is gone: the failed read is the error, and nothing changes.
    for held in ["a provider loss", "a provider loss not enrolled"] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let store = case.stopped_in(held).await;
        case.started_again(Gone::Notice, "all").await;
        let records = snapshot(world, &store);
        let unreadable = |path: Option<&str>| {
            *world.homeserver.failing_read_path.lock().unwrap() = path.map(str::to_owned);
        };
        unreadable(Some(SIGNER_BACKUP_PATH));
        for own in [true, false] {
            let refused = case.call(own).on(world, &store).await.unwrap_err();
            assert!(
                matches!(refused, SignerError::Homeserver(_)),
                "{held}, own {own}: {refused:?}"
            );
            assert_eq!(snapshot(world, &store), records, "{held}, own {own}");
        }
        unreadable(None);
        let mut taken = Call::TakeOver.on(world, &store).await.expect(held);
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_key_recovery_over_a_provider_loss_hands_back_no_signer_until_done() {
    // The take-over goes on with the key alone over records with a provider loss in progress,
    // and the service can't be reached for its enrollment. The next call goes on with that
    // recovery, and while it can't, that is the error: the provider loss is no way on.
    let case = Enrolled::new().await;
    let world = &case.world;
    let store = case.stopped_in("a provider loss").await;
    case.started_again(Gone::Notice, "missing").await;
    for _ in 0..2 {
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        });
        let refused = Call::TakeOver.on(world, &store).await.unwrap_err();
        assert!(
            matches!(refused, SignerError::Dispatch(ClientError::Transport(_))),
            "{refused:?}"
        );
    }
    let mut taken = Call::TakeOver.on(world, &store).await.unwrap();
    case.signs_with_kept(&mut taken).await;
}

#[tokio::test]
async fn test_restore_own_keeps_an_alert_about_the_account_that_was_started_again() {
    // This install saw that the service held no account, or an answer nobody could check,
    // before another one started the account again. The service's word that it holds another
    // account clears neither alert by itself, also where the Homeserver can't be read.
    for alert in [Alert::ServiceHoldsNoAccount, Alert::AccountNotHosted] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let mut env = world.env(case.store.clone());
        if alert == Alert::AccountNotHosted {
            env.transport = Arc::new(MockTransport::with_handler(|_| {
                Ok(pubky_dispatch_client::transport::Response {
                    status: 404,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                })
            }));
        } else {
            Gone::NotHosted.lose(world).await;
        }
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        signer.set_record_max_age(Some(60)).await.unwrap_err();
        assert!(signer.alerts().contains(&alert), "{alert:?}");
        drop(signer);
        let other = if alert == Alert::AccountNotHosted {
            started_again(world, Gone::Notice).await.1
        } else {
            start_again(world).await.1
        };
        let records = snapshot(world, &case.store);
        *world.homeserver.down.lock().unwrap() = true;
        let env = world.env(case.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let refused = signer.set_record_max_age(Some(60)).await.unwrap_err();
        assert!(names_another_account(&refused), "{alert:?}: {refused:?}");
        drop(signer);
        assert_eq!(snapshot(world, &case.store), records, "{alert:?}");
        *world.homeserver.down.lock().unwrap() = false;

        let refused = case.call(true).on(world, &case.store).await.unwrap_err();
        assert_eq!(refused, not_named(other), "{alert:?}");
        says_who_signs(world, &case.store, other, "refused").await;
        let env = world.env(case.store.clone());
        let signer = Signer::open(env, world.keyring()).await.unwrap();
        assert!(signer.alerts().contains(&alert), "{alert:?}");
        drop(signer);

        let mut taken = Call::TakeOver.on(world, &case.store).await.unwrap();
        assert!(!taken.signer.alerts().contains(&alert), "{alert:?}");
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_account_started_again_leaves_an_alarm_to_the_user() {
    // An alarm in the records is shown and cleared first, as anywhere else. Then the call goes
    // through, also with the version its clearing owes the account that is gone.
    for gone in GONE {
        let case = Enrolled::new().await;
        let world = &case.world;
        let doc = case.held().0;
        let mut body = doc.body().clone();
        body.record_max_age = Some(77);
        let forged = IdentityDoc::sign(&world.key, body).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(forged.signed()).unwrap());
        let open = || Signer::open(world.env(case.store.clone()), world.keyring());
        let mut signer = open().await.unwrap();
        let alarm = match signer.set_record_max_age(Some(60)).await {
            Err(SignerError::Alarm(alarm)) => alarm,
            other => panic!("{other:?}"),
        };
        drop(signer);
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(doc.signed()).unwrap());
        let (_, other) = started_again(world, gone).await;
        let records = snapshot(world, &case.store);
        for call in [Call::Own(case.install), Call::TakeOver] {
            let held = call.on(world, &case.store).await.unwrap_err();
            assert_eq!(held, SignerError::Alarm(alarm.clone()), "{gone:?}");
            assert_eq!(snapshot(world, &case.store), records, "{gone:?}");
        }
        let mut signer = open().await.unwrap();
        let shown = occurrence(&signer, &alarm);
        let cleared = signer.clear_alert(&shown).await;
        assert_eq!(cleared.unwrap_err(), not_named(other), "{gone:?}");
        drop(signer);
        let mut taken = Call::TakeOver.on(world, &case.store).await.unwrap();
        case.signs_with_kept(&mut taken).await;
    }
}

#[tokio::test]
async fn test_role_account_started_again_by_its_own_install_goes_on() {
    // This install started the account again itself, and its records were then put back from
    // before that: the newest version names it, so it goes on without the user.
    for gone in GONE {
        for own in [true, false] {
            let label = format!("{gone:?}, own {own}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let earlier = copy_of(world, &case.store);
            gone.lose(world).await;
            let env = world.env(case.store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            signer
                .declare_provider_loss(DISPATCH_ORIGIN, UserConfirmed::shown_and_confirmed())
                .await
                .unwrap();
            assert_eq!(signer.install_id(), case.install, "{label}");
            drop(signer);
            let mut restored = case.call(own).on(world, &earlier).await.expect(&label);
            assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_other_conflicts_change_nothing() {
    // Only the exact answer of a service that holds another account has the call restore. Any
    // other one is the error, after that one request, with everything as it was.
    let created = |at: u64| serde_json::json!({ "created": rfc3339(at) });
    let exact = created(START_MS + 1_000);
    let with_member = serde_json::json!({ "created": rfc3339(START_MS), "generation": 2 });
    let no_time = serde_json::json!({ "created": "2026-01-01T00:00:01Z" });
    let answers = [
        ("a head", ErrorCode::Conflict, exact.clone()),
        ("another member", ErrorCode::Conflict, with_member),
        ("no valid time", ErrorCode::Conflict, no_time),
        ("nothing", ErrorCode::Conflict, Value::Null),
        ("another code", ErrorCode::StaleIdentity, exact),
    ];
    for (what, code, current) in answers {
        for own in [true, false] {
            let label = format!("{what}, own {own}");
            let case = Enrolled::new().await;
            let world = &case.world;
            started_again(world, Gone::Notice).await;
            let (held, records) = (case.held(), snapshot(world, &case.store));
            let answer = (code, current.clone());
            let env = env_refusing(world, case.store.clone(), (0, 1), answer, what == "a head");
            let sent = world.transport.requests().len();
            let refused = case.call(own).with(world, env).await.unwrap_err();
            let SignerError::Dispatch(ClientError::Dispatch {
                code: answered,
                current: shown,
                ..
            }) = refused
            else {
                panic!("{label}: {refused:?}");
            };
            assert_eq!((answered, shown), (code, current.clone()), "{label}");
            assert_eq!(world.transport.requests().len(), sent, "{label}");
            assert_eq!(snapshot(world, &case.store), records, "{label}");
            assert_eq!(case.held(), held, "{label}");
        }
    }
}

#[tokio::test]
async fn test_role_service_that_lies_about_the_account_takes_nothing() {
    // The service still holds the account and says it holds a later one. While it says so,
    // neither call changes anything; once it answers for the account, or where it said so once,
    // the same call goes on with every app, over the version the records show.
    for own in [true, false] {
        for times in [1, usize::MAX] {
            let label = format!("own {own}, {times} times");
            let case = Enrolled::new().await;
            let world = &case.world;
            let (held, records) = (case.held(), snapshot(world, &case.store));
            let later = serde_json::json!({ "created": rfc3339(START_MS + 1_000) });
            let lie = (ErrorCode::Conflict, later);
            let env = env_refusing(world, case.store.clone(), (0, times), lie, false);
            let answered = case.call(own).with(world, env).await;
            let mut restored = if times == 1 {
                answered.expect(&label)
            } else {
                let not_serving = Refusal::KeyRecovery(KeyRecoveryStop::NotServing);
                assert_eq!(answered.unwrap_err(), not_serving.into(), "{label}");
                assert_eq!(snapshot(world, &case.store), records, "{label}");
                assert_eq!(case.held(), held, "{label}");
                case.call(own).on(world, &case.store).await.expect(&label)
            };
            assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
            let doc = restored.signer.identity_doc().unwrap().unwrap();
            assert!(doc.version() >= held.0.version(), "{label}");
            assert_eq!(doc.generation(), held.0.generation(), "{label}");
            case.signs_with_kept(&mut restored).await;
        }
    }
}

/// The calls of an open signer that the user or the app makes.
const ORDINARY: [&str; 5] = ["run", "policy", "approve", "remove", "renew"];

/// One of [`ORDINARY`] on `signer`.
async fn ordinary(case: &Enrolled, signer: &mut Signer, call: &str) -> Result<(), SignerError> {
    match call {
        "run" => signer.run_due().await.map(drop),
        "policy" => signer.set_record_max_age(Some(60)).await.map(drop),
        "approve" => {
            let keys = AppKeys::from_secrets([13; 32], [14; 32]);
            let app = App::with_keys(keys, &["notes"], None, [13; 32]);
            let review = signer.review(&app.request, &app.auth)?;
            signer.approve(review).await.map(drop)
        }
        "remove" => {
            let confirmed = UserConfirmed::shown_and_confirmed();
            signer.revoke(case.kept, None, confirmed).await.map(drop)
        }
        _ => {
            let change = CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * 86_400_000),
            };
            signer.renew(case.kept, change).await.map(drop)
        }
    }
}

#[tokio::test]
async fn test_role_ordinary_calls_name_the_install_that_started_the_account_again() {
    // An open signer whose account another install started again says which install signs, from
    // what that one signed on the Homeserver: either copy is enough. The user then takes over.
    for gone in GONE {
        for call in ORDINARY {
            for left in ["both", "the backup", "identity.json"] {
                let label = format!("{gone:?}, {call}, {left}");
                let case = Enrolled::new().await;
                let world = &case.world;
                let (_, other) = started_again(world, gone).await;
                match left {
                    "the backup" => remove(world, IDENTITY_PATH),
                    "identity.json" => case.lose_backup("missing"),
                    _ => {}
                }
                let sent = world.sent_docs().len();
                let env = world.env(case.store.clone());
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                let refused = ordinary(&case, &mut signer, call).await.unwrap_err();
                assert_eq!(refused, not_named(other), "{label}");
                let status = SignerStatus::ManagedBy { install: other };
                assert_eq!(signer.status(), status, "{label}");
                let alert = Alert::ManagedByOtherInstall { install: other };
                assert!(signer.alerts().contains(&alert), "{label}");
                assert_eq!(world.sent_docs().len(), sent, "{label}");
                drop(signer);
                let mut taken = Call::TakeOver.on(world, &case.store).await.expect(&label);
                if call != "remove" {
                    case.signs_with_kept(&mut taken).await;
                    continue;
                }
                // The removal the user asked for is kept, and carried out by the next run.
                taken.signer.run_due().await.unwrap();
                let doc = taken.signer.identity_doc().unwrap().unwrap();
                assert!(doc.listed_cert(&case.kept).is_none(), "{label}");
                signs_on(world, &mut taken.signer).await;
            }
        }
    }
}

#[tokio::test]
async fn test_role_ordinary_calls_keep_the_conflict_where_no_copy_shows_the_signer() {
    // The Homeserver doesn't show the other install, or can't be read: the conflict stays the
    // error, and changes nothing. The take-over goes through all the same.
    for gone in GONE {
        for shown in ["earlier copies", "no copies", "no answer"] {
            let label = format!("{gone:?}, {shown}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let (_, published, backup) = case.held();
            started_again(world, gone).await;
            match shown {
                "earlier copies" => {
                    world.homeserver.set(IDENTITY_PATH, published.unwrap());
                    world.homeserver.set(SIGNER_BACKUP_PATH, backup.unwrap());
                }
                "no copies" => {
                    remove(world, IDENTITY_PATH);
                    remove(world, SIGNER_BACKUP_PATH);
                }
                _ => {
                    let path = Some(SIGNER_BACKUP_PATH.into());
                    *world.homeserver.failing_read_path.lock().unwrap() = path;
                }
            }
            let (held, records) = (case.held(), snapshot(world, &case.store));
            let env = world.env(case.store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            for call in ["run", "policy"] {
                let refused = ordinary(&case, &mut signer, call).await.unwrap_err();
                assert!(
                    names_another_account(&refused),
                    "{label}, {call}: {refused:?}"
                );
            }
            drop(signer);
            assert_eq!(snapshot(world, &case.store), records, "{label}");
            assert_eq!(case.held(), held, "{label}");
            *world.homeserver.failing_read_path.lock().unwrap() = None;
            let mut taken = Call::TakeOver.on(world, &case.store).await.expect(&label);
            case.signs_with_kept(&mut taken).await;
        }
    }
}

#[tokio::test]
async fn test_role_stopped_take_over_of_an_account_started_again_is_finished() {
    // Stopped at each store write, and with the answer of each request lost, the take-over is
    // finished by the same call, as one install. The call an app makes by itself stays refused
    // until then.
    // Records that hold a provider loss still in progress are taken over like any other.
    for (gone, held) in [
        (Gone::Notice, None),
        (Gone::NotHosted, None),
        (Gone::Notice, Some("a provider loss")),
        (Gone::Notice, Some("a provider loss not enrolled")),
    ] {
        for key_alone in [false, true] {
            for lost in [false, true] {
                let mut stops = 0;
                for nth in 0.. {
                    let label = format!("{gone:?}, {held:?}, key {key_alone}, lost {lost}, {nth}");
                    let case = Enrolled::new().await;
                    let world = &case.world;
                    if let Some(held) = held {
                        case.stopped_in(held).await;
                    }
                    let (_, other) = started_again(world, gone).await;
                    if key_alone {
                        case.lose_backup("missing");
                    }
                    let store = FlakyStore::new(case.store.clone());
                    let asked = Arc::new(Mutex::new(0));
                    let mut env = world.env(store.clone());
                    if lost {
                        let (dispatch, asked) = (world.dispatch.clone(), asked.clone());
                        env.transport = Arc::new(MockTransport::with_handler(move |request| {
                            let answer = dispatch.handle(request);
                            let mut asked = asked.lock().unwrap();
                            *asked += 1;
                            if *asked == nth + 1 {
                                return Err(TransportError::Timeout);
                            }
                            answer
                        }));
                    } else {
                        store.fail_after(Some(nth));
                    }
                    let first = Call::TakeOver.with(world, env).await;
                    let finished = first.is_ok();
                    let whole = finished && (!lost || *asked.lock().unwrap() <= nth);
                    drop(first);
                    store.fail_after(None);
                    if !finished {
                        stops += 1;
                        let own = Call::Own(case.install).on(world, &case.store).await;
                        if let Err(error) = &own {
                            assert_eq!(*error, not_named(other), "{label}");
                        }
                        drop(own);
                    }
                    let mut taken = Call::TakeOver.on(world, &case.store).await.expect(&label);
                    let install = taken.signer.install_id();
                    let named = world.sent_docs();
                    let named = named.iter().map(|doc| doc.body().signer);
                    let ours: Vec<_> = named
                        .filter(|signer| ![case.install, other].contains(signer))
                        .collect();
                    assert!(ours.iter().all(|signer| *signer == install), "{label}");
                    case.signs_with_kept(&mut taken).await;
                    if whole {
                        break;
                    }
                }
                assert!(
                    stops > 1,
                    "{gone:?}, {held:?}, key {key_alone}, lost {lost}: {stops}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_role_account_erased_and_set_up_anew_is_taken_over_past_the_records() {
    // The account was erased with its files, and the identity set up from nothing: its version
    // is below the one these records signed, which no restore over them goes back to (Dispatch
    // wire 3.3 "Never back"). They change nothing, and the holder of the key signs on a store
    // with no records, or from these with a provider loss declared with the key alone.
    for empty_store in [true, false] {
        let case = Enrolled::new().await;
        let world = &case.world;
        Gone::NotHosted.lose(world).await;
        remove(world, IDENTITY_PATH);
        remove(world, SIGNER_BACKUP_PATH);
        let (other, _) = world.enrolled().await;
        let other_id = other.install_id();
        drop(other);
        let (held, records) = (case.held(), snapshot(world, &case.store));
        for call in [Call::Own(case.install), Call::TakeOver] {
            let refused = call.on(world, &case.store).await.unwrap_err();
            assert!(
                matches!(
                    refused,
                    SignerError::Refused(Refusal::KeyRecovery(
                        KeyRecoveryStop::ServiceBehind { .. }
                    ))
                ),
                "{call:?}: {refused:?}"
            );
        }
        assert_eq!(snapshot(world, &case.store), records);
        assert_eq!(case.held(), held);
        let mut signer = if empty_store {
            let taken = Call::TakeOver.on(world, &empty()).await.unwrap();
            taken.signer
        } else {
            let env = || world.env(case.store.clone());
            let mut signer = Signer::open(env(), world.keyring()).await.unwrap();
            let refused = signer.set_record_max_age(Some(60)).await.unwrap_err();
            assert_eq!(refused, not_named(other_id));
            drop(signer);
            let keyring = world.keyring();
            let shown = Signer::survey_provider_loss_with_key(env(), keyring, DISPATCH_ORIGIN);
            let shown = KeyRecoveryConfirmed::shown_and_confirmed(&shown.await.unwrap(), &[]);
            let declared =
                Signer::declare_provider_loss_with_key(env(), world.keyring(), shown).await;
            declared.unwrap()
        };
        assert_ne!(signer.install_id(), other_id);
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_service_that_lies_part_way_leaves_the_take_over_to_be_finished() {
    // The service says once that it holds a later account, at each request of the take-over in
    // turn, those after the restore's own commit included. The backup there still names the
    // install restored from, which isn't another install taking over: the same call finishes.
    let mut stopped = 0;
    for after in 0..12 {
        let case = Enrolled::new().await;
        let world = &case.world;
        let store = empty();
        let later = serde_json::json!({ "created": rfc3339(START_MS + 1_000) });
        let lie = (ErrorCode::Conflict, later);
        let env = env_refusing(world, store.clone(), (after, 1), lie, false);
        match Call::TakeOver.with(world, env).await {
            Ok(_) => {}
            Err(error) if names_another_account(&error) => stopped += 1,
            Err(error) => panic!("{after}: {error:?}"),
        }
        let mut taken = Call::TakeOver.on(world, &store).await.unwrap();
        assert_eq!(taken.cut_off, Vec::<[u8; 16]>::new(), "{after}");
        let install = taken.signer.install_id();
        let signers = world.sent_docs();
        let signers = signers.iter().map(|doc| doc.body().signer);
        let ours: Vec<_> = signers.filter(|id| *id != case.install).collect();
        assert!(ours.iter().all(|id| *id == install), "{after}");
        case.signs_with_kept(&mut taken).await;
    }
    assert!(stopped > 0);
}

#[tokio::test]
async fn test_role_account_started_again_ends_an_erasure_but_no_hand_over() {
    // Records that hold an erasure or a hand-over are left to its own calls. The erasure's ends
    // it once it meets the other install's account, which it never erases. The hand-over's
    // proves nothing there, so the holder of the key signs on a store with no records.
    for gone in GONE {
        for operation in [
            Operation::Erasure,
            Operation::UnansweredErasure,
            Operation::HandOver,
        ] {
            let label = format!("{gone:?}, {operation:?}");
            let pending = Pending::new(operation, false).await;
            let (world, store) = (&pending.world, &pending.store);
            let (_, other) = started_again(world, gone).await;
            let records = snapshot(world, store);
            for call in [Call::Own(pending.install), Call::TakeOver] {
                let refused = call.on(world, store).await.unwrap_err();
                assert!(matches!(refused, SignerError::Refused(_)), "{label}");
            }
            assert_eq!(snapshot(world, store), records, "{label}");
            let ended = pending.end(operation).await.expect(&label);
            let mut taken = if operation == Operation::HandOver {
                assert!(names_another_account(&ended), "{label}: {ended:?}");
                assert_eq!(snapshot(world, store), records, "{label}");
                let refused = Call::TakeOver.on(world, store).await.unwrap_err();
                assert!(
                    matches!(refused, SignerError::Refused(Refusal::HandingOver { .. })),
                    "{label}: {refused:?}"
                );
                Call::TakeOver.on(world, &empty()).await.unwrap()
            } else {
                assert_eq!(ended, not_named(other), "{label}");
                Call::TakeOver.on(world, store).await.unwrap()
            };
            signs_on(world, &mut taken.signer).await;
        }
    }
}

/// What a signer sends its service, one step for each kind of work.
const STEPS: [&str; 15] = [
    "a policy",
    "an approval",
    "a removal",
    "a removal not sent before",
    "a clean-up",
    "a renewal",
    "renewals due",
    "a full bundle",
    "an owed backup",
    "the end of a staged admission",
    "an erasure",
    "a provider loss",
    "a provider loss with a removal pending",
    "a run with everything due",
    "a hand-over",
];

impl Enrolled {
    /// The records of an install that has `step` to do.
    async fn before(&self, step: &str) -> Arc<MemoryStore> {
        let world = &self.world;
        let confirmed = UserConfirmed::shown_and_confirmed;
        let fail = |path: &str| {
            world.dispatch.fail_next(Fault::Unreachable {
                path: path.into(),
                after: 0,
            });
        };
        let env = world.env(self.store.clone());
        match step {
            "a removal not sent before" => {
                // Restored from a backup whose version removes the app, before the service got
                // either.
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                fail("/identity");
                let removed = signer.revoke(self.kept, None, confirmed()).await;
                removed.unwrap_err();
                drop(signer);
                let store = empty();
                fail("/revoke");
                self.call(true).on(world, &store).await.unwrap_err();
                return store;
            }
            "a clean-up" => {
                // The removal is done, and the app's public record couldn't be deleted yet.
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                let failing = &world.homeserver.failing_deletes;
                failing.lock().unwrap().insert(app_record_path(&self.kept));
                signer.revoke(self.kept, None, confirmed()).await.unwrap();
                failing.lock().unwrap().clear();
            }
            "renewals due" => world.clock.advance_ms(183 * 86_400_000),
            "a provider loss with a removal pending" | "a run with everything due" => {
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                fail("/revoke");
                let removed = signer.revoke(self.lost_id(), None, confirmed()).await;
                removed.unwrap_err();
                if step == "a run with everything due" {
                    world.dispatch.request_full_bundle(self.kept);
                    world.clock.advance_ms(183 * 86_400_000);
                }
            }
            "a full bundle" => world.dispatch.request_full_bundle(self.kept),
            "an owed backup" => {
                let store = empty();
                let failing = &world.homeserver.failing_path;
                *failing.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
                let _ = self.call(true).on(world, &store).await;
                *failing.lock().unwrap() = None;
                self.lose_backup("missing");
                return store;
            }
            "the end of a staged admission" => {
                Gone::Notice.lose(world).await;
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                fail("/recovery/admission");
                signer
                    .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
                    .await
                    .unwrap();
                assert!(world.dispatch.admission_staged());
            }
            _ => {}
        }
        self.store.clone()
    }

    /// `signer` does `step`.
    async fn does(&self, step: &str, signer: &mut Signer) -> Result<(), SignerError> {
        let confirmed = UserConfirmed::shown_and_confirmed;
        match step {
            "a policy" => ordinary(self, signer, "policy").await,
            "an approval" => ordinary(self, signer, "approve").await,
            "a removal" => ordinary(self, signer, "remove").await,
            "a renewal" => ordinary(self, signer, "renew").await,
            "renewals due" => signer.renew_expiring().await.map(drop),
            "a run with everything due" => ordinary(self, signer, "run").await,
            "a full bundle" => signer.serve_full_bundles().await.map(drop),
            "an erasure" => signer.close_account(confirmed()).await,
            "a hand-over" => signer
                .hand_over_to(&asks(&self.kept_keys), confirmed())
                .await
                .map(drop),
            "a provider loss" | "a provider loss with a removal pending" => signer
                .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
                .await
                .map(drop),
            _ => signer.resume().await,
        }
    }

    /// Whether `step` is done at the service, whose version was `before`.
    fn is_done(&self, step: &str, before: &IdentityDoc) -> bool {
        let service = &self.world.dispatch;
        let Some(doc) = service.identity_doc() else {
            return step == "an erasure";
        };
        match step {
            "a policy" => doc.body().record_max_age == Some(60),
            "an approval" => doc.body().apps.len() > before.body().apps.len(),
            "a removal" | "a removal not sent before" => doc.listed_cert(&self.kept).is_none(),
            "a clean-up" => {
                let record = app_record_path(&self.kept);
                self.world.homeserver.file(&record).is_none()
            }
            "a renewal" => doc.listed_cert(&self.kept) != before.listed_cert(&self.kept),
            "renewals due" => [self.kept, self.lost_id()]
                .iter()
                .all(|app| doc.listed_cert(app) != before.listed_cert(app)),
            "a full bundle" => service.app(&self.kept).full_requested.is_none(),
            "a provider loss with a removal pending" => {
                doc.generation() > before.generation() && doc.listed_cert(&self.lost_id()).is_none()
            }
            "a run with everything due" => {
                service.app(&self.kept).full_requested.is_none()
                    && doc.listed_cert(&self.lost_id()).is_none()
                    && doc.listed_cert(&self.kept) != before.listed_cert(&self.kept)
            }
            "an owed backup" => self.world.homeserver.file(SIGNER_BACKUP_PATH).is_some(),
            "the end of a staged admission" => !service.admission_staged(),
            "an erasure" => false,
            "a hand-over" => service.stored_handover() == Some(self.kept),
            _ => doc.generation() > before.generation(),
        }
    }
}

/// The backup on the Homeserver as a later version of the signer writes it.
fn later_backup(world: &World) -> Vec<u8> {
    let json = world.backup().to_backup_json().unwrap();
    let mut json: Value = serde_json::from_slice(&json).unwrap();
    json["v"] = 2.into();
    sealed_backup(world, &serde_json::to_vec(&json).unwrap(), None)
}

/// The store of an install that enrolled, and whose first version the service didn't get.
async fn first_version_not_delivered(world: &World) -> Arc<MemoryStore> {
    let store = empty();
    let env = world.env(store.clone());
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.resume().await.unwrap_err();
    store
}

#[tokio::test]
async fn test_role_first_version_not_delivered_names_the_install_that_started_the_account_again() {
    // This install enrolled and never delivered a version, and another one started the
    // account again. What that one signed on the Homeserver shows it, either copy alone.
    for gone in GONE {
        for left in ["both", "the backup", "identity.json", "none"] {
            let label = format!("{gone:?}, {left}");
            let world = World::new();
            let store = first_version_not_delivered(&world).await;
            let (_, other) = started_again(&world, gone).await;
            if matches!(left, "the backup" | "none") {
                remove(&world, IDENTITY_PATH);
            }
            if matches!(left, "identity.json" | "none") {
                remove(&world, SIGNER_BACKUP_PATH);
            }
            let records = snapshot(&world, &store);
            let env = world.env(store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            let refused = signer.resume().await.unwrap_err();
            if left == "none" {
                // Nothing the key signed shows where to take over: the user picks the service.
                assert!(names_another_account(&refused), "{label}: {refused:?}");
                drop(signer);
                assert_eq!(snapshot(&world, &store), records, "{label}");
                let refused = Call::TakeOver.on(&world, &store).await.unwrap_err();
                let no_copy = Refusal::KeyRecovery(KeyRecoveryStop::NoCopy);
                assert_eq!(refused, no_copy.into(), "{label}");
                signs_on(&world, &mut declared_with_key(&world, &store).await).await;
                continue;
            }
            assert_eq!(refused, not_named(other), "{label}");
            let status = SignerStatus::ManagedBy { install: other };
            assert_eq!(signer.status(), status, "{label}");
            drop(signer);
            let mut taken = Call::TakeOver.on(&world, &store).await.expect(&label);
            signs_on(&world, &mut taken.signer).await;
        }
    }
}

#[tokio::test]
async fn test_role_first_version_not_delivered_is_behind_the_one_its_own_install_signed() {
    // Records put back from before their install's first delivery, which that install started
    // the lost account again after: its own later version on the Homeserver shows them behind.
    for left in ["the backup", "identity.json"] {
        let world = World::new();
        let store = first_version_not_delivered(&world).await;
        let copy = copy_of(&world, &store);
        let env = world.env(store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let install = signer.install_id();
        signer.resume().await.unwrap();
        Gone::Notice.lose(&world).await;
        signer
            .declare_provider_loss(DISPATCH_ORIGIN, UserConfirmed::shown_and_confirmed())
            .await
            .unwrap();
        drop(signer);
        let other = if left == "the backup" {
            IDENTITY_PATH
        } else {
            SIGNER_BACKUP_PATH
        };
        remove(&world, other);

        let env = world.env(copy.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let refused = signer.resume().await.unwrap_err();
        assert!(
            matches!(refused, SignerError::Refused(Refusal::RecordsBehind { .. })),
            "{left}: {refused:?}"
        );
        drop(signer);
        let mut restored = Call::Own(install).on(&world, &copy).await.expect(left);
        signs_on(&world, &mut restored.signer).await;
    }
}

/// The requests that name an account from the first creation conflict on: those it answered,
/// and any sent past it.
#[derive(Default)]
struct Met {
    refused: Vec<String>,
    past: Vec<String>,
}

/// The env of `store` where the service answers `times` requests that name an account, after
/// the first `after`, with the creation of another one, and `then` runs right before each such
/// answer.
fn env_conflicting(
    world: &World,
    store: &Arc<MemoryStore>,
    times: (usize, usize),
    then: impl Fn() + Send + Sync + 'static,
) -> (SignerEnv, Arc<Mutex<Met>>) {
    let later = rfc3339(world.dispatch.created() + 5_000);
    let conflict = serde_json::json!({ "created": later });
    let met = Arc::new(Mutex::new(Met::default()));
    let seen = met.clone();
    let env = env_refusing_seen(
        world,
        store.clone(),
        times,
        (ErrorCode::Conflict, conflict),
        false,
        move |method, path, refused| {
            let request = format!("{method} {}", path.rsplit('/').next().unwrap());
            let mut seen = seen.lock().unwrap();
            if refused {
                seen.refused.push(request);
                then();
            } else {
                seen.past.push(request);
            }
        },
    );
    (env, met)
}

/// A version of `signer` far above `doc`, in the generation after it, as the Homeserver shows
/// it.
fn version_ahead(world: &World, doc: &IdentityDoc, signer: [u8; 16]) -> Vec<u8> {
    let mut body = doc.body().clone();
    body.version += 10;
    body.recovery_from = Some(body.generation);
    body.generation += 1;
    body.signer = signer;
    let doc = IdentityDoc::sign(&world.key, body).unwrap();
    serde_json::to_vec(doc.signed()).unwrap()
}

/// What the Homeserver shows once the service says that it holds another account: nothing
/// new, a version of another install or a later one of this install's own, or the backup of a
/// later version of the signer.
const CONFLICTS: [&str; 4] = [
    "nothing new",
    "another install",
    "records behind",
    "a later signer",
];

#[tokio::test]
async fn test_role_conflict_at_any_request_drops_nothing() {
    // At each request of each kind of work in turn, the service says that it holds another
    // account. No step takes that as a refusal of what it sent: it is the error, no alert says
    // that something was refused or is owed, and the work goes on once the service answers for
    // the account again. Where the Homeserver shows by then what stops this install, the call
    // says that instead. It ends the call: nothing more is sent.
    let mut requests = std::collections::BTreeSet::new();
    for step in STEPS {
        for shown in CONFLICTS {
            // Only a hand-over's own checks end it, whatever the Homeserver shows.
            if shown != "nothing new" && step == "a hand-over" {
                continue;
            }
            let mut stops = 0;
            for after in 0.. {
                let label = format!("{step}, after {after}, {shown}");
                let case = Enrolled::new().await;
                let world = &case.world;
                let later =
                    (shown == "a later signer").then(|| (SIGNER_BACKUP_PATH, later_backup(world)));
                let store = case.before(step).await;
                let before = world.dispatch.identity_doc().unwrap();
                let env = world.env(store.clone());
                let signer = Signer::open(env, world.keyring()).await.unwrap();
                let install = signer.install_id();
                drop(signer);
                let copy = match shown {
                    "another install" => {
                        Some((IDENTITY_PATH, version_ahead(world, &before, OTHER)))
                    }
                    "records behind" => {
                        Some((IDENTITY_PATH, version_ahead(world, &before, install)))
                    }
                    _ => later,
                };
                let replaced = Arc::new(Mutex::new(None));
                let (homeserver, kept) = (world.homeserver.clone(), replaced.clone());
                let (env, met) = env_conflicting(world, &store, (after, 1), move || {
                    if let Some((path, bytes)) = &copy {
                        kept.lock()
                            .unwrap()
                            .get_or_insert((*path, homeserver.file(path)));
                        homeserver.set(path, bytes.clone());
                    }
                });
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                let alerts = signer.alerts().to_vec();
                let answered = case.does(step, &mut signer).await;
                let met = std::mem::take(&mut *met.lock().unwrap());
                if met.refused.is_empty() {
                    answered.expect(&label);
                    assert!(case.is_done(step, &before), "{label}");
                    break;
                }
                stops += 1;
                requests.extend(met.refused);
                assert_eq!(met.past, Vec::<String>::new(), "{label}");
                let version = before.version() + 10;
                match answered {
                    // Met only once the work was done.
                    Ok(()) => {
                        assert!(case.is_done(step, &before), "{label}");
                        assert_ne!(shown, "another install", "{label}");
                    }
                    Err(error) => match shown {
                        "another install" => assert_eq!(error, not_named(OTHER), "{label}"),
                        "records behind" => {
                            assert_eq!(error, Refusal::RecordsBehind { version }.into(), "{label}");
                        }
                        "a later signer" => {
                            assert_eq!(error, Refusal::WrittenByLaterVersion.into(), "{label}");
                        }
                        _ => assert!(names_another_account(&error), "{label}: {error:?}"),
                    },
                }
                let stopped = match shown {
                    "another install" => Some(SignerStatus::ManagedBy { install: OTHER }),
                    // An erasure is kept once it is under way, and says so first.
                    "records behind" if step == "an erasure" && after > 0 => {
                        Some(SignerStatus::Erasing)
                    }
                    "records behind" => Some(SignerStatus::RecordsBehind { version }),
                    _ => None,
                };
                if let Some(status) = stopped {
                    assert_eq!(signer.status(), status, "{label}");
                    continue;
                }
                // A removal the user asked for is told as pending until it is done. It asks for
                // the end of the app's grant once done, as an erasure does for every app.
                let own = |alert: &Alert| match alert {
                    Alert::RevocationPending { .. } => step == "a removal",
                    Alert::GrantRevocationOwed { .. } => {
                        step == "an erasure"
                            || step.contains("a removal")
                            || step.starts_with("a run")
                    }
                    _ => false,
                };
                let new: Vec<_> = signer
                    .alerts()
                    .iter()
                    .filter(|alert| !alerts.contains(alert) && !own(alert))
                    .collect();
                assert!(new.is_empty(), "{label}: {new:?}");
                drop(signer);

                match replaced.lock().unwrap().take() {
                    Some((path, Some(bytes))) => world.homeserver.set(path, bytes),
                    Some((path, None)) => remove(world, path),
                    None => {}
                }
                let env = world.env(store);
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                signer.resume().await.expect(&label);
                if !case.is_done(step, &before) {
                    case.does(step, &mut signer).await.expect(&label);
                }
                assert!(case.is_done(step, &before), "{label}");
            }
            assert!(stops > 0, "{step}, {shown}");
        }
    }
    let requests: Vec<&str> = requests.iter().map(String::as_str).collect();
    let every = [
        "GET apps",
        "POST admission",
        "POST enroll",
        "POST erase",
        "POST ops",
        "POST revoke",
        "PUT handover",
        "PUT identity",
    ];
    assert_eq!(requests, every);
}

#[tokio::test]
async fn test_run_due_returns_a_conflict_met_by_a_revocation_past_a_failure() {
    // A renewal left over can't be sent, so a run only sends the revocation that is pending
    // too. That one meets the conflict first: it is the run's error, and the failure isn't.
    for elsewhere in [false, true] {
        for after in 0.. {
            let label = format!("after {after}, elsewhere {elsewhere}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let fail = |path: &str| {
                world.dispatch.fail_next(Fault::Unreachable {
                    path: path.into(),
                    after: 0,
                });
            };
            let env = world.env(case.store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            fail("/ops");
            ordinary(&case, &mut signer, "renew").await.unwrap_err();
            fail("/ops");
            fail("/revoke");
            let confirmed = UserConfirmed::shown_and_confirmed();
            let removed = signer.revoke(case.lost_id(), None, confirmed).await;
            removed.unwrap_err();
            drop(signer);

            let theirs = version_ahead(world, &world.dispatch.identity_doc().unwrap(), OTHER);
            let homeserver = world.homeserver.clone();
            let (env, met) = env_conflicting(world, &case.store, (after, 1), move || {
                if elsewhere {
                    homeserver.set(IDENTITY_PATH, theirs.clone());
                }
            });
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            fail("/ops");
            let refused = signer.run_due().await.unwrap_err();
            let met = met.lock().unwrap();
            if met.refused.is_empty() {
                assert!(!names_another_account(&refused), "{label}: {refused:?}");
                assert!(after > 1, "{label}");
                break;
            }
            assert_eq!(met.past, Vec::<String>::new(), "{label}");
            if elsewhere {
                assert_eq!(refused, not_named(OTHER), "{label}");
            } else {
                assert!(names_another_account(&refused), "{label}: {refused:?}");
            }
        }
    }
}

#[tokio::test]
async fn test_run_due_ends_at_a_conflict_that_raises_the_alarm() {
    // This install took a hand-over back, and the Homeserver then shows a version of another
    // install in the same generation, which is an alarm. A run that finds it after a conflict
    // ends there, with a revocation and a full bundle still to send.
    let case = Enrolled::new().await;
    let world = &case.world;
    let confirmed = UserConfirmed::shown_and_confirmed;
    let env = world.env(case.store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    signer
        .hand_over_to(&asks(&case.kept_keys), confirmed())
        .await
        .unwrap();
    signer.abort_hand_over(confirmed()).await.unwrap();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let removed = signer.revoke(case.lost_id(), None, confirmed()).await;
    removed.unwrap_err();
    world.dispatch.request_full_bundle(case.kept);
    drop(signer);

    let mut body = world.dispatch.identity_doc().unwrap().body().clone();
    body.version += 1;
    body.signer = OTHER;
    let theirs = IdentityDoc::sign(&world.key, body).unwrap();
    let theirs = serde_json::to_vec(theirs.signed()).unwrap();
    let homeserver = world.homeserver.clone();
    let (env, met) = env_conflicting(world, &case.store, (0, 1), move || {
        homeserver.set(IDENTITY_PATH, theirs.clone());
    });
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let refused = signer.run_due().await.unwrap_err();
    assert!(matches!(refused, SignerError::Alarm(_)), "{refused:?}");
    let met = met.lock().unwrap();
    assert_eq!(met.refused.len(), 1);
    assert_eq!(met.past, Vec::<String>::new());
}

/// How far a take-over from another signer got before it stopped.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reached {
    /// The hand-over is saved, and nothing is signed.
    Saved,
    /// The first delivery is signed, and never reached the service.
    Signed,
    /// The service refused the first delivery for good.
    Refused,
    /// The service took the first delivery, and its answer was lost.
    Taken,
}

/// A take-over whose store doesn't show that it won, on a device where the user now holds the
/// identity key.
struct Stopped {
    world: World,
    /// The signer that handed the identity over, and the version it handed over.
    old: Signer,
    handed: IdentityDoc,
    store: Arc<MemoryStore>,
    /// The take-over's own signer ID.
    install: [u8; 16],
    app_id: [u8; 16],
}

impl Stopped {
    async fn at(reached: Reached) -> Self {
        let world = World::new();
        let (mut old, _) = world.enrolled().await;
        let (app, cert) = joined(&world, &mut old, 3).await;
        let confirmed = UserConfirmed::shown_and_confirmed();
        old.hand_over_to(&asks(&app.keys), confirmed).await.unwrap();
        let handed = old.identity_doc().unwrap().unwrap();
        let unreachable = |path: &str| Fault::Unreachable {
            path: path.into(),
            after: 0,
        };
        world.dispatch.fail_next(match reached {
            Reached::Saved => unreachable("/apps"),
            Reached::Signed => unreachable("/identity"),
            Reached::Refused => Fault::Error {
                path: "/identity".into(),
                code: ErrorCode::BadRequest,
                current: Value::Null,
            },
            Reached::Taken => Fault::LoseAnswer {
                path: "/identity".into(),
            },
        });
        let app = ReceivingApp {
            cert,
            origin: DISPATCH_ORIGIN.into(),
            service_key: world.dispatch.service_key(),
            keys: app.keys,
        };
        let (store, vault) = (empty(), Arc::new(Vault(Mutex::new(None))));
        let env = world.env(store.clone());
        let stopped = Signer::receive_hand_over(env, &app, one_time_vault(), vault).await;
        stopped.map(drop).unwrap_err();
        let opened = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let alert = (reached == Reached::Refused).then_some(Alert::TakeOverRefused);
        assert_eq!(opened.alerts(), alert.as_slice(), "{reached:?}");
        Self {
            install: opened.install_id(),
            app_id: app.cert.app_id(),
            world,
            old,
            handed,
            store,
        }
    }

    /// The take-over's own call, with `one_time` and an identity vault that is still empty.
    async fn resume(&self, one_time: Arc<OneTimeVault>) -> Result<Signer, SignerError> {
        let env = self.world.env(self.store.clone());
        let vault = Arc::new(Vault(Mutex::new(None)));
        Signer::resume_take_over(env, self.world.key.public(), one_time, vault).await
    }

    /// `call` signs here above every version the take-over could have signed, and keeps the app.
    async fn signs_with(&self, call: Call, label: &str) -> RestoredSigner {
        let mut restored = call
            .on(&self.world, &self.store)
            .await
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}");
        let doc = restored.signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&self.app_id).is_some(), "{label}");
        signs_on(&self.world, &mut restored.signer).await;
        self.world.assert_no_version_sent_twice();
        restored
    }
}

#[tokio::test]
async fn test_role_signs_over_a_take_over_that_lost_its_one_time_key() {
    // Nothing opens its hand-over any more, but whoever holds the identity key signs from the
    // same store: when the user starts it, and by itself where its own install is named. The
    // version the take-over signed, which both of its records show, stays spent, whether or not
    // the service has it, and its alerts go with it.
    for reached in [
        Reached::Saved,
        Reached::Signed,
        Reached::Refused,
        Reached::Taken,
    ] {
        for (own, backup) in [(false, true), (false, false), (true, true), (true, false)] {
            let label = format!("{reached:?}, own {own}, backup {backup}");
            let case = Stopped::at(reached).await;
            if !backup {
                remove(&case.world, SIGNER_BACKUP_PATH);
            }
            let gone = case.resume(Arc::new(OneTimeVault::default())).await;
            let missing = SignerError::HandoverKey(KeyError::Missing);
            assert_eq!(gone.unwrap_err(), missing, "{label}");

            if own {
                let call = Call::Own(case.install);
                if reached == Reached::Taken {
                    case.signs_with(call, &label).await;
                    continue;
                }
                let records = snapshot(&case.world, &case.store);
                let error = call.on(&case.world, &case.store).await.unwrap_err();
                assert_eq!(error, not_named(case.old.install_id()), "{label}");
                assert_eq!(snapshot(&case.world, &case.store), records, "{label}");
            }
            let restored = case.signs_with(Call::TakeOver, &label).await;
            assert!(!restored.records_replaced, "{label}");
            let missing = (!backup).then_some(Alert::BackupMissing);
            assert_eq!(restored.signer.alerts(), missing.as_slice(), "{label}");
            let signed = u64::from(reached != Reached::Saved);
            let first = case.world.sent_docs().into_iter().rev().nth(1).unwrap();
            assert_eq!(
                first.version(),
                case.handed.version() + signed + 1,
                "{label}"
            );
        }
    }
}

#[tokio::test]
async fn test_role_leaves_a_take_over_that_can_go_on_until_it_signs() {
    // A call that doesn't get to sign changes nothing of the take-over, whose one-time key is
    // still there: with another install named, a failure, or a recovery with the key alone
    // that the service refuses.
    for reached in [Reached::Saved, Reached::Signed, Reached::Taken] {
        let case = Stopped::at(reached).await;
        let (world, store) = (&case.world, &case.store);
        let records = snapshot(world, store);
        if reached != Reached::Taken {
            let error = Call::Own(case.install).on(world, store).await.unwrap_err();
            assert_eq!(error, not_named(case.old.install_id()), "{reached:?}");
            assert_eq!(snapshot(world, store), records, "{reached:?}");
        }
        *world.homeserver.down.lock().unwrap() = true;
        let failed = Call::TakeOver.on(world, store).await.unwrap_err();
        assert!(matches!(failed, SignerError::Homeserver(_)), "{failed:?}");
        *world.homeserver.down.lock().unwrap() = false;
        assert_eq!(snapshot(world, store), records, "{reached:?}");

        let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        remove(world, SIGNER_BACKUP_PATH);
        world.dispatch.fail_next(Fault::Error {
            path: "/enroll".into(),
            code: ErrorCode::BadRequest,
            current: Value::Null,
        });
        let refused = Call::TakeOver.on(world, store).await.unwrap_err();
        let not_serving = Refusal::KeyRecovery(KeyRecoveryStop::NotServing);
        assert_eq!(refused, SignerError::Refused(not_serving), "{reached:?}");
        assert_eq!(snapshot(world, store), records, "{reached:?}");
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);

        let one_time = one_time_vault();
        let mut signer = case.resume(one_time.clone()).await.unwrap();
        assert!(one_time.is_empty(), "{reached:?}");
        assert_eq!(signer.install_id(), case.install, "{reached:?}");
        signs_on(world, &mut signer).await;
        world.assert_no_version_sent_twice();
    }
}

#[tokio::test]
async fn test_role_signs_over_a_take_over_whose_records_do_not_read() {
    // Its own call can't go on with them, whatever became of its one-time key. The version it
    // signed stays spent by the one record that still shows it: the delivery, or the state.
    for damaged in ["state", "delivery"] {
        let case = Stopped::at(Reached::Signed).await;
        let (world, store) = (&case.world, &case.store);
        let records = snapshot(world, store);
        let records = if damaged == "state" {
            unreadable_state(&records)
        } else {
            change(&records, b"flow", |flow| {
                break_signature(flow.pointer_mut("/TakingOver/delivery/doc").unwrap())
            })
        };
        replace(world, store, &records);
        case.resume(one_time_vault()).await.unwrap_err();
        assert_eq!(snapshot(world, store), records, "{damaged}");
        let restored = case.signs_with(Call::TakeOver, damaged).await;
        assert!(restored.records_replaced, "{damaged}");
        let first = world.sent_docs().into_iter().rev().nth(1).unwrap();
        assert_eq!(first.version(), case.handed.version() + 2, "{damaged}");
    }
}

#[tokio::test]
async fn test_role_signs_over_a_take_over_that_ended() {
    // An abort got ahead of the take-over, before its first delivery was signed or after, and
    // the one-time key couldn't be deleted. Its records say that it ended, and only wait to be
    // deleted: whoever holds the identity key signs over them as over any that hasn't won.
    for reached in [Reached::Saved, Reached::Signed] {
        let mut case = Stopped::at(reached).await;
        let confirmed = UserConfirmed::shown_and_confirmed();
        case.old.abort_hand_over(confirmed).await.unwrap();
        let aborted = case.old.identity_doc().unwrap().unwrap();
        let one_time = one_time_vault();
        *one_time.failing_deletes.lock().unwrap() = true;
        let locked = case.resume(one_time).await.unwrap_err();
        assert!(matches!(locked, SignerError::HandoverKey(_)), "{locked:?}");

        let label = format!("{reached:?}");
        let records = snapshot(&case.world, &case.store);
        let own = Call::Own(case.install).on(&case.world, &case.store).await;
        assert_eq!(
            own.unwrap_err(),
            not_named(case.old.install_id()),
            "{label}"
        );
        assert_eq!(snapshot(&case.world, &case.store), records, "{label}");
        let restored = case.signs_with(Call::TakeOver, &label).await;
        assert!(!restored.records_replaced, "{label}");
        assert_eq!(restored.signer.alerts(), [], "{label}");
        let first = case.world.sent_docs().into_iter().rev().nth(1).unwrap();
        assert_eq!(first.version(), aborted.version() + 1, "{label}");
    }
}

#[tokio::test]
async fn test_role_past_a_key_recovery_in_records_that_no_longer_read() {
    // A recovery with the key alone stopped at its enrollment, and then this device's records
    // no longer read. Nothing else can go on with that enrollment, so the same calls replace it.
    for own in [true, false] {
        let case = Enrolled::new().await;
        let (world, store) = (&case.world, empty());
        case.lose_backup("missing");
        world.dispatch.fail_next(Fault::LoseAnswer {
            path: "/enroll".into(),
        });
        let stopped = case.call(own).on(world, &store).await.unwrap_err();
        assert!(matches!(stopped, SignerError::Dispatch(_)), "own: {own}");
        let records = unreadable_state(&snapshot(world, &store));
        replace(world, &store, &records);

        let mut restored = case.call(own).on(world, &store).await.unwrap();
        assert!(restored.records_replaced, "own: {own}");
        assert_eq!(restored.cut_off, [case.lost_id()], "own: {own}");
        case.signs_with_kept(&mut restored).await;
    }
}

/// The next request at `path` gets no answer, and isn't applied.
fn cut_off(world: &World, path: &str) {
    world.dispatch.fail_next(Fault::Unanswered {
        path: path.into(),
        after: 0,
    });
}

/// The Homeserver shows `doc`.
fn publish(world: &World, doc: &IdentityDoc) {
    let bytes = serde_json::to_vec(doc.signed()).unwrap();
    world.homeserver.set(IDENTITY_PATH, bytes);
}

/// The Dispatch and the Homeserver hold `doc`, an earlier version, again.
fn went_back_to(world: &World, doc: &IdentityDoc) {
    publish(world, doc);
    world.dispatch.set_back_to(doc);
}

#[tokio::test]
async fn test_role_keeps_an_app_removed_that_only_a_cut_off_enrollment_shows() {
    // This device removed an app, and was cut off in a provider loss, whose enrollment names
    // that app revoked. Then its records no longer read, and every other copy is from before the
    // removal.
    for backup in ["missing", "current"] {
        let case = Enrolled::new().await;
        let (world, store) = (&case.world, &case.store);
        let before = world.dispatch.identity_doc().unwrap();
        let earlier = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        let confirmed = UserConfirmed::shown_and_confirmed;
        let env = world.env(store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        signer.revoke(case.kept, None, confirmed()).await.unwrap();
        cut_off(world, "/enroll");
        let started = signer.declare_provider_loss(DISPATCH_ORIGIN, confirmed());
        started.await.unwrap_err();
        drop(signer);
        let records = unreadable_state(&snapshot(world, store));
        replace(world, store, &records);
        went_back_to(world, &before);
        world.dispatch.forget_removal(case.kept);
        match backup {
            "missing" => case.lose_backup(backup),
            _ => world.homeserver.set(SIGNER_BACKUP_PATH, earlier),
        }

        let mut restored = Call::TakeOver.on(world, store).await.expect(backup);
        assert!(restored.records_replaced, "{backup}");
        // A restore from the backup leaves its revocation and removal to the next run.
        restored.signer.complete_removals().await.unwrap();
        let revoked = world.dispatch.app(&case.kept).revoked_at;
        assert!(revoked.is_some(), "{backup}");
        let doc = restored.signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&case.kept).is_none(), "{backup}");
        assert!(doc.data_epoch() > before.data_epoch(), "{backup}");
        signs_on(world, &mut restored.signer).await;
    }
}

#[tokio::test]
async fn test_role_each_call_answers_with_the_alarm_while_a_restored_version_waits() {
    // The version in the backup never reached the Dispatch, which now refuses it for good. The
    // restore holds it as its newest, so the Dispatch looks behind it: every call says so.
    for code in [ErrorCode::BadRequest, ErrorCode::TooLarge] {
        let case = Enrolled::new().await;
        let (world, store) = (&case.world, empty());
        let before = world.dispatch.identity_doc().unwrap();
        case.signs_ahead().await;
        went_back_to(world, &before);
        world.dispatch.fail_next(Fault::Error {
            path: "/identity".into(),
            code,
            current: Value::Null,
        });
        let refused = Call::TakeOver.on(world, &store).await.unwrap_err();
        assert!(matches!(refused, SignerError::Dispatch(_)), "{refused:?}");
        for call in [Call::TakeOver, Call::Own(case.install), Call::TakeOver] {
            let refused = call.on(world, &store).await.unwrap_err();
            assert!(matches!(refused, SignerError::Alarm(_)), "{refused:?}");
        }
        let mut signer = declared_with_key(world, &store).await;
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_past_a_provider_loss_whose_account_came_back() {
    // The Dispatch's operator started it empty, and this install's start there was cut off at
    // its enrollment. Then the operator had the old database back: the account is served as it
    // was, which that enrollment can't be answered for any more.
    for own in [true, false] {
        let case = Enrolled::new().await;
        let world = &case.world;
        world.clock.advance_ms(1_000);
        let started_empty = ScriptedDispatch::unenrolled_at_in_store(
            &world.key,
            SERVICE_SECRET,
            Arc::clone(&world.clock),
            DISPATCH_ORIGIN,
            [0xe1; 16],
        );
        started_empty.fail_next(Fault::Unanswered {
            path: "/enroll".into(),
            after: 0,
        });
        let mut env = world.env(case.store.clone());
        env.transport = started_empty.transport();
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let confirmed = UserConfirmed::shown_and_confirmed();
        let started = signer.declare_provider_loss(DISPATCH_ORIGIN, confirmed);
        started.await.unwrap_err();
        drop(signer);
        world.clock.advance_ms(1_000);

        let mut restored = case.call(own).on(world, &case.store).await.unwrap();
        assert_eq!(restored.signer.status(), SignerStatus::Signing, "{own}");
        assert_eq!(restored.cut_off, [] as [[u8; 16]; 0], "{own}");
        case.signs_with_kept(&mut restored).await;
    }
}

/// What the user does to an app in a version that only some copies show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// The app is removed.
    App,
    /// A scope, which rotates.
    Scope,
    /// The certificate's time, at the same data epoch.
    Time,
}

const TAKEN: [Taken; 3] = [Taken::App, Taken::Scope, Taken::Time];

impl Enrolled {
    /// This install takes `what` from the app it kept, in one version, as far as `signer` gets.
    async fn takes(&self, signer: &mut Signer, what: Taken) -> Result<(), SignerError> {
        let (scopes, expires_at) = match what {
            Taken::App => {
                let confirmed = UserConfirmed::shown_and_confirmed();
                return signer.revoke(self.kept, None, confirmed).await.map(drop);
            }
            Taken::Scope => (Some(vec!["notes".into()]), None),
            Taken::Time => (None, Some(START_MS + 86_400_000)),
        };
        let change = CertChange { scopes, expires_at };
        signer.renew(self.kept, change).await.map(drop)
    }
}

/// `signer` signs above every copy of `before`, at a data epoch above each of theirs, the kept
/// app removed and revoked, and every copy is its version. The owner approves an app again.
async fn assert_taken_for_good(
    case: &Enrolled,
    signer: &mut Signer,
    before: &[&IdentityDoc],
    label: &str,
) {
    let world = &case.world;
    signer.complete_removals().await.expect(label);
    assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&case.kept).is_none(), "{label}");
    assert!(doc.lists_removed(&case.kept), "{label}");
    assert!(
        world.dispatch.app(&case.kept).revoked_at.is_some(),
        "{label}"
    );
    for copy in before {
        assert!(doc.version() > copy.version(), "{label}");
        assert!(doc.data_epoch() > copy.data_epoch(), "{label}");
    }
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.hash(), doc.hash(), "{label}");
    assert_eq!(world.published().unwrap().hash(), doc.hash(), "{label}");
    assert_eq!(world.backup().identity_doc().hash(), doc.hash(), "{label}");
    signs_on(world, signer).await;
    joined(world, signer, 7).await;
}

#[tokio::test]
async fn test_role_gives_no_right_back_that_a_losing_backup_took() {
    // This install took an app's rights in a version that only its backup got: another
    // install's version won the number, and lists the app as it was. No alarm is held.
    for taken in TAKEN {
        for from in ["new", "the one that lost"] {
            for lost in [false, true] {
                let label = format!("{taken:?}, {from}, declares a loss: {lost}");
                let case = Enrolled::new().await;
                let world = &case.world;
                let base = world.dispatch.identity_doc().unwrap();
                world.clock.advance_ms(3_600_000);
                let env = world.env(case.store.clone());
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                cut_off(world, "/identity");
                case.takes(&mut signer, taken).await.unwrap_err();
                drop(signer);
                let losing = world.backup().identity_doc().clone();
                let won = world.other_install_version(&base, OTHER);
                assert_eq!(losing.version(), won.version(), "{label}");
                assert_ne!(losing.listed_cert(&case.kept), won.listed_cert(&case.kept));
                world.dispatch.deliver_identity(&won).unwrap();
                world.dispatch.forget_removal(case.kept);

                let store = if from == "new" {
                    empty()
                } else {
                    case.store.clone()
                };
                let mut signer = if lost {
                    let survey = Signer::survey_provider_loss_with_key(
                        world.env(store.clone()),
                        world.keyring(),
                        DISPATCH_ORIGIN,
                    );
                    let survey = survey.await.unwrap();
                    let shown = (case.kept, AppFate::CertificateNotFound);
                    assert_eq!(survey.apps.contains(&shown), taken != Taken::App, "{label}");
                    declared_with_key(world, &store).await
                } else {
                    let restored = Call::TakeOver.on(world, &store).await;
                    restored.expect(&label).signer
                };
                assert_taken_for_good(&case, &mut signer, &[&losing, &won], &label).await;
            }
        }
    }
}

#[tokio::test]
async fn test_role_a_loss_gives_no_right_back_that_the_homeservers_copy_took() {
    // The Homeserver shows another body of the Dispatch's version, which took an app's rights,
    // and no copy of the certificate it names is left.
    for taken in TAKEN {
        for from in ["new", "the one that lost"] {
            let label = format!("{taken:?}, {from}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let before = world.dispatch.identity_doc().unwrap();
            let own = copy_of(world, &case.store);
            world.clock.advance_ms(3_600_000);
            let env = world.env(case.store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            case.takes(&mut signer, taken).await.unwrap();
            drop(signer);
            let mut body = world.dispatch.identity_doc().unwrap().body().clone();
            body.version = before.version();
            body.signer = OTHER;
            let other = IdentityDoc::sign(&world.key, body).unwrap();
            went_back_to(world, &before);
            world.dispatch.forget_removal(case.kept);
            publish(world, &other);
            case.lose_backup("missing");

            let store = if from == "new" { empty() } else { own };
            let mut signer = declared_with_key(world, &store).await;
            assert_taken_for_good(&case, &mut signer, &[&before, &other], &label).await;
        }
    }
}

#[tokio::test]
async fn test_role_keeps_an_app_renewed_since_an_old_backup() {
    // The backup is from before an app's renewal, so its certificate is older than the one the
    // Dispatch's copy names: there is nothing to doubt.
    for lost in [false, true] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let earlier = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world.clock.advance_ms(3_600_000);
        let env = world.env(case.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let renewed = signer.renew(case.kept, CertChange::default()).await;
        let listed = renewed.unwrap().listed_cert(&case.kept);
        drop(signer);
        world.homeserver.set(SIGNER_BACKUP_PATH, earlier);

        let store = empty();
        let mut signer = if lost {
            declared_with_key(world, &store).await
        } else {
            let restored = Call::TakeOver.on(world, &store).await.unwrap();
            restored.signer
        };
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.listed_cert(&case.kept), listed, "lost: {lost}");
        assert!(world.dispatch.app(&case.kept).revoked_at.is_none());
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_doubts_a_certificate_replaced_within_the_clock_tolerance() {
    // A version that only the backup got shortened an app's time, and the one in force renewed
    // the app later. Clocks differ, so within the tolerance nothing tells which certificate is
    // the newer one. Past it, the backup's is surely older.
    for (later, stays) in [(CLOCK_TOLERANCE_MS, false), (CLOCK_TOLERANCE_MS + 1, true)] {
        let label = format!("{later} ms later");
        let case = Enrolled::new().await;
        let world = &case.world;
        let own = copy_of(world, &case.store);
        let before = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world.clock.advance_ms(3_600_000);
        let env = world.env(case.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        cut_off(world, "/identity");
        case.takes(&mut signer, Taken::Time).await.unwrap_err();
        drop(signer);
        let losing = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world.homeserver.set(SIGNER_BACKUP_PATH, before);
        world.clock.advance_ms(later);
        let mut signer = Signer::open(world.env(own), world.keyring()).await.unwrap();
        let renewed = signer.renew(case.kept, CertChange::default()).await;
        let won = renewed.expect(&label);
        drop(signer);
        world.homeserver.set(SIGNER_BACKUP_PATH, losing);

        let restored = Call::TakeOver.on(world, &empty()).await;
        let mut signer = restored.expect(&label).signer;
        if stays {
            let doc = signer.identity_doc().unwrap().unwrap();
            let listed = won.listed_cert(&case.kept);
            assert_eq!(doc.listed_cert(&case.kept), listed, "{label}");
            signs_on(world, &mut signer).await;
        } else {
            assert_taken_for_good(&case, &mut signer, &[&won], &label).await;
        }
    }
}

/// Where the start of a provider loss is cut off: at one of its four sends.
const SENDS: [&str; 4] = [
    "the enrollment",
    "the version",
    "the backup",
    "the published copy",
];

/// The next send `at` of a start at `dispatch` fails, once for a request, or until
/// `failing_path` is cleared for a file.
fn cut_at(world: &World, dispatch: &ScriptedDispatch, at: &str) {
    let path = match at {
        "the enrollment" => "/enroll",
        "the version" => "/identity",
        file => {
            let path = if file == "the backup" {
                SIGNER_BACKUP_PATH
            } else {
                IDENTITY_PATH
            };
            *world.homeserver.failing_path.lock().unwrap() = Some(path.into());
            return;
        }
    };
    dispatch.fail_next(Fault::Unanswered {
        path: path.into(),
        after: 0,
    });
}

/// The Dispatch at the same origin, started empty by its operator.
fn started_empty(world: &World, store_id: u8) -> Arc<ScriptedDispatch> {
    world.clock.advance_ms(1_000);
    ScriptedDispatch::unenrolled_at_in_store(
        &world.key,
        SERVICE_SECRET,
        Arc::clone(&world.clock),
        DISPATCH_ORIGIN,
        [store_id; 16],
    )
}

/// The install of `store` declares the loss at `dispatch` with the key, under a survey of its
/// own.
async fn declares_at(
    world: &World,
    store: &Arc<MemoryStore>,
    dispatch: &Arc<ScriptedDispatch>,
) -> Result<Signer, SignerError> {
    let env = || {
        let mut env = world.env(store.clone());
        // What is sent to the world's own Dispatch stays listed there.
        if !Arc::ptr_eq(dispatch, &world.dispatch) {
            env.transport = dispatch.transport();
        }
        env
    };
    let survey = Signer::survey_provider_loss_with_key(env(), world.keyring(), DISPATCH_ORIGIN);
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey.await?, &[]);
    Signer::declare_provider_loss_with_key(env(), world.keyring(), shown).await
}

/// An operator started the Dispatch empty, an install that signed before, or a new one, was cut
/// off `at` one send of its start there, `twice` at two such Dispatches, and then the operator
/// had the account from before back, as it was or a version `older`. Returns the store of the
/// install that started.
async fn account_came_back(
    case: &Enrolled,
    at: &str,
    signed_before: bool,
    twice: bool,
    older: bool,
) -> Arc<MemoryStore> {
    let world = &case.world;
    let before = world.dispatch.identity_doc().unwrap();
    if older {
        case.signs_ahead().await;
    }
    let store = if signed_before {
        case.store.clone()
    } else {
        empty()
    };
    for start in 0..=u8::from(twice) {
        let dispatch = started_empty(world, 0xe1 + start);
        cut_at(world, &dispatch, at);
        // A start whose own version was taken may answer with the signer, its files owed.
        let _ = declares_at(world, &store, &dispatch).await;
        *world.homeserver.failing_path.lock().unwrap() = None;
    }
    if older {
        world.dispatch.set_back_to(&before);
    }
    world.clock.advance_ms(1_000);
    store
}

#[tokio::test]
async fn test_role_a_loss_ends_a_start_whose_account_came_back() {
    // Whichever install declares the loss once the account from before is back, it signs there,
    // over the start's backup too, whose account the service created later. So does the next.
    for at in SENDS {
        for signed_before in [true, false] {
            for twice in [false, true] {
                for older in [false, true] {
                    for first in ["the one that started", "the one that signed", "a new one"] {
                        let label = format!(
                            "{at}, signed before: {signed_before}, twice: {twice}, older: \
                             {older}, {first}"
                        );
                        let case = Enrolled::new().await;
                        let world = &case.world;
                        let started =
                            account_came_back(&case, at, signed_before, twice, older).await;
                        let one = match first {
                            "the one that started" => started.clone(),
                            "the one that signed" => case.store.clone(),
                            _ => empty(),
                        };
                        for store in [&one, &started, &empty(), &one] {
                            world.clock.advance_ms(1_000);
                            let mut signer = declares_at(world, store, &world.dispatch)
                                .await
                                .expect(&label);
                            assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
                            let doc = signer.identity_doc().unwrap().unwrap();
                            assert!(doc.listed_cert(&case.kept).is_some(), "{label}");
                            assert_eq!(world.published().unwrap().hash(), doc.hash(), "{label}");
                            assert_eq!(world.backup().identity_doc().hash(), doc.hash());
                            signs_on(world, &mut signer).await;
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn test_role_a_start_leaves_the_backup_of_who_signs_once_the_account_came_back() {
    // An emptied Dispatch took the start of an install, and nothing of it reached the
    // Homeserver, so the install owes its backup, or that of a version signed since. Then the
    // operator had the account from before back, and another install signs there: one that took
    // over, or the one that did all along, whose backup is the one the start gave up. Opening
    // the first one again changes nothing, however often, until the user has it take over.
    for (started, signs) in [
        ("the one that signed", "a new one"),
        ("a new one", "a new one"),
        ("a new one", "the one that signed"),
    ] {
        for signed_since in [false, true] {
            let label = format!("{started}, then {signs}, signed since: {signed_since}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let store_of = |which: &str| match which {
                "the one that signed" => case.store.clone(),
                _ => empty(),
            };
            let (first, other) = (store_of(started), store_of(signs));
            let before = case.held();
            let dispatch = started_empty(world, 0xe1);
            let failing = |fails: bool| *world.homeserver.failing_puts.lock().unwrap() = fails;
            failing(true);
            let _ = declares_at(world, &first, &dispatch).await;
            if signed_since {
                let mut env = world.env(first.clone());
                env.transport = dispatch.transport();
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                let signed = signer.set_record_max_age(Some(60)).await;
                assert!(matches!(signed, Err(SignerError::Homeserver(_))), "{label}");
            }
            failing(false);
            let taken = dispatch.identity_doc().expect(&label);
            assert!(taken.generation() > before.0.generation(), "{label}");
            assert!(case.held() == before, "{label}");
            world.clock.advance_ms(1_000);

            if signs == "a new one" {
                let restored = Call::TakeOver.on(world, &other).await;
                assert_eq!(restored.expect(&label).cut_off, [] as [[u8; 16]; 0]);
            }
            for _ in 0..2 {
                let held = case.held();
                for _ in 0..2 {
                    let env = world.env(first.clone());
                    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                    let stopped = signer.resume().await.unwrap_err();
                    assert!(names_another_account(&stopped), "{label}: {stopped:?}");
                    let stopped = signer.run_due().await.unwrap_err();
                    assert!(names_another_account(&stopped), "{label}: {stopped:?}");
                    assert!(case.held() == held, "{label}");
                }
                let env = world.env(other.clone());
                let mut signer = Signer::open(env, world.keyring()).await.unwrap();
                signer.run_due().await.expect(&label);
                assert!(case.held() == held, "{label}");
                signs_on(world, &mut signer).await;
            }

            // Its records saw a later generation than the service has, so the user's take-over
            // there goes on as a provider loss.
            let behind = Call::TakeOver.on(world, &first).await.unwrap_err();
            assert!(
                matches!(
                    behind,
                    SignerError::Refused(Refusal::KeyRecovery(
                        KeyRecoveryStop::ServiceBehind { .. }
                    ))
                ),
                "{label}: {behind:?}"
            );
            let declared = declares_at(world, &first, &world.dispatch).await;
            let mut signer = declared.expect(&label);
            let doc = signer.identity_doc().unwrap().unwrap();
            assert!(doc.listed_cert(&case.kept).is_some(), "{label}");
            signs_on(world, &mut signer).await;
            let named = signer.install_id();
            let env = world.env(other);
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            assert_eq!(signer.run_due().await.unwrap_err(), not_named(named));
        }
    }
}

#[tokio::test]
async fn test_role_an_owed_backup_replaces_a_losing_one_only_while_its_own_version_is_served() {
    // The backup on the Homeserver is of a version that lost its delivery to this install's
    // take-over. The backup owed goes over it once the Dispatch says that it has the
    // take-over's version. One that went back and took the other version instead says who signs.
    for went_back in [false, true] {
        let case = Enrolled::new().await;
        let (world, store) = (&case.world, empty());
        let before = world.dispatch.identity_doc().unwrap();
        let backup_fails = |fails: bool| {
            let path = fails.then(|| SIGNER_BACKUP_PATH.to_owned());
            *world.homeserver.failing_path.lock().unwrap() = path;
        };
        backup_fails(true);
        let restored = Call::TakeOver.on(world, &store).await.unwrap();
        assert!(restored.signer.alerts().contains(&Alert::BackupNotWritten));
        let won = restored.signer.identity_doc().unwrap().unwrap();
        drop(restored);
        backup_fails(false);
        let other = world.other_install_version(&before, OTHER);
        let losing = backup_on(world, &other, &before);
        world.homeserver.set(SIGNER_BACKUP_PATH, losing.clone());
        let on_homeserver = || world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();

        let env = world.env(store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        if went_back {
            world.dispatch.set_back_to(&other);
            let stopped = signer.resume().await.unwrap_err();
            let alarm = Alert::Equivocation {
                source: Source::Dispatch,
                version: won.version(),
            };
            assert_eq!(stopped, SignerError::Alarm(alarm));
            signer.resume().await.unwrap();
            assert!(on_homeserver() == losing);
            continue;
        }
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
        signer.resume().await.unwrap();
        assert!(on_homeserver() == losing);
        assert!(signer.alerts().contains(&Alert::BackupNotWritten));
        signer.resume().await.unwrap();
        assert_eq!(world.backup().identity_doc().hash(), won.hash());
        assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
        signs_on(world, &mut signer).await;
    }
}

/// The env of `store` whose Dispatch answers nothing any more once it took a version.
fn env_gone_after_a_version(world: &World, store: Arc<dyn StateStore>) -> SignerEnv {
    let dispatch = world.dispatch.clone();
    let gone = Mutex::new(false);
    let mut env = world.env(store);
    env.transport = Arc::new(MockTransport::with_handler(move |request| {
        let mut gone = gone.lock().unwrap();
        if *gone {
            return Err(TransportError::Connect("gone".into()));
        }
        *gone = request.method == "PUT" && request.path_and_query.ends_with("/identity");
        dispatch.handle(request)
    }));
    env
}

#[tokio::test]
async fn test_role_a_take_over_whose_service_went_before_its_backup_goes_on() {
    // The Dispatch took the version of a take-over and then went away, so it can't be asked
    // about the backup, which stays the earlier signer's. The host is told so, and goes on with
    // every app once the Dispatch answers again, or with a provider loss once it is gone for
    // good: on that device, or on a new one if it is gone too.
    for service in ["back", "gone"] {
        for device in ["the same", "a new one"] {
            let label = format!("service: {service}, device: {device}");
            let case = Enrolled::new().await;
            let (world, store) = (&case.world, empty());
            let before = case.held();
            let env = env_gone_after_a_version(world, store.clone());
            let cut = Call::TakeOver.with(world, env).await.unwrap_err();
            assert!(
                matches!(cut, SignerError::Dispatch(ClientError::Transport(_))),
                "{label}: {cut:?}"
            );
            let won = world.dispatch.identity_doc().unwrap();
            assert_eq!(won.version(), before.0.version() + 1, "{label}");
            assert!(world.homeserver.file(SIGNER_BACKUP_PATH) == before.2);
            world.clock.advance_ms(1_000);

            let store = if device == "the same" { store } else { empty() };
            let (dispatch, mut signer) = if service == "back" {
                let restored = Call::TakeOver.on(world, &store).await.expect(&label);
                assert_eq!(restored.cut_off, [] as [[u8; 16]; 0], "{label}");
                (Arc::clone(&world.dispatch), restored.signer)
            } else {
                let dispatch = started_empty(world, 0xe1);
                let declared = declares_at(world, &store, &dispatch).await;
                (dispatch, declared.expect(&label))
            };
            assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
            assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
            let doc = signer.identity_doc().unwrap().unwrap();
            for app in [case.kept, case.lost_id()] {
                assert!(doc.listed_cert(&app).is_some(), "{label}");
            }
            assert_eq!(world.backup().identity_doc().hash(), doc.hash(), "{label}");
            assert_eq!(world.published().unwrap().hash(), doc.hash(), "{label}");
            let next = signer.set_record_max_age(Some(90)).await.expect(&label);
            assert_eq!(dispatch.identity_doc().unwrap().hash(), next.hash());
            assert_eq!(world.backup().identity_doc().hash(), next.hash());
        }
    }
}

#[tokio::test]
async fn test_role_a_loss_cut_off_over_a_later_accounts_backup_ends() {
    // A new device declares the loss, with `identity.json` there or missing, and is cut off at
    // one of its own sends. The call that finds that made again ends it, there or elsewhere.
    for published in ["there", "missing"] {
        for at in SENDS {
            for elsewhere in [false, true] {
                let label = format!("{published}, {at}, elsewhere: {elsewhere}");
                let case = Enrolled::new().await;
                let world = &case.world;
                // Its backup is written, and `identity.json` is still the one from before.
                account_came_back(&case, "the published copy", true, false, false).await;
                if published == "missing" {
                    remove(world, IDENTITY_PATH);
                }
                // The first call takes no account for healthy that a later one replaced here.
                let behind = Call::TakeOver.on(world, &empty()).await.unwrap_err();
                assert!(
                    matches!(
                        behind,
                        SignerError::Refused(Refusal::KeyRecovery(
                            KeyRecoveryStop::ServiceBehind { .. }
                        ))
                    ),
                    "{label}: {behind:?}"
                );

                let store = empty();
                cut_at(world, &world.dispatch, at);
                let _ = declares_at(world, &store, &world.dispatch).await;
                *world.homeserver.failing_path.lock().unwrap() = None;
                world.clock.advance_ms(1_000);

                let store = if elsewhere { empty() } else { store };
                let mut signer = match Call::TakeOver.on(world, &store).await {
                    Ok(restored) => restored.signer,
                    Err(_) => declares_at(world, &store, &world.dispatch)
                        .await
                        .expect(&label),
                };
                signer.resume().await.expect(&label);
                assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
                let doc = signer.identity_doc().unwrap().unwrap();
                assert!(doc.listed_cert(&case.kept).is_some(), "{label}");
                signs_on(world, &mut signer).await;
                joined(world, &mut signer, 7).await;
            }
        }
    }
}

/// The service was started empty twice, each time from the copies of the lost account, so both
/// starts are at one generation. The first was cut off before its files, and its account is the
/// one the operator has back. The second's backup is on the Homeserver, and names an account
/// created later. Returns the Dispatch that serves the first.
async fn earlier_of_two_starts_came_back(case: &Enrolled) -> Arc<ScriptedDispatch> {
    let world = &case.world;
    let files = [IDENTITY_PATH, SIGNER_BACKUP_PATH];
    let lost = files.map(|path| world.homeserver.file(path).unwrap());
    let first = started_empty(world, 0xe1);
    drop(declares_at(world, &empty(), &first).await.unwrap());
    for (path, bytes) in files.into_iter().zip(lost) {
        world.homeserver.set(path, bytes);
    }
    let second = started_empty(world, 0xe2);
    cut_at(world, &second, "the published copy");
    let _ = declares_at(world, &empty(), &second).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    world.clock.advance_ms(1_000);
    let (held, later) = (first.identity_doc().unwrap(), world.backup());
    assert_eq!(second.identity_doc(), Some(later.identity_doc().clone()));
    assert_eq!(held.generation(), later.identity_doc().generation());
    assert_eq!(held.version(), later.identity_doc().version());
    first
}

#[tokio::test]
async fn test_role_stops_at_a_backup_of_an_account_started_later() {
    // Nothing but the time the backup's account was created shows that the service went back.
    let case = Enrolled::new().await;
    let world = &case.world;
    let dispatch = earlier_of_two_starts_came_back(&case).await;
    let mut env = world.env(empty());
    env.transport = dispatch.transport();
    let stopped = Call::TakeOver.with(world, env).await;
    let Err(SignerError::Refused(Refusal::KeyRecovery(stopped))) = stopped else {
        panic!("{stopped:?}");
    };
    assert!(
        matches!(stopped, KeyRecoveryStop::ServiceBehind { .. }),
        "{stopped:?}"
    );

    let store = empty();
    let mut signer = declares_at(world, &store, &dispatch).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let next = signer.set_record_max_age(Some(90)).await.unwrap();
    assert!(next.listed_cert(&case.kept).is_some());
    assert_eq!(dispatch.identity_doc().unwrap().hash(), next.hash());
    assert_eq!(world.published().unwrap().hash(), next.hash());
    assert_eq!(world.backup().identity_doc().hash(), next.hash());
}

#[tokio::test]
async fn test_role_a_loss_replaces_only_the_backup_it_read_once_its_version_is_taken() {
    for from in ["new", "the one that signs"] {
        for other in [false, true] {
            let label = format!("{from}, another backup: {other}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let store = if from == "new" {
                empty()
            } else {
                case.store.clone()
            };
            let read = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
            // Another install's, of an account it created here later.
            let mut body = world.dispatch.identity_doc().unwrap().body().clone();
            body.apps.clear();
            body.signer = OTHER;
            let later = IdentityDoc::sign(&world.key, body).unwrap();
            let later = backup_of(world, &later, world.dispatch.created() + 60_000, &[]);

            let survey = Signer::survey_provider_loss_with_key(
                world.env(store.clone()),
                world.keyring(),
                DISPATCH_ORIGIN,
            );
            let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey.await.unwrap(), &[]);
            let seen = Arc::new(Mutex::new(None));
            let (files, at_delivery) = (Arc::clone(&world.homeserver), Arc::clone(&seen));
            let written = later.clone();
            let env = env_with_event(world, store, ("PUT", "/identity", 1), move || {
                *at_delivery.lock().unwrap() = files.file(SIGNER_BACKUP_PATH);
                if other {
                    files.set(SIGNER_BACKUP_PATH, written);
                }
            });
            let declared =
                Signer::declare_provider_loss_with_key(env, world.keyring(), shown).await;
            assert_eq!(seen.lock().unwrap().as_ref(), Some(&read), "{label}");
            if other {
                assert_eq!(declared.unwrap_err(), not_named(OTHER), "{label}");
                assert_eq!(
                    world.homeserver.file(SIGNER_BACKUP_PATH),
                    Some(later),
                    "{label}"
                );
            } else {
                signs_on(world, &mut declared.unwrap()).await;
            }
        }
    }
}

#[tokio::test]
async fn test_role_an_ordinary_interruption_needs_no_loss() {
    // The signer wrote its backup, and the delivery was cut off, whatever the version changes.
    // Or the Homeserver's `identity.json` lags behind, or another install's version won the
    // number. A new device goes on at once: no app is lost, and nothing starts anew.
    let cuts = [
        "delivery",
        "delivery of a reduction",
        "publication",
        "won by another install",
    ];
    for cut in cuts {
        for own in [true, false] {
            let label = format!("{cut}, own: {own}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let before = world.dispatch.identity_doc().unwrap();
            let env = world.env(case.store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            if cut != "publication" {
                cut_off(world, "/identity");
            }
            let signed = match cut {
                "delivery of a reduction" => case.takes(&mut signer, Taken::Scope).await,
                _ => signer.set_record_max_age(Some(60)).await.map(drop),
            };
            assert_eq!(signed.is_ok(), cut == "publication", "{label}");
            drop(signer);
            let ahead = world.backup().identity_doc().clone();
            assert_eq!(ahead.version(), before.version() + 1, "{label}");
            publish(world, &before);
            if cut == "won by another install" {
                let mut body = world.other_install_version(&before, case.install);
                if !own {
                    body = world.other_install_version(&before, OTHER);
                }
                world.dispatch.deliver_identity(&body).unwrap();
            }

            let restored = case.call(own).on(world, &empty()).await;
            let mut restored = restored.expect(&label);
            assert_eq!(restored.signer.status(), SignerStatus::Signing, "{label}");
            assert_eq!(restored.cut_off, [] as [[u8; 16]; 0], "{label}");
            let doc = restored.signer.identity_doc().unwrap().unwrap();
            assert_eq!(doc.generation(), before.generation(), "{label}");
            if cut == "delivery of a reduction" {
                let reduced = ahead.listed_cert(&case.kept);
                assert_eq!(doc.listed_cert(&case.kept), reduced, "{label}");
            }
            case.signs_with_kept(&mut restored).await;
        }
    }
}

#[tokio::test]
async fn test_role_a_loss_ends_every_alarm_about_a_copy() {
    // The Homeserver goes on showing another body of this install's newest version, which holds
    // signing and publishing back. The loss the user confirms ends that, and publishes.
    let case = Enrolled::new().await;
    let (world, store) = (&case.world, &case.store);
    let newest = world.dispatch.identity_doc().unwrap();
    let mut body = newest.body().clone();
    body.record_max_age = Some(77);
    publish(world, &IdentityDoc::sign(&world.key, body).unwrap());
    let env = world.env(store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let alarm = signer.set_record_max_age(Some(61)).await.unwrap_err();
    assert!(matches!(alarm, SignerError::Alarm(_)), "{alarm:?}");
    drop(signer);

    let mut signer = declared_with_key(world, store).await;
    let held = |alert: &Alert| matches!(alert, Alert::Rollback { .. } | Alert::Equivocation { .. });
    assert!(!signer.alerts().iter().any(held));
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(world.published().unwrap().hash(), doc.hash());
    signs_on(world, &mut signer).await;
}

#[tokio::test]
async fn test_role_a_loss_refuses_a_disagreement_the_user_did_not_see() {
    // The survey shows an app staying. Before the declaration, the Homeserver shows another
    // body of that version, with a certificate for it that nobody holds.
    let case = Enrolled::new().await;
    let (world, store) = (&case.world, empty());
    let survey = Signer::survey_provider_loss_with_key(
        world.env(store.clone()),
        world.keyring(),
        DISPATCH_ORIGIN,
    );
    let survey = survey.await.unwrap();
    assert!(survey.apps.contains(&(case.kept, AppFate::Stays)));
    let mut body = world.dispatch.identity_doc().unwrap().body().clone();
    for app in &mut body.apps {
        if app.app_id == case.kept {
            app.cert = [7; 32];
        }
    }
    publish(world, &IdentityDoc::sign(&world.key, body).unwrap());
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    let env = world.env(store.clone());
    let declared = Signer::declare_provider_loss_with_key(env, world.keyring(), shown).await;
    let changed = Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged);
    assert_eq!(declared.unwrap_err(), SignerError::Refused(changed));

    let mut signer = declared_with_key(world, &store).await;
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&case.kept).is_none());
    signs_on(world, &mut signer).await;
}

#[tokio::test]
async fn test_role_a_loss_ends_no_alarm_raised_after_it() {
    // A loss declared with the key alone waits for its own backup, or for its enrollment's
    // answer. The Homeserver then shows another body of the newest version, and the user
    // declares the loss again on the open signer. That copy is new to them: the alarm stays,
    // and nothing is written over the copy before they clear it.
    for waits_for in ["its backup", "its answer"] {
        let case = Enrolled::new().await;
        let (world, store) = (&case.world, empty());
        let backup_fails = |fails: bool| {
            let path = fails.then(|| SIGNER_BACKUP_PATH.to_owned());
            *world.homeserver.failing_path.lock().unwrap() = path;
        };
        let mut signer = if waits_for == "its backup" {
            backup_fails(true);
            let signer = declared_with_key(world, &store).await;
            assert!(signer.alerts().contains(&Alert::BackupNotWritten));
            signer
        } else {
            cut_off(world, "/enroll");
            let declared = declares_at(world, &store, &world.dispatch).await;
            assert!(declared.is_err());
            let env = world.env(store.clone());
            Signer::open(env, world.keyring()).await.unwrap()
        };
        let newest = signer.identity_doc().unwrap().unwrap();
        let mut body = newest.body().clone();
        body.record_max_age = Some(77);
        let other = IdentityDoc::sign(&world.key, body).unwrap();
        publish(world, &other);

        let confirmed = UserConfirmed::shown_and_confirmed;
        let declared = signer.declare_provider_loss(DISPATCH_ORIGIN, confirmed());
        let declared = declared.await.expect(waits_for);
        let alarm = Alert::Equivocation {
            source: Source::Homeserver,
            version: newest.version(),
        };
        assert!(signer.alerts().contains(&alarm), "{waits_for}");
        assert_eq!(signer.status(), SignerStatus::Alarm, "{waits_for}");
        assert_eq!(world.published().unwrap().hash(), other.hash());

        backup_fails(false);
        let seen = occurrence(&signer, &alarm);
        signer.clear_alert(&seen).await.unwrap();
        signer.resume().await.unwrap();
        assert_eq!(world.published().unwrap().hash(), declared.hash());
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_a_loss_refuses_a_disagreement_with_the_copy_confirmed_once_it_is_gone() {
    // The survey builds on a copy that no longer answers at the declaration. The one below it
    // read then has another certificate for an app shown to stay: a later one, which the app's
    // own record shows, or one nobody holds, at a higher data epoch. The next survey builds on
    // that copy, and the certificate it replaced isn't kept.
    for (taken, epochs) in [(Taken::Time, 0), (Taken::Scope, 1)] {
        let label = format!("{taken:?}");
        let case = Enrolled::new().await;
        let world = &case.world;
        let (copy, won, cert) = taken_in_the_homeservers_copy(&case, taken, 1, epochs).await;
        publish(world, &won);
        let store = empty();
        let env = || world.env(store.clone());
        let survey = Signer::survey_provider_loss_with_key(env(), world.keyring(), DISPATCH_ORIGIN);
        let survey = survey.await.unwrap();
        assert!(survey.apps.contains(&(case.kept, AppFate::Stays)));

        went_back_to(world, &copy);
        world.dispatch.show_listed_cert(case.kept, Value::Null);
        if taken == Taken::Time {
            let body = AppRecordBody::new(&cert.unwrap(), Vec::new(), START_MS);
            let record = AppRecord::sign(&case.kept_keys, body).unwrap();
            let record = serde_json::to_vec(record.signed()).unwrap();
            let path = app_record_path(&case.kept);
            world.homeserver.set(&path, record);
        }
        let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
        let declared = Signer::declare_provider_loss_with_key(env(), world.keyring(), shown).await;
        let changed = Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged);
        assert_eq!(
            declared.err(),
            Some(SignerError::Refused(changed)),
            "{label}"
        );
        assert!(snapshot(world, &store).is_empty(), "{label}");

        let mut signer = declared_with_key(world, &store).await;
        let doc = signer.identity_doc().unwrap().unwrap();
        let replaced = won.listed_cert(&case.kept);
        assert_ne!(doc.listed_cert(&case.kept), replaced, "{label}");
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_a_loss_builds_on_the_copy_confirmed_once_only_an_older_one_answers() {
    // Between the survey and the declaration, every source went back to the version from before
    // an app's removal, which agrees on the app shown to stay. The user isn't asked again, and
    // the removal they confirmed stands.
    let case = Enrolled::new().await;
    let world = &case.world;
    let older = world.dispatch.identity_doc().unwrap();
    let mut signer = Signer::open(world.env(case.store.clone()), world.keyring())
        .await
        .unwrap();
    let confirmed = UserConfirmed::shown_and_confirmed();
    signer
        .revoke(case.lost_id(), None, confirmed)
        .await
        .unwrap();
    signer.complete_removals().await.unwrap();
    drop(signer);
    case.lose_backup("missing");
    let store = empty();
    let env = || world.env(store.clone());
    let survey = Signer::survey_provider_loss_with_key(env(), world.keyring(), DISPATCH_ORIGIN);
    let survey = survey.await.unwrap();
    went_back_to(world, &older);

    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    let declared = Signer::declare_provider_loss_with_key(env(), world.keyring(), shown).await;
    let mut signer = declared.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.lists_removed(&case.lost_id()));
    assert_eq!(doc.listed_cert(&case.kept), older.listed_cert(&case.kept));
    signs_on(world, &mut signer).await;
}

#[tokio::test]
async fn test_role_ends_an_earlier_certificate_at_the_earliest_time_a_copy_shows() {
    // An app's renewal is closed later in the Dispatch's copy, or not at all, than in a backup
    // whose delivery lost.
    for lost in [false, true] {
        for open in [false, true] {
            let label = format!("lost: {lost}, open: {open}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let earlier = world.dispatch.identity_doc().unwrap();
            let earlier = earlier.listed_cert(&case.kept).unwrap();
            world.clock.advance_ms(3_600_000);
            let env = world.env(case.store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            let renewed = signer
                .renew(case.kept, CertChange::default())
                .await
                .unwrap();
            drop(signer);
            world.clock.advance_ms(3_600_000);
            let now = world.clock.now_ms();
            let ends = |until: Option<u64>| {
                let mut body = world.other_install_version(&renewed, OTHER).body().clone();
                body.renewed = vec![RenewedCert {
                    app_id: case.kept,
                    cert: earlier,
                    until,
                }];
                IdentityDoc::sign(&world.key, body).unwrap()
            };
            let early = now - 1_800_000;
            let losing = backup_on(world, &ends(Some(early)), &renewed);
            world.homeserver.set(SIGNER_BACKUP_PATH, losing);
            let won = ends((!open).then_some(now - 60_000));
            world.dispatch.deliver_identity(&won).unwrap();

            let store = empty();
            let mut signer = if lost {
                declared_with_key(world, &store).await
            } else {
                let restored = Call::TakeOver.on(world, &store).await;
                restored.expect(&label).signer
            };
            signs_on(world, &mut signer).await;
            let doc = signer.identity_doc().unwrap().unwrap();
            assert!(doc.listed_cert(&case.kept).is_some(), "{label}");
            let entry = doc
                .body()
                .renewed
                .iter()
                .find(|entry| entry.cert == earlier);
            assert_eq!(entry.expect(&label).until, Some(early), "{label}");
        }
    }
}

#[tokio::test]
async fn test_role_a_loss_cut_off_before_its_delivery_is_declared_again_elsewhere() {
    // The start at an emptied Dispatch was cut off between its enrollment and its delivery, and
    // that device is gone. The backup is still the one from before, so a new device declares
    // the loss once more. The app removed before stays removed.
    let case = Enrolled::new().await;
    let world = &case.world;
    let env = world.env(case.store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    case.takes(&mut signer, Taken::App).await.unwrap();
    drop(signer);
    let removed = world.dispatch.identity_doc().unwrap();
    let backup = world.homeserver.file(SIGNER_BACKUP_PATH);
    let dispatch = started_empty(world, 0xe1);
    cut_at(world, &dispatch, "the version");
    let declared = declares_at(world, &case.store, &dispatch).await;
    assert!(matches!(declared, Err(SignerError::Dispatch(_))));
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), backup);
    world.clock.advance_ms(1_000);

    let store = empty();
    let mut signer = declares_at(world, &store, &dispatch).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(dispatch.identity_doc().unwrap().hash(), doc.hash());
    assert_eq!(world.published().unwrap().hash(), doc.hash());
    assert_eq!(world.backup().identity_doc().hash(), doc.hash());
    assert!(doc.version() > removed.version());
    assert!(doc.lists_removed(&case.kept));
    assert!(doc.listed_cert(&case.kept).is_none());
    assert!(dispatch.kept_app_ids().contains(&case.kept));
    let next = signer.set_record_max_age(Some(90)).await.unwrap();
    assert_eq!(dispatch.identity_doc().unwrap().hash(), next.hash());
}

/// What is left of a version in which this install took `taken` from the app it kept: the
/// Homeserver's copy of it, at the number the service holds or, `behind`, one below, and at
/// `epochs` more data epochs. Another install's version, which lists the app as it was, is in
/// force. Returns both, and the certificate the copy names, which nothing else shows.
async fn taken_in_the_homeservers_copy(
    case: &Enrolled,
    taken: Taken,
    behind: u64,
    epochs: u64,
) -> (IdentityDoc, IdentityDoc, Option<AppCert>) {
    let world = &case.world;
    let before = world.dispatch.identity_doc().unwrap();
    let held = |certs: &[AppCert], cert: Option<[u8; 32]>| {
        let found = certs.iter().find(|found| Some(found.hash()) == cert);
        found.cloned()
    };
    let served = held(world.backup().certs(), before.listed_cert(&case.kept)).unwrap();
    world.clock.advance_ms(3_600_000);
    let env = world.env(case.store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    case.takes(&mut signer, taken).await.unwrap();
    drop(signer);
    let mut body = world.dispatch.identity_doc().unwrap().body().clone();
    body.version = before.version() + 1 - behind;
    body.data_epoch += epochs;
    body.signer = OTHER;
    let copy = IdentityDoc::sign(&world.key, body).unwrap();
    let served = serde_json::to_value(served.signed()).unwrap();
    world.dispatch.show_listed_cert(case.kept, served);
    let cert = held(world.backup().certs(), copy.listed_cert(&case.kept));
    let won = world.other_install_version(&before, OTHER);
    went_back_to(world, &won);
    world.dispatch.forget_removal(case.kept);
    publish(world, &copy);
    case.lose_backup("missing");
    (copy, won, cert)
}

/// Each version the Dispatch was sent is at the data epoch before it or at the next one: an app
/// takes no key past that (Dispatch spec 3.5).
fn assert_epochs_go_one_by_one(world: &World, label: &str) {
    let mut epochs: Vec<(u64, u64)> = world
        .sent_docs()
        .iter()
        .map(|doc| (doc.version(), doc.data_epoch()))
        .collect();
    epochs.sort_unstable();
    for pair in epochs.windows(2) {
        assert!(pair[1].1 <= pair[0].1 + 1, "{label}: {epochs:?}");
    }
}

#[tokio::test]
async fn test_role_rotates_past_every_epoch_a_copy_shows() {
    // The copy that took the app's rights is one version below the one in force, at one or
    // three data epochs above it: the app may hold the keys up to there.
    for (lost, taken) in [
        (false, Taken::App),
        (true, Taken::App),
        (false, Taken::Scope),
        (true, Taken::Scope),
    ] {
        for (epochs, cut) in [(0, false), (0, true), (2, false), (2, true)] {
            let label = format!("lost: {lost}, {taken:?}, {epochs} more, cut off: {cut}");
            let case = Enrolled::new().await;
            let world = &case.world;
            let (copy, won, _) = taken_in_the_homeservers_copy(&case, taken, 1, epochs).await;
            assert!(copy.version() < won.version() && copy.data_epoch() > won.data_epoch());
            let store = empty();
            if cut {
                // Right after the version that removes the app, before the next rotation.
                world.dispatch.fail_next(Fault::Unanswered {
                    path: "/identity".into(),
                    after: 2,
                });
            }
            if lost {
                drop(declares_at(world, &store, &world.dispatch).await);
            } else {
                drop(Call::TakeOver.on(world, &store).await);
            }
            let env = world.env(store.clone());
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            signer.resume().await.expect(&label);
            assert_taken_for_good(&case, &mut signer, &[&copy, &won], &label).await;
            assert_epochs_go_one_by_one(world, &label);
        }
    }
}

#[tokio::test]
async fn test_role_repairs_records_at_the_rotation_past_a_copys_epoch() {
    // A recovery stops once the keys of its last rotation are stored, the one above the epoch
    // a copy shows, and then the records lose the service they name. They are repaired, and
    // that version is delivered.
    let mut repaired = 0;
    for stop in 1..=60 {
        let case = Enrolled::new().await;
        let world = &case.world;
        let env = world.env(case.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        let (stays, _) = joined(world, &mut signer, 9).await;
        drop(signer);
        let (copy, _, _) = taken_in_the_homeservers_copy(&case, Taken::App, 1, 0).await;
        let store = empty();
        let stops = Arc::new(FaultStore::new(store.clone(), StoreFault::StopAfter(stop)));
        drop(Call::TakeOver.with(world, world.env(stops.clone())).await);
        if !stops.stopped() {
            break;
        }
        let ns = signer_namespace(&world.key.public());
        let Some(flow) = store.get(&ns, b"flow").unwrap() else {
            continue;
        };
        let flow: Value = serde_json::from_slice(&flow).unwrap();
        let Some(batches) = flow["Renew"]["batches"].as_array() else {
            continue;
        };
        let owed = serde_json::from_value(flow["Renew"]["doc"].clone()).unwrap();
        let owed = IdentityDoc::verify(&owed, &world.key.public()).unwrap();
        let sent = flow["Renew"]["sent"].as_u64().unwrap();
        if owed.data_epoch() <= copy.data_epoch() || sent == 0 || sent < batches.len() as u64 {
            continue;
        }
        let damaged = change(&snapshot(world, &store), b"state", |state| {
            state["newest"]["account"] = Value::Null;
        });
        replace(world, &store, &damaged);

        let restored = Box::pin(Signer::restore_over_unusable(
            world.env(store),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed(),
        ));
        let mut signer = restored.await.unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.signed(), owed.signed());
        assert!(doc.listed_cert(&stays.keys.app_id_bytes()).is_some());
        assert!(doc.lists_removed(&case.kept));
        signs_on(world, &mut signer).await;
        repaired += 1;
    }
    assert!(repaired > 0, "no stop left the last rotation's keys stored");
}

#[tokio::test]
async fn test_role_goes_above_a_copys_epoch_one_at_a_time() {
    // An older copy lists the apps as they are, at a data epoch two above the one in force. No
    // app goes. The next removal goes above that epoch, through each one before it.
    for lost in [false, true] {
        let label = format!("lost: {lost}");
        let case = Enrolled::new().await;
        let world = &case.world;
        let before = world.dispatch.identity_doc().unwrap();
        let mut body = before.body().clone();
        body.data_epoch += 2;
        let copy = IdentityDoc::sign(&world.key, body).unwrap();
        let won = world.other_install_version(&before, OTHER);
        world.dispatch.deliver_identity(&won).unwrap();
        publish(world, &copy);

        let store = empty();
        let mut signer = if lost {
            declared_with_key(world, &store).await
        } else {
            let restored = Call::TakeOver.on(world, &store).await;
            restored.expect(&label).signer
        };
        let doc = signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&case.kept).is_some(), "{label}");
        case.takes(&mut signer, Taken::App).await.expect(&label);
        let doc = signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&case.kept).is_none(), "{label}");
        assert_eq!(doc.data_epoch(), copy.data_epoch() + 1, "{label}");
        assert_epochs_go_one_by_one(world, &label);
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_finds_a_newer_certificate_in_the_apps_own_record() {
    // The app's time was shortened, at the same data epoch, in a copy one version below the one
    // in force. Only the app's own record shows that certificate, and that it is the newer one.
    for lost in [false, true] {
        let label = format!("lost: {lost}");
        let case = Enrolled::new().await;
        let world = &case.world;
        let (copy, won, cert) = taken_in_the_homeservers_copy(&case, Taken::Time, 1, 0).await;
        let body = AppRecordBody::new(&cert.unwrap(), Vec::new(), START_MS);
        let record = AppRecord::sign(&case.kept_keys, body).unwrap();
        let record = serde_json::to_vec(record.signed()).unwrap();
        world.homeserver.set(&app_record_path(&case.kept), record);

        let store = empty();
        let mut signer = if lost {
            declared_with_key(world, &store).await
        } else {
            let restored = Call::TakeOver.on(world, &store).await;
            restored.expect(&label).signer
        };
        assert_taken_for_good(&case, &mut signer, &[&copy, &won], &label).await;
    }
}

#[tokio::test]
async fn test_role_ignores_an_older_copys_certificate_that_nobody_holds() {
    // The Homeserver still shows the version from before an app's renewal, and no copy of the
    // earlier certificate is left: that copy is simply older.
    for lost in [false, true] {
        let case = Enrolled::new().await;
        let world = &case.world;
        let mut body = world.dispatch.identity_doc().unwrap().body().clone();
        body.version -= 1;
        for app in &mut body.apps {
            if app.app_id == case.kept {
                app.cert = [7; 32];
            }
        }
        publish(world, &IdentityDoc::sign(&world.key, body).unwrap());
        case.lose_backup("missing");
        let store = empty();
        let mut signer = if lost {
            declared_with_key(world, &store).await
        } else {
            let restored = Call::TakeOver.on(world, &store).await.unwrap();
            restored.signer
        };
        let doc = signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&case.kept).is_some(), "lost: {lost}");
        signs_on(world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_role_a_loss_heeds_what_a_copy_shows_since_the_survey() {
    // The user drops an app. After the survey, a copy of the same version shows a higher data
    // epoch and an earlier end of another app's certificate: neither asks for a new survey.
    let case = Enrolled::new().await;
    let world = &case.world;
    let earlier = world.dispatch.identity_doc().unwrap();
    let earlier = earlier.listed_cert(&case.kept).unwrap();
    world.clock.advance_ms(3_600_000);
    let env = world.env(case.store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    signer
        .renew(case.kept, CertChange::default())
        .await
        .unwrap();
    let base = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let store = empty();
    let survey = Signer::survey_provider_loss_with_key(
        world.env(store.clone()),
        world.keyring(),
        DISPATCH_ORIGIN,
    );
    let shown =
        KeyRecoveryConfirmed::shown_and_confirmed(&survey.await.unwrap(), &[case.lost_id()]);
    let until = Some(world.clock.now_ms() - 1_800_000);
    let mut body = base.body().clone();
    body.data_epoch += 1;
    assert_eq!(body.renewed.len(), 1);
    body.renewed[0].until = until;
    let copy = IdentityDoc::sign(&world.key, body).unwrap();
    publish(world, &copy);

    let env = world.env(store.clone());
    let declared = Signer::declare_provider_loss_with_key(env, world.keyring(), shown).await;
    let mut signer = declared.unwrap();
    signer.complete_removals().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.lists_removed(&case.lost_id()));
    assert!(doc.data_epoch() > copy.data_epoch());
    let entry = doc
        .body()
        .renewed
        .iter()
        .find(|entry| entry.cert == earlier);
    assert_eq!(entry.unwrap().until, until);
    signs_on(world, &mut signer).await;
}

#[tokio::test]
async fn test_role_keeps_a_disputed_apps_earlier_certificate_ended() {
    // An app's scopes were reduced, which ended its wider certificate. Then another install's
    // version wins over one that shortens the app's time, so the copies disagree about the
    // listed one and the app goes. The wider one stays ended from the reduction on.
    for lost in [false, true] {
        let label = format!("lost: {lost}");
        let case = Enrolled::new().await;
        let world = &case.world;
        let wider = world.dispatch.identity_doc().unwrap();
        let wider = wider.listed_cert(&case.kept).unwrap();
        let end_of = |doc: &IdentityDoc| {
            let entry = doc.body().renewed.iter().find(|entry| entry.cert == wider);
            entry.and_then(|entry| entry.until)
        };
        world.clock.advance_ms(3_600_000);
        let env = world.env(case.store.clone());
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        case.takes(&mut signer, Taken::Scope).await.unwrap();
        let reduced = world.dispatch.identity_doc().unwrap();
        let ended = end_of(&reduced).expect(&label);
        world.clock.advance_ms(3_600_000);
        cut_off(world, "/identity");
        case.takes(&mut signer, Taken::Time).await.unwrap_err();
        drop(signer);
        let losing = world.backup().identity_doc().clone();
        let won = world.other_install_version(&reduced, OTHER);
        world.dispatch.deliver_identity(&won).unwrap();

        let store = empty();
        let mut signer = if lost {
            declared_with_key(world, &store).await
        } else {
            let restored = Call::TakeOver.on(world, &store).await;
            restored.expect(&label).signer
        };
        assert_taken_for_good(&case, &mut signer, &[&losing, &won], &label).await;
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(end_of(&doc), Some(ended), "{label}");
    }
}
