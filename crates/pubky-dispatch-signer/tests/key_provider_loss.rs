//! A provider loss declared with the identity key alone, against scripted Dispatches (Dispatch
//! spec 12.6, 12.8): from every store state, with the account's service dead, refusing,
//! behind or hostile, each case ends with the recovering install named at the service the
//! user picked and signing on there. Then the rules that hold it back and its crash points.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use pubky_dispatch_client::store::{MemoryStore, StateStore, WriteBatch};
use pubky_dispatch_client::testing::{
    DISPATCH_ORIGIN, Fault as DispatchFault, Router, ScriptedDispatch,
};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    IDENTITY_PATH, IdentityDoc, SIGNER_BACKUP_PATH, app_record_path,
};
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    AddOutcome, Alert, AlertOccurrence, AppFate, BackupFound, CertChange, IdentitySecret, KeyError,
    KeyRecoveryConfirmed, KeyRecoveryKind, KeyRecoveryStop, KeyRecoverySurvey, ReceivingApp,
    Refusal, SecretVault, Signer, SignerEnv, SignerError, SignerStatus, UserAction, UserConfirmed,
    VaultError,
};

const NEW_ORIGIN: &str = "https://recovery.example";

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

fn refused(stop: KeyRecoveryStop) -> SignerError {
    SignerError::Refused(Refusal::KeyRecovery(stop))
}

/// The service the user picks, and a router that reaches only it: the account's service is
/// dead.
fn picked_service(world: &World) -> (Arc<ScriptedDispatch>, Arc<Router>) {
    let service = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(NEW_ORIGIN, &service);
    (service, router)
}

fn env_on(world: &World, store: &Arc<MemoryStore>, router: &Arc<Router>) -> SignerEnv {
    let mut env = world.env(store.clone());
    env.transport = router.clone();
    env
}

async fn survey(
    world: &World,
    store: &Arc<MemoryStore>,
    router: &Arc<Router>,
) -> Result<KeyRecoverySurvey, SignerError> {
    Signer::survey_provider_loss_with_key(env_on(world, store, router), world.keyring(), NEW_ORIGIN)
        .await
}

/// The survey of a provider loss over `store`, then the declaration under its confirmation,
/// dropping `dropped`.
async fn lost_with_key(
    world: &World,
    store: &Arc<MemoryStore>,
    router: &Arc<Router>,
    dropped: &[[u8; 16]],
) -> Result<Signer, SignerError> {
    let shown = survey(world, store, router).await?;
    Signer::declare_provider_loss_with_key(
        env_on(world, store, router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, dropped),
    )
    .await
}

/// The version `signer` delivered last names it, at the next generation after `lost`, at the
/// picked service, and it signs on there: a later ordinary version is delivered, published
/// and backed up.
async fn signs_at(world: &World, service: &ScriptedDispatch, signer: &mut Signer, lost: u64) {
    signs_at_origin(world, service, signer, lost, NEW_ORIGIN).await;
}

async fn signs_at_origin(
    world: &World,
    service: &ScriptedDispatch,
    signer: &mut Signer,
    lost: u64,
    origin: &str,
) {
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().signer, signer.install_id());
    assert_eq!(doc.inbox().url, origin);
    assert_eq!(doc.generation(), lost + 1);
    assert_eq!(doc.body().recovery_from, Some(lost));
    assert_eq!(service.identity_doc().unwrap().signed(), doc.signed());
    assert_eq!(signer.status(), SignerStatus::Signing);
    let later = signer.set_record_max_age(Some(3_600)).await.unwrap();
    assert_eq!(later.version(), doc.version() + 1);
    assert_eq!(service.identity_doc().unwrap().signed(), later.signed());
    assert_eq!(world.published().unwrap().signed(), later.signed());
    assert_eq!(world.backup().identity_doc().signed(), later.signed());
}

fn remove_file(world: &World, path: &str) {
    world.homeserver.files.lock().unwrap().remove(path);
}

#[tokio::test]
async fn test_key_provider_loss_new_device_at_a_dead_service() {
    // The account's service is gone and no install holds the records: a new device declares
    // the loss with the key alone, on the backup's version, and keeps the app.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 40).await;
    let held = old.identity_doc().unwrap().unwrap();
    drop(old);
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.origin, NEW_ORIGIN);
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: Some(1) });
    assert_eq!(shown.version, held.version());
    assert_eq!(shown.apps, vec![(app.keys.app_id_bytes(), AppFate::Stays)]);
    assert!(matches!(shown.backup, BackupFound::Stale { .. }));
    // Re-observe after the first signed observation expired, at the same store and lifetime.
    world.clock.advance_ms(6 * 60_000);
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.version() > held.version());
    assert!(doc.listed_cert(&app.keys.app_id_bytes()).is_some());
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_keeps_the_client_ids_it_finds() {
    // The backup carries the client ID an app was approved with, whatever its age, and so do
    // the install's own records. With neither the app stays, by the certificate its record
    // shows, and its client ID isn't known (Dispatch wire 3.12 `clients`).
    for (found, own_records, backup) in [
        ("the backup", false, true),
        ("the records", true, false),
        ("neither", false, false),
    ] {
        let world = World::new();
        let (mut old, old_store) = world.enrolled().await;
        let (app, _) = joined(&world, &mut old, 40).await;
        drop(old);
        if !backup {
            remove_file(&world, SIGNER_BACKUP_PATH);
        }
        let store = if own_records {
            old_store
        } else {
            Arc::new(MemoryStore::new())
        };
        let (_, router) = picked_service(&world);
        let declared = lost_with_key(&world, &store, &router, &[]).await;
        let signer = declared.unwrap_or_else(|error| panic!("{found}: {error:?}"));
        let apps = signer.apps().unwrap();
        assert_eq!(apps.len(), 1, "{found}");
        assert_eq!(apps[0].app_id, app.keys.app_id_bytes(), "{found}");
        assert!(apps[0].cert.is_some(), "{found}");
        let expected = (own_records || backup).then_some("app.example");
        assert_eq!(apps[0].client_id.as_deref(), expected, "{found}");
        let backed_up = world.backup();
        assert_eq!(
            backed_up.clients().len(),
            usize::from(expected.is_some()),
            "{found}"
        );
    }
}

#[tokio::test]
async fn test_key_provider_loss_with_nothing_but_the_key() {
    // Service, Homeserver and devices all lost: the first document takes the provider loss's
    // shape, at a generation and a version from the time, never version 1.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    remove_file(&world, IDENTITY_PATH);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: None });
    assert_eq!((shown.version, shown.generation), (0, 0));
    assert_eq!(shown.backup, BackupFound::Missing);
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    let lost = START_MS / 1_000;
    assert!(doc.version() > START_MS);
    assert!(doc.body().apps.is_empty());
    signs_at(&world, &service, &mut signer, lost).await;
}

#[tokio::test]
async fn test_key_provider_loss_first_version_in_flight_to_a_dead_service() {
    // The first version was signed and sent, the service died before it answered, and the
    // backup is gone: the loss is declared on that version, never on a second version 1.
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.resume().await.unwrap_err();
    assert!(signer.identity_doc().unwrap().is_none());
    drop(signer);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: Some(1) });
    assert_eq!((shown.version, shown.generation), (1, 1));
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().version(), 2);
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_old_signer_mid_hand_over_at_a_dead_service() {
    // A hand-over was stored, then the service died: the old signer can neither abort nor
    // take back. In place, the key-only declaration drops the hand-over and recovers.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 41).await;
    old.hand_over_to(&asks(&app.keys), confirmed())
        .await
        .unwrap();
    assert!(matches!(old.status(), SignerStatus::HandingOver { .. }));
    let install = old.install_id();
    let handed = old.identity_doc().unwrap().unwrap();
    drop(old);
    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(signer.install_id(), install);
    // Above the version the hand-over's target may have signed first.
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().version(),
        handed.version() + 2
    );
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&app.keys.app_id_bytes())
            .is_some()
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

/// An empty vault that stores nothing, as while the device is locked.
struct LockedVault;

impl SecretVault for LockedVault {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        Ok(None)
    }
    fn add(&self, _: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        Err(VaultError("locked".into()))
    }
    fn delete(&self, _: &IdentitySecret) -> Result<(), VaultError> {
        Err(VaultError("locked".into()))
    }
}

fn unreachable(path: &str) -> DispatchFault {
    DispatchFault::Unreachable {
        path: path.into(),
        after: 0,
    }
}

/// The answer to an `identity.json` the service took is lost.
fn taken_unanswered() -> DispatchFault {
    DispatchFault::LoseAnswer {
        path: "/identity".into(),
    }
}

/// A take-over that `fault`, or else a vault that stores nothing, stops: the app taking over,
/// the version handed over, and the receiving install's store.
async fn stopped_take_over(
    world: &World,
    fault: Option<DispatchFault>,
) -> (App, IdentityDoc, Arc<MemoryStore>) {
    let (mut old, _) = world.enrolled().await;
    let (app, cert) = joined(world, &mut old, 42).await;
    old.hand_over_to(&asks(&app.keys), confirmed())
        .await
        .unwrap();
    let handed = old.identity_doc().unwrap().unwrap();
    drop(old);
    let target = ReceivingApp {
        keys: app.keys.clone(),
        cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    let store = Arc::new(MemoryStore::new());
    if let Some(fault) = fault {
        world.dispatch.fail_next(fault);
    }
    let env = world.env(store.clone());
    Signer::receive_hand_over(env, &target, one_time_vault(), Arc::new(LockedVault))
        .await
        .unwrap_err();
    (app, handed, store)
}

#[tokio::test]
async fn test_key_provider_loss_receiving_install_mid_take_over_at_a_dead_service() {
    // The service died before the receiving install's first delivery was signed, before it was
    // sent, or after refusing or taking it. The install's vault is empty, and its one-time key
    // is gone. With the user's own copy of the key in the vault, the key-only declaration drops
    // the take-over, its alerts included, and recovers on that store, above the version the
    // take-over signed.
    let refused = DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    };
    for (stopped, fault, signed, alert) in [
        ("saved", Some(unreachable("/apps")), 0, None),
        ("signed", Some(unreachable("/identity")), 1, None),
        ("refused", Some(refused), 1, Some(Alert::TakeOverRefused)),
        ("taken", Some(taken_unanswered()), 1, None),
        ("won", None, 1, Some(Alert::KeyNotInstalled)),
    ] {
        let world = World::new();
        let (app, handed, store) = stopped_take_over(&world, fault).await;
        let opened = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        assert_eq!(opened.status(), SignerStatus::TakingOver, "{stopped}");
        assert_eq!(opened.alerts(), alert.as_slice(), "{stopped}");
        drop(opened);

        let identity = world.key.public();
        let records = || {
            store
                .scan(&signer_namespace(&identity), b"", None, 10)
                .unwrap()
        };
        let before = records();
        let (service, router) = picked_service(&world);
        let gone = Arc::new(OneTimeVault::default());
        let env = env_on(&world, &store, &router);
        assert_eq!(
            Signer::resume_take_over(env, identity, gone, Arc::new(LockedVault))
                .await
                .unwrap_err(),
            SignerError::HandoverKey(KeyError::Missing),
            "{stopped}"
        );
        // Until the declaration is committed, the take-over stays as it is.
        let shown = survey(&world, &store, &router).await.unwrap();
        let declare = || {
            Signer::declare_provider_loss_with_key(
                env_on(&world, &store, &router),
                world.keyring(),
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            )
        };
        *world.homeserver.down.lock().unwrap() = true;
        let failed = declare().await.unwrap_err();
        assert!(matches!(failed, SignerError::Homeserver(_)), "{failed:?}");
        *world.homeserver.down.lock().unwrap() = false;
        assert_eq!(records(), before, "{stopped}");

        let mut signer = declare().await.unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.version(), handed.version() + signed + 1, "{stopped}");
        assert!(doc.listed_cert(&app.keys.app_id_bytes()).is_some());
        assert_eq!(signer.alerts(), [], "{stopped}");
        signs_at(&world, &service, &mut signer, 1).await;
    }
}

#[tokio::test]
async fn test_key_provider_loss_signs_above_a_take_over_whose_state_does_not_read() {
    // The state holds the highest version this install signed. Where it doesn't read, the
    // take-over's delivery still shows its version, which the lost service may have taken.
    for (stopped, fault) in [
        ("signed", unreachable("/identity")),
        ("taken", taken_unanswered()),
    ] {
        let world = World::new();
        let (app, handed, store) = stopped_take_over(&world, Some(fault)).await;
        let signed = world.sent_docs().pop().unwrap();
        assert_eq!(signed.version(), handed.version() + 1, "{stopped}");
        let records = unreadable_state(&snapshot(&world, &store));
        replace(&world, &store, &records);

        let (service, router) = picked_service(&world);
        let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.version(), signed.version() + 1, "{stopped}");
        assert!(doc.listed_cert(&app.keys.app_id_bytes()).is_some());
        signs_at(&world, &service, &mut signer, 1).await;
    }
}

#[tokio::test]
async fn test_key_provider_loss_over_a_take_over_that_ended() {
    // The service lost its copy, which ended the take-over, and then died. The one-time key
    // couldn't be deleted, so the records wait to be: the declaration replaces them.
    let world = World::new();
    let (app, handed, store) = stopped_take_over(&world, Some(unreachable("/apps"))).await;
    world.dispatch.lose_identity();
    let one_time = one_time_vault();
    *one_time.failing_deletes.lock().unwrap() = true;
    let env = world.env(store.clone());
    let locked =
        Signer::resume_take_over(env, world.key.public(), one_time, Arc::new(LockedVault)).await;
    let locked = locked.unwrap_err();
    assert!(matches!(locked, SignerError::HandoverKey(_)), "{locked:?}");

    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), handed.version() + 1);
    assert!(doc.listed_cert(&app.keys.app_id_bytes()).is_some());
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_receiving_install_resumes_with_its_sealed_key_when_the_service_returns() {
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, cert) = joined(&world, &mut old, 42).await;
    old.hand_over_to(&asks(&app.keys), confirmed())
        .await
        .unwrap();
    drop(old);
    let target = ReceivingApp {
        keys: app.keys.clone(),
        cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    let store = Arc::new(MemoryStore::new());
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let empty = Arc::new(Vault(Mutex::new(None)));
    Signer::receive_hand_over(
        world.env(store.clone()),
        &target,
        one_time_vault(),
        empty.clone(),
    )
    .await
    .unwrap_err();
    let (_, router) = picked_service(&world);
    let identity = target.cert.identity();
    let remaining = || {
        store
            .scan(&signer_namespace(&identity), b"", None, 10)
            .unwrap()
    };
    let before = remaining();
    assert!(!before.is_empty());
    let error = Signer::resume_take_over(
        env_on(&world, &store, &router),
        identity,
        one_time_vault(),
        empty.clone(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    assert_eq!(before, remaining());
    assert!(matches!(
        pubky_dispatch_signer::IdentityKeyring::open(empty.clone()),
        Err(pubky_dispatch_signer::KeyError::Missing)
    ));

    let mut signer =
        Signer::resume_take_over(world.env(store), identity, one_time_vault(), empty.clone())
            .await
            .unwrap();
    assert_eq!(
        pubky_dispatch_signer::IdentityKeyring::open(empty)
            .unwrap()
            .public_key(),
        identity
    );
    let later = signer.set_record_max_age(Some(3_600)).await.unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        later.signed()
    );
}

#[tokio::test]
async fn test_key_provider_loss_service_behind_the_homeserver() {
    // The service was rolled back below the version the Homeserver publishes: the recovery at
    // the service is refused, and the provider loss builds on the Homeserver's copy, so the
    // app the later version removed stays removed.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (kept, _) = joined(&world, &mut old, 43).await;
    let (removed, _) = joined(&world, &mut old, 45).await;
    let before = world.dispatch.identity_doc().unwrap();
    old.revoke(removed.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let newest = old.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&removed.keys.app_id_bytes()).is_none());
    drop(old);
    drop(store);
    remove_file(&world, SIGNER_BACKUP_PATH);
    world.dispatch.lose_identity();
    world.dispatch.deliver_identity(&before).unwrap_or_default();
    // The service shows the older copy: the recovery there is refused.
    let at_service = Arc::new(MemoryStore::new());
    let refusal = Signer::survey_key_recovery_new(world.env(at_service), world.keyring())
        .await
        .unwrap_err();
    assert!(matches!(
        refusal,
        SignerError::Refused(Refusal::KeyRecovery(
            KeyRecoveryStop::ServiceBehind { .. } | KeyRecoveryStop::DispatchCopy
        ))
    ));
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.version, newest.version());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&removed.keys.app_id_bytes()).is_none());
    assert!(doc.listed_cert(&kept.keys.app_id_bytes()).is_some());
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_refusing_service() {
    // The account's service answers every signer read with an error it signs: no recovery at
    // the service, and the provider loss goes on elsewhere.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    for _ in 0..4 {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/apps".into(),
            code: ErrorCode::Staged,
            current: serde_json::Value::Null,
        });
    }
    let at_service = Arc::new(MemoryStore::new());
    assert_eq!(
        Signer::survey_key_recovery_new(world.env(at_service), world.keyring())
            .await
            .unwrap_err(),
        refused(KeyRecoveryStop::NotServing)
    );
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    signs_at(&world, &service, &mut signer, 1).await;
}

/// The records and the flow `store` holds, as bytes.
fn stored(world: &World, store: &MemoryStore) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let ns = signer_namespace(&world.key.public());
    (
        store.get(&ns, b"state").unwrap(),
        store.get(&ns, b"flow").unwrap(),
    )
}

fn edit_state(world: &World, store: &MemoryStore, edit: impl FnOnce(&mut serde_json::Value)) {
    let ns = signer_namespace(&world.key.public());
    let bytes = store.get(&ns, b"state").unwrap().unwrap();
    let mut state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    edit(&mut state);
    let mut batch = WriteBatch::new();
    batch
        .put(&ns, b"state".to_vec(), serde_json::to_vec(&state).unwrap())
        .unwrap();
    store.commit(batch).unwrap();
}

/// A backup holding `doc`, which lists no app, of the account the backup on the Homeserver
/// names.
fn backup_holding(world: &World, doc: &IdentityDoc) -> Vec<u8> {
    backup_of(world, doc, world.backup().account_created(), &[])
}

/// `doc` at `version` and `generation`, naming `install`, signed by the identity key.
fn signed_at(
    world: &World,
    doc: &IdentityDoc,
    version: u64,
    generation: u64,
    install: u8,
) -> IdentityDoc {
    let mut body = doc.body().clone();
    body.version = version;
    body.generation = generation;
    body.recovery_from = (generation > doc.generation()).then(|| generation - 1);
    body.signer = [install; 16];
    IdentityDoc::sign(&world.key, body).unwrap()
}

#[tokio::test]
async fn test_key_provider_loss_over_unusable_records_at_a_dead_service() {
    // The records don't read, the backup is gone and the service is dead: the declaration
    // takes what still reads, and the app, whose record is on the Homeserver, stays.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 46).await;
    drop(old);
    let ns = signer_namespace(&world.key.public());
    let mut batch = WriteBatch::new();
    batch.put(&ns, b"flow".to_vec(), b"{".to_vec()).unwrap();
    store.commit(batch).unwrap();
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&app.keys.app_id_bytes())
            .is_some()
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_on_a_backup_above_the_services_copy() {
    // A live signer's losing sibling is the backup, at a version above the service's copy:
    // the recovery at the service refuses it, and the provider loss builds on it, above
    // every version it spent.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let sibling = signed_at(&world, &doc, doc.version() + 3, doc.generation(), 7);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &sibling));
    assert!(matches!(
        Signer::survey_key_recovery_new(world.env(Arc::new(MemoryStore::new())), world.keyring())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::ServiceBehind { .. }))
    ));
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!((shown.version, shown.signer), (sibling.version(), [7; 16]));
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().version(),
        sibling.version() + 1
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_signs_above_every_version_seen() {
    // A higher version at a lower generation than the copy it builds on, another install's:
    // the recovery's version is above it too, and that install's backup doesn't stop it.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let older_generation = signed_at(&world, &doc, 9, 1, 7);
    let base = signed_at(&world, &doc, 5, 2, 8);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(base.signed()).unwrap());
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_holding(&world, &older_generation),
    );
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!((shown.version, shown.generation), (5, 2));
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: Some(2) });
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().version(), 10);
    signs_at(&world, &service, &mut signer, 2).await;
}

#[tokio::test]
async fn test_key_provider_loss_in_place_when_another_install_signs_and_the_service_dies() {
    // Another install took over, this one stopped as not named, and then the service died:
    // in place, the declaration builds on the other install's version.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    let other = world.other_install_version(&doc, [9; 16]);
    world.dispatch.deliver_identity(&other).unwrap();
    old.set_record_max_age(Some(1)).await.unwrap_err();
    assert_eq!(old.status(), SignerStatus::ManagedBy { install: [9; 16] });
    drop(old);
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/".into(),
        after: 0,
    });
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.version, other.version());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(signer.identity_doc().unwrap().unwrap().version() > other.version());
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_after_the_account_was_erased() {
    // The account was erased and the service is gone: in place, the identity recovers at
    // another service.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    old.close_account(confirmed()).await.unwrap();
    assert_eq!(old.status(), SignerStatus::Erased);
    drop(old);
    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_after_a_refused_declaration() {
    // A provider loss declared from the records was refused at its service, and its backup
    // and the Homeserver's copy are gone: the key-only declaration starts above the
    // generation that declaration sent a start for.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    let (refusing, router) = picked_service(&world);
    let mut env = world.env(store.clone());
    env.transport = router.clone();
    let mut old = Signer::open(env, world.keyring()).await.unwrap();
    refusing.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    old.declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        old.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    drop(old);
    remove_file(&world, SIGNER_BACKUP_PATH);
    remove_file(&world, IDENTITY_PATH);
    const THIRD: &str = "https://third.example";
    let third =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), THIRD);
    router.add_dispatch(THIRD, &third);
    let shown = Signer::survey_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        THIRD,
    )
    .await
    .unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: Some(2) });
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    signs_at_origin(&world, &third, &mut signer, 2, THIRD).await;
}

#[tokio::test]
async fn test_key_provider_loss_survey_changed_leaves_the_store_as_found() {
    // Between the survey and the declaration another install publishes a newer version: the
    // declaration is refused before anything is written, and the records are as found.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let (_, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    let found = stored(&world, &store);
    let newer = world.other_install_version(&doc, [9; 16]);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(newer.signed()).unwrap());
    let refusal = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(stored(&world, &store), found);
}

async fn rejects_changed_account(store_id: [u8; 16], erased: bool) {
    // Each service hosts a staged account for the same key, origin and creation.
    // One has another store ID; the other has a completed erasure in its history.
    async fn staged(store_id: [u8; 16], erased: bool) -> World {
        let mut world = World::new();
        world.dispatch = ScriptedDispatch::unenrolled_at_in_store(
            &world.key,
            SERVICE_SECRET,
            Arc::clone(&world.clock),
            DISPATCH_ORIGIN,
            store_id,
        );
        world.transport = world.dispatch.transport();
        if erased {
            world.create_staged_account().await;
            world.create_after_erasure().await;
        } else {
            world.clock.advance_ms(1000);
            world.create_staged_account().await;
        }
        world
    }

    let first = staged([1; 16], false).await;
    let original = first.signer_client(None).observe_account().await.unwrap();
    assert_eq!(original.body().created, Some(START_MS + 1000));
    let host = World::new();
    host.clock.set_ms(START_MS + 1000);
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &first.dispatch);
    let shown = Signer::survey_provider_loss_with_key(
        env_on(&host, &store, &router),
        host.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    let next = staged(store_id, erased).await;
    let observed = next.signer_client(None).observe_account().await.unwrap();
    let mut expected = original.body().clone();
    expected.store_id = store_id;
    expected.erased_at = erased.then_some(START_MS);
    assert_eq!(observed.body(), &expected);
    router.add_dispatch(DISPATCH_ORIGIN, &next.dispatch);
    let result = Signer::declare_provider_loss_with_key(
        env_on(&host, &store, &router),
        host.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await;
    assert_eq!(result.unwrap_err(), refused(KeyRecoveryStop::SurveyChanged));
    assert!(router.log().iter().all(|r| !r.ends_with("/enroll")));
    assert_eq!(stored(&host, &store), (None, None));
}

#[tokio::test]
async fn test_key_provider_loss_refuses_a_changed_store() {
    rejects_changed_account([2; 16], false).await;
}

#[tokio::test]
async fn test_key_provider_loss_refuses_a_changed_erasure() {
    rejects_changed_account([1; 16], true).await;
}

#[tokio::test]
async fn test_key_provider_loss_needs_a_provider_loss_confirmation() {
    // A confirmation of a recovery at the service carries no service picked: refused, and
    // nothing is written.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let at_service = Signer::survey_key_recovery_new(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    assert_eq!(at_service.kind, KeyRecoveryKind::AtService);
    let (_, router) = picked_service(&world);
    let refusal = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&at_service, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(stored(&world, &store), (None, None));
}

#[tokio::test]
async fn test_key_provider_loss_reads_the_old_services_newer_copy() {
    // The Homeserver publishes an older version and the backup is gone, but the account's
    // service still answers: the declaration builds on that service's newer copy.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    let (app, _) = joined(&world, &mut old, 47).await;
    let newest = old.identity_doc().unwrap().unwrap();
    drop(old);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(first.signed()).unwrap());
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.version, newest.version());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&app.keys.app_id_bytes())
            .is_some()
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_takes_a_certificate_only_the_old_service_holds() {
    // The app publishes no record on the Homeserver and the backup is gone. While the old
    // service answers, it shows the listed certificate and the app stays; with that service
    // gone, or showing another certificate, the app is approved again (Dispatch spec 12.8).
    for old_service in ["answers", "plants another", "is gone"] {
        let world = World::new();
        let (mut old, _) = world.enrolled().await;
        let (app, _) = joined(&world, &mut old, 47).await;
        let (other, other_cert) = joined(&world, &mut old, 49).await;
        drop(old);
        let id = app.keys.app_id_bytes();
        remove_file(&world, &app_record_path(&id));
        remove_file(&world, SIGNER_BACKUP_PATH);
        let (service, router) = picked_service(&world);
        if old_service != "is gone" {
            router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
        }
        if old_service == "plants another" {
            let planted = serde_json::to_value(other_cert.signed()).unwrap();
            world.dispatch.show_listed_cert(id, planted);
        }
        let stays = old_service == "answers";
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store, &router).await.unwrap();
        let fate = if stays {
            AppFate::Stays
        } else {
            AppFate::CertificateNotFound
        };
        assert!(shown.apps.contains(&(id, fate)), "{old_service}");
        let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.listed_cert(&id).is_some(), stays, "{old_service}");
        assert!(doc.listed_cert(&other.keys.app_id_bytes()).is_some());
        signs_at(&world, &service, &mut signer, 1).await;
    }
}

#[tokio::test]
async fn test_key_provider_loss_at_the_same_service_with_no_copy_elsewhere() {
    // The Homeserver lost the copy and the backup, so nothing names the service: the user
    // picks the account's own service, whose copy the declaration builds on, there.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 48).await;
    drop(old);
    remove_file(&world, IDENTITY_PATH);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    assert_eq!(
        Signer::survey_key_recovery_new(world.env(store.clone()), world.keyring())
            .await
            .unwrap_err(),
        refused(KeyRecoveryStop::NoCopy)
    );
    let shown = Signer::survey_provider_loss_with_key(
        world.env(store.clone()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: Some(1) });
    let mut signer = Signer::declare_provider_loss_with_key(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&app.keys.app_id_bytes())
            .is_some()
    );
    let dispatch = Arc::clone(&world.dispatch);
    signs_at_origin(&world, &dispatch, &mut signer, 1, DISPATCH_ORIGIN).await;
}

#[tokio::test]
async fn test_key_provider_loss_keeps_revocations_and_drops_apps() {
    // A revocation asked for in place that the dead service never took is carried out at
    // the new service, and an app the user drops in the survey is removed too.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (pending, _) = joined(&world, &mut old, 50).await;
    let (dropped, _) = joined(&world, &mut old, 52).await;
    let (kept, _) = joined(&world, &mut old, 54).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    old.revoke(pending.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap_err();
    drop(old);
    let (service, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    let fate = |app: &App| {
        shown
            .apps
            .iter()
            .find(|(id, _)| *id == app.keys.app_id_bytes())
            .unwrap()
            .1
    };
    assert!(matches!(fate(&pending), AppFate::RevocationPending { .. }));
    assert_eq!(fate(&dropped), AppFate::Stays);
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[dropped.keys.app_id_bytes()]),
    )
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&pending.keys.app_id_bytes()).is_none());
    assert!(doc.listed_cert(&dropped.keys.app_id_bytes()).is_none());
    assert!(doc.listed_cert(&kept.keys.app_id_bytes()).is_some());
    assert_eq!(doc.body().signer, signer.install_id());
    let later = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(service.identity_doc().unwrap().signed(), later.signed());
}

#[tokio::test]
async fn test_key_provider_loss_takes_removals_the_old_service_shows() {
    // The account's service shows an app revoked that no version removed: the survey says
    // so, and the version after the declaration's removes it.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (revoked, _) = joined(&world, &mut old, 56).await;
    drop(old);
    world.dispatch.revoke(revoked.keys.app_id_bytes()).unwrap();
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert!(matches!(
        shown.apps[0],
        (
            _,
            AppFate::RemovedAtDispatch {
                distrust_from: Some(_)
            }
        )
    ));
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&revoked.keys.app_id_bytes())
            .is_none()
    );
    let later = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(service.identity_doc().unwrap().signed(), later.signed());
}

#[tokio::test]
async fn test_key_provider_loss_refuses_a_copy_with_unknown_members() {
    // The copy it would build on carries a member this signer doesn't read: refused, since
    // its version would drop it; a signer that reads it declares the loss.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let mut body = doc.body().clone();
    body.version += 1;
    let plain = IdentityDoc::sign(&world.key, body).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&plain.signed().body_bytes().unwrap()).unwrap();
    value["later_member"] = 1.into();
    let signed = world.key.sign_doc(
        pubky_dispatch_core::labels::sig::IDENTITY,
        &[],
        serde_json::to_vec(&value).unwrap(),
    );
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(&signed).unwrap());
    let (_, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    assert_eq!(
        survey(&world, &store, &router).await.unwrap_err(),
        SignerError::Refused(Refusal::WrittenByLaterVersion)
    );
}

#[tokio::test]
async fn test_key_provider_loss_crash_after_its_commit_goes_on() {
    // The enrollment's answer is lost after the declaration was committed: the next run
    // sends the same enrollment and finishes.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    let (service, router) = picked_service(&world);
    service.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    lost_with_key(&world, &store, &router, &[])
        .await
        .unwrap_err();
    let mut signer = Signer::open(env_on(&world, &store, &router), world.keyring())
        .await
        .unwrap();
    assert!(matches!(signer.status(), SignerStatus::Recovering { .. }));
    signer.resume().await.unwrap();
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_twice_in_a_row() {
    // The service picked dies too, before any other install: the next declaration builds on
    // the first one's version, a generation further.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    let (_, router) = picked_service(&world);
    let first = lost_with_key(&world, &Arc::new(MemoryStore::new()), &router, &[])
        .await
        .unwrap();
    let recovered = first.identity_doc().unwrap().unwrap();
    drop(first);
    const THIRD: &str = "https://third.example";
    let third =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), THIRD);
    let router = Arc::new(Router::new());
    router.add_dispatch(THIRD, &third);
    let store = Arc::new(MemoryStore::new());
    let shown = Signer::survey_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        THIRD,
    )
    .await
    .unwrap();
    assert_eq!(shown.version, recovered.version());
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    signs_at_origin(&world, &third, &mut signer, 2, THIRD).await;
}

#[tokio::test]
async fn test_key_provider_loss_keeps_spent_epochs() {
    // The records spent epochs past every copy's: the declaration goes ahead and keeps them.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    edit_state(&world, &store, |state| state["epoch_through"] = 9.into());
    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_signs_above_its_records_behind() {
    // The records saw a newer version of their own that no source still shows: the
    // declaration's version is above it.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    edit_state(&world, &store, |state| {
        state["records_behind"] = (doc.version() + 7).into();
    });
    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().version(),
        doc.version() + 8
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_on_another_copys_version_takes_a_new_signer_id() {
    // Two copies of one install hold one signer ID, as after a device backup was put back. One
    // signed on, then the service died. The other declares the loss, whether its records saw
    // that version or not: it takes a new signer ID, writes over the first one's backup only
    // once its version won, and the first one then finds another install named (Dispatch spec
    // 12.8).
    for seen in [false, true] {
        let world = World::new();
        let (mut first, first_store) = world.enrolled().await;
        let install = first.install_id();
        let second_store = records_copy(&world, &first_store);
        let theirs = first.set_record_max_age(Some(60)).await.unwrap();
        drop(first);
        if seen {
            let env = world.env(second_store.clone());
            let mut second = Signer::open(env, world.keyring()).await.unwrap();
            second.run_due().await.unwrap_err();
            assert!(matches!(
                second.status(),
                SignerStatus::RecordsBehind { .. }
            ));
        }
        let backup = world.homeserver.file(SIGNER_BACKUP_PATH);
        let (service, router) = picked_service(&world);
        service.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        lost_with_key(&world, &second_store, &router, &[])
            .await
            .unwrap_err();
        assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), backup);
        let env = env_on(&world, &second_store, &router);
        let mut second = Signer::open(env, world.keyring()).await.unwrap();
        second.resume().await.unwrap();
        assert_ne!(second.install_id(), install, "{seen}");
        assert!(second.identity_doc().unwrap().unwrap().version() > theirs.version());
        signs_at(&world, &service, &mut second, 1).await;

        let newest = service.identity_doc().unwrap();
        router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
        let refused = Signer::restore_own(
            env_on(&world, &first_store, &router),
            world.keyring(),
            install,
            UserAction::started(),
        )
        .await
        .unwrap_err();
        let install = second.install_id();
        assert_eq!(refused, SignerError::NotNamed { install }, "{seen}");
        assert_eq!(service.identity_doc().unwrap().hash(), newest.hash());
    }
}

#[tokio::test]
async fn test_key_provider_loss_once_another_install_was_named_takes_a_new_signer_id() {
    // The records saw another install's backup, which is gone by now: the version left is the
    // one this install signed itself, but it no longer signs.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let install = old.install_id();
    let doc = old.identity_doc().unwrap().unwrap();
    let other = world.other_install_version(&doc, [9; 16]);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &other));
    old.set_record_max_age(Some(1)).await.unwrap_err();
    assert_eq!(old.status(), SignerStatus::ManagedBy { install: [9; 16] });
    assert_eq!(old.identity_doc().unwrap().unwrap().hash(), doc.hash());
    drop(old);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_ne!(signer.install_id(), install);
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_with_nothing_but_the_key_keeps_the_revocations() {
    // No copy reads anywhere, but the records still hold an App ID revoked for good: the
    // first document's enrollment names it, so the new service refuses it from the start.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 58).await;
    let install = old.install_id();
    old.revoke(app.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    drop(old);
    edit_state(&world, &store, |state| {
        state["newest"] = serde_json::Value::Null;
    });
    remove_file(&world, IDENTITY_PATH);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: None });
    assert_eq!(shown.revoked, vec![app.keys.app_id_bytes()]);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(service.kept_app_ids().contains(&app.keys.app_id_bytes()));
    assert_ne!(signer.install_id(), install);
    signs_at(&world, &service, &mut signer, START_MS / 1_000).await;
}

#[tokio::test]
async fn test_key_provider_loss_takes_a_copy_in_another_writers_encoding() {
    // The copy it builds on was written by another conforming signer, pretty-printed:
    // nothing in it is unknown, and the declaration goes ahead.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let mut body = doc.body().clone();
    body.version += 1;
    let plain = IdentityDoc::sign(&world.key, body).unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&plain.signed().body_bytes().unwrap()).unwrap();
    let signed = world.key.sign_doc(
        pubky_dispatch_core::labels::sig::IDENTITY,
        &[],
        serde_json::to_vec_pretty(&value).unwrap(),
    );
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(&signed).unwrap());
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.version, plain.version());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_reads_every_service_a_copy_names() {
    // The Homeserver shows, as its newest copy, an older version naming a former service,
    // while the backup names the service that serves the account and holds a newer version:
    // that service is read too, and the declaration builds on its copy.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    old.set_record_max_age(Some(60)).await.unwrap();
    let middle = old.identity_doc().unwrap().unwrap();
    old.set_record_max_age(Some(120)).await.unwrap();
    let newest = old.identity_doc().unwrap().unwrap();
    drop(old);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &first));
    let mut body = middle.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(
        "https://former.example",
        middle.inbox().service_key,
    );
    let former = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(former.signed()).unwrap());
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.version, newest.version());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .body()
            .record_max_age,
        Some(120)
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_takes_revocations_every_service_shows() {
    // After a first declaration moved the identity, the former service, still answering,
    // shows an app revoked that the newer copy lists: the next declaration revokes it too.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 60).await;
    drop(old);
    let former_backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let (moved_to, router) = picked_service(&world);
    let first = lost_with_key(&world, &Arc::new(MemoryStore::new()), &router, &[])
        .await
        .unwrap();
    assert!(
        first
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&app.keys.app_id_bytes())
            .is_some()
    );
    drop(first);
    world.dispatch.revoke(app.keys.app_id_bytes()).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, former_backup);
    const THIRD: &str = "https://third.example";
    let third =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), THIRD);
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &moved_to);
    router.add_dispatch(THIRD, &third);
    let store = Arc::new(MemoryStore::new());
    let shown = Signer::survey_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        THIRD,
    )
    .await
    .unwrap();
    assert_eq!(shown.generation, 2);
    assert!(matches!(
        shown.apps[0],
        (
            _,
            AppFate::RemovedAtDispatch {
                distrust_from: Some(_)
            }
        )
    ));
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&app.keys.app_id_bytes())
            .is_none()
    );
    let later = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(third.identity_doc().unwrap().signed(), later.signed());
}

#[tokio::test]
async fn test_key_provider_loss_gives_no_right_back_that_a_former_service_shows_taken() {
    // An app's time was shortened at the former service, and the identity moved from copies
    // older than that. Only the former service, still answering, shows the newer certificate.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 60).await;
    let id = app.keys.app_id_bytes();
    let files = [IDENTITY_PATH, SIGNER_BACKUP_PATH];
    let earlier = files.map(|path| world.homeserver.file(path).unwrap());
    world.clock.advance_ms(3_600_000);
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 86_400_000),
    };
    old.renew(id, change).await.unwrap();
    drop(old);
    for (path, bytes) in files.into_iter().zip(earlier) {
        world.homeserver.set(path, bytes);
    }
    let (moved_to, router) = picked_service(&world);
    let first = lost_with_key(&world, &Arc::new(MemoryStore::new()), &router, &[]).await;
    let mut first = first.unwrap();
    for age in [60, 61, 62] {
        first.set_record_max_age(Some(age)).await.unwrap();
    }
    let first = first.identity_doc().unwrap().unwrap();
    assert!(first.listed_cert(&id).is_some());
    assert!(first.version() > world.dispatch.identity_doc().unwrap().version());

    const THIRD: &str = "https://third.example";
    let third =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), THIRD);
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &moved_to);
    router.add_dispatch(THIRD, &third);
    // The copy in the backup from before the move names the former service.
    let store = Arc::new(MemoryStore::new());
    let backup = backup_holding(
        &world,
        &appless(&world, &world.dispatch.identity_doc().unwrap()),
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let env = || env_on(&world, &store, &router);
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), THIRD).await;
    let shown = shown.unwrap();
    assert_eq!(shown.generation, 2);
    assert!(shown.apps.contains(&(id, AppFate::CertificateNotFound)));
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    let declared = Signer::declare_provider_loss_with_key(env(), world.keyring(), shown).await;
    let doc = declared.unwrap().identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(third.identity_doc().unwrap().hash(), doc.hash());
}

/// `doc` as it would be without its apps.
fn appless(world: &World, doc: &IdentityDoc) -> IdentityDoc {
    let mut body = doc.body().clone();
    body.apps.clear();
    body.renewed.clear();
    IdentityDoc::sign(&world.key, body).unwrap()
}

#[tokio::test]
async fn test_key_provider_loss_binds_the_picked_services_key() {
    // The service picked answers its discovery under another key at the declaration than at
    // the survey: the declaration is refused before anything is written.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    let (first, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.service_key, first.service_key());
    let found = stored(&world, &store);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x7e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    router.add_dispatch(NEW_ORIGIN, &other);
    let refusal = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(stored(&world, &store), found);
}

#[tokio::test]
async fn test_key_provider_loss_follows_no_key_but_the_discovered_one() {
    // The service's discovery is signed with one key and its enrollment answer names another:
    // that key is not followed, and no version naming it is delivered.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    let discovered = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let answering = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x7e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let (d, a) = (Arc::clone(&discovered), Arc::clone(&answering));
    let transport = Arc::new(
        pubky_dispatch_client::transport::MockTransport::with_handler(move |request| {
            if request.path_and_query.ends_with("/account") {
                d.handle(request)
            } else {
                a.handle(request)
            }
        }),
    );
    let env = || {
        let mut env = world.env(store.clone());
        env.transport = transport.clone();
        env
    };
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), NEW_ORIGIN)
        .await
        .unwrap();
    assert_eq!(shown.service_key, discovered.service_key());
    Signer::declare_provider_loss_with_key(
        env(),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert!(answering.identity_doc().is_none());
    assert!(discovered.identity_doc().is_none());
}

#[tokio::test]
async fn test_key_provider_loss_keeps_the_version_floor_it_showed() {
    // The Homeserver showed version 9 at the survey and an older version at the declaration,
    // the copy built on unchanged: the version signed is still above 9.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let seen = signed_at(&world, &doc, 9, 1, 7);
    let base = signed_at(&world, &doc, 5, 2, 8);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &base));
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(seen.signed()).unwrap());
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!((shown.version, shown.generation), (5, 2));
    let rolled_back = signed_at(&world, &doc, 4, 1, 7);
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(rolled_back.signed()).unwrap(),
    );
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().version(), 10);
    signs_at(&world, &service, &mut signer, 2).await;
}

#[tokio::test]
async fn test_key_provider_loss_confirmation_restores_nothing() {
    // A provider loss's confirmation given to a restore is refused, though a matching backup
    // is there: the restore would sign at the old service, which the user didn't confirm.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    let (_, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    let refusal = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(stored(&world, &store), (None, None));
}

#[tokio::test]
async fn test_key_provider_loss_takes_an_earlier_time_for_a_removed_app() {
    // The copy built on removes an app from a later time than the one a backup shows the
    // user picked for its revocation: the version signed distrusts it from the earlier one.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 62).await;
    let id = app.keys.app_id_bytes();
    let picked = START_MS - 7_200_000;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    old.revoke(id, Some(picked), confirmed()).await.unwrap_err();
    old.set_record_max_age(Some(60)).await.unwrap();
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let mut body = doc.body().clone();
    body.version += 1;
    body.apps.retain(|a| a.app_id != id);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: id,
        distrust_from: START_MS,
    });
    let removing = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(removing.signed()).unwrap(),
    );
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    let removed = signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .body()
        .removed
        .clone();
    assert_eq!(
        removed
            .iter()
            .find(|r| r.app_id == id)
            .unwrap()
            .distrust_from,
        picked
    );
    signs_at(&world, &service, &mut signer, 1).await;
    let later = world.published().unwrap();
    assert_eq!(
        later
            .body()
            .removed
            .iter()
            .find(|r| r.app_id == id)
            .unwrap()
            .distrust_from,
        picked
    );
}

#[tokio::test]
async fn test_key_provider_loss_takes_the_earlier_of_a_departure_and_a_revocation() {
    // The account's service shows an app departed, then revoked later: the earlier time is
    // the one it is distrusted from.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 64).await;
    let id = app.keys.app_id_bytes();
    drop(old);
    let departed = pubky_dispatch_client::clock::Clock::now_ms(world.clock.as_ref());
    world.dispatch.leave(id).unwrap();
    world.clock.advance_ms(3_600_000);
    world.dispatch.revoke(id).unwrap_or_default();
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (_, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(
        shown.apps,
        vec![(
            id,
            AppFate::RemovedAtDispatch {
                distrust_from: Some(departed)
            }
        )]
    );
}

#[tokio::test]
async fn test_key_provider_loss_follows_a_copy_to_the_service_it_names() {
    // The Homeserver names the first service only. That service holds a newer copy naming a
    // second one, which serves a newer version still: the survey follows the copies there
    // and builds on that version.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    drop(old);
    let (second, router) = picked_service(&world);
    let moved = lost_with_key(&world, &Arc::new(MemoryStore::new()), &router, &[])
        .await
        .unwrap()
        .identity_doc()
        .unwrap()
        .unwrap();
    let mut body = first.body().clone();
    body.version = moved.version() - 1;
    body.inbox = moved.inbox().clone();
    let pointing = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.lose_identity();
    world.dispatch.deliver_identity(&pointing).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(first.signed()).unwrap());
    remove_file(&world, SIGNER_BACKUP_PATH);
    const THIRD: &str = "https://third.example";
    let third =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), THIRD);
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &second);
    router.add_dispatch(THIRD, &third);
    let store = Arc::new(MemoryStore::new());
    let shown = Signer::survey_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        THIRD,
    )
    .await
    .unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        pointing.signed()
    );
    assert_eq!((shown.version, shown.generation), (moved.version(), 2));
}

#[tokio::test]
async fn test_key_provider_loss_goes_on_past_a_service_that_flaps() {
    // The service being left shows an app revoked when it is surveyed and can't be reached
    // when the loss is declared, round after round: the declaration acts on what the user
    // confirmed, and the app is removed.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 66).await;
    let id = app.keys.app_id_bytes();
    drop(old);
    world.dispatch.revoke(id).unwrap();
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert!(matches!(
        shown.apps[0],
        (_, AppFate::RemovedAtDispatch { .. })
    ));
    router.remove(DISPATCH_ORIGIN);
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_refuses_only_what_the_user_didnt_see() {
    // A revocation the service being left shows only at the declaration is new to the user:
    // refused. Surveyed again, it is shown, and the declaration goes ahead, whatever the
    // service shows then.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 68).await;
    let id = app.keys.app_id_bytes();
    drop(old);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (service, router) = picked_service(&world);
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.apps, vec![(id, AppFate::Stays)]);
    world.dispatch.revoke(id).unwrap();
    let refusal = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, refused(KeyRecoveryStop::SurveyChanged));
    let shown = survey(&world, &store, &router).await.unwrap();
    router.remove(DISPATCH_ORIGIN);
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_takes_the_earlier_of_a_pick_and_a_services_time() {
    // The records picked a time to distrust an app from, and the service being left shows
    // it revoked at another: whichever is earlier is the one taken, in either order.
    for pick_first in [true, false] {
        let world = World::new();
        let (mut old, store) = world.enrolled().await;
        let (app, _) = joined(&world, &mut old, 70).await;
        let id = app.keys.app_id_bytes();
        let now = pubky_dispatch_client::clock::Clock::now_ms(world.clock.as_ref());
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        old.revoke(id, Some(now - 7_200_000), confirmed())
            .await
            .unwrap_err();
        drop(old);
        world.dispatch.revoke(id).unwrap();
        // The records' pick, before or after the time the service shows.
        let picked = if pick_first {
            now - 7_200_000
        } else {
            now + 1_800_000
        };
        edit_state(&world, &store, |state| {
            state["revoking"][0]["distrust_from"] = picked.into();
        });
        let expected = picked.min(now);
        let (service, router) = picked_service(&world);
        router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
        let shown = survey(&world, &store, &router).await.unwrap();
        assert_eq!(
            shown.apps,
            vec![(
                id,
                AppFate::RemovedAtDispatch {
                    distrust_from: Some(expected)
                }
            )],
            "{pick_first}"
        );
        let mut signer = Signer::declare_provider_loss_with_key(
            env_on(&world, &store, &router),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(
            doc.body()
                .removed
                .iter()
                .find(|r| r.app_id == id)
                .unwrap()
                .distrust_from,
            expected,
            "{pick_first}"
        );
        signs_at(&world, &service, &mut signer, 1).await;
    }
}

#[tokio::test]
async fn test_key_provider_loss_takes_the_later_of_the_device_and_service_clocks() {
    // With nothing but the key, the first document's generation and version come from the
    // later of the device's clock and the picked service's: a service behind the device
    // can't set them lower, and one ahead raises them.
    for skew in [-240_000_i64, 240_000] {
        let world = World::new();
        let (old, _) = world.enrolled().await;
        drop(old);
        remove_file(&world, IDENTITY_PATH);
        remove_file(&world, SIGNER_BACKUP_PATH);
        let service_time = START_MS.checked_add_signed(skew).unwrap();
        let service = ScriptedDispatch::unenrolled_at(
            &world.key,
            [0x5e; 32],
            Arc::new(pubky_dispatch_client::clock::TestClock::new(service_time)),
            NEW_ORIGIN,
        );
        let router = Arc::new(Router::new());
        router.add_dispatch(NEW_ORIGIN, &service);
        let store = Arc::new(MemoryStore::new());
        let signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        let time = START_MS.max(service_time);
        assert_eq!(doc.body().recovery_from, Some(time / 1_000), "{skew}");
        assert!(doc.version() > time * 1_000, "{skew}");
    }
}

#[tokio::test]
async fn test_key_provider_loss_starts_above_a_generation_its_records_saw() {
    // The records saw a version of their own at a later generation that no source shows any
    // more: the declaration starts above that generation.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    edit_state(&world, &store, |state| state["generation_seen"] = 4.into());
    let (service, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: Some(4) });
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    signs_at(&world, &service, &mut signer, 4).await;
}

#[tokio::test]
async fn test_key_provider_loss_reads_the_backup_a_delivery_sealed() {
    // The records don't read, the Homeserver lost the backup, but the delivery in flight kept
    // the backup it sealed, which holds a revocation the Dispatch never took: the app is
    // revoked, not signed back in.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 72).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    old.revoke(id, None, confirmed()).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.set_record_max_age(Some(60)).await.unwrap_err();
    drop(old);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let ns = signer_namespace(&world.key.public());
    let mut batch = WriteBatch::new();
    batch.put(&ns, b"state".to_vec(), b"{".to_vec()).unwrap();
    store.commit(batch).unwrap();
    let (service, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert!(matches!(
        shown.apps.iter().find(|(a, _)| *a == id).unwrap().1,
        AppFate::RevocationPending { .. }
    ));
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_with_more_revoked_ids_than_an_enrollment_carries() {
    // The records hold more App IDs revoked for good than one enrollment can name, none of
    // them listed or removed by any version: the declaration names as many as fit and goes
    // ahead, and the identity signs on.
    let world = World::new();
    let (old, store) = world.enrolled().await;
    drop(old);
    edit_state(&world, &store, |state| {
        let ids: Vec<serde_json::Value> = (0..20_000u64)
            .map(|i| {
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&(i + 1).to_be_bytes());
                serde_json::json!(id.to_vec())
            })
            .collect();
        state["tombstones"] = serde_json::Value::Array(ids);
    });
    let (service, router) = picked_service(&world);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert!(!shown.revoked.is_empty() && shown.revoked.len() < 20_000);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert_eq!(service.kept_app_ids().len(), shown.revoked.len());
    signs_at(&world, &service, &mut signer, 1).await;
}

#[tokio::test]
async fn test_key_provider_loss_refuses_a_copy_that_appears_after_a_survey_of_none() {
    // The survey found no copy anywhere; at the declaration the Homeserver shows one: it is
    // new to the user, refused, and nothing is written.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    remove_file(&world, IDENTITY_PATH);
    remove_file(&world, SIGNER_BACKUP_PATH);
    let (_, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    assert_eq!(shown.kind, KeyRecoveryKind::ProviderLoss { lost: None });
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(doc.signed()).unwrap());
    let refusal = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(refusal, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(stored(&world, &store), (None, None));
}

#[tokio::test]
async fn test_key_provider_loss_signs_above_a_version_seen_only_at_the_declaration() {
    // A higher version at a lower generation than the copy built on shows only at the
    // declaration: the base stands, and the version signed is above it.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let base = signed_at(&world, &doc, 5, 2, 8);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &base));
    remove_file(&world, IDENTITY_PATH);
    let (service, router) = picked_service(&world);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store, &router).await.unwrap();
    let seen = signed_at(&world, &doc, 9, 1, 7);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(seen.signed()).unwrap());
    let mut signer = Signer::declare_provider_loss_with_key(
        env_on(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().version(), 10);
    signs_at(&world, &service, &mut signer, 2).await;
}

#[tokio::test]
async fn test_key_provider_loss_keeps_a_declared_enrollments_revocations() {
    // An App ID revoked and purged lives only in the records; they stop reading while a
    // declaration's enrollment, naming it, is still in flight: the next declaration names
    // it too.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 74).await;
    let id = app.keys.app_id_bytes();
    old.revoke(id, None, confirmed()).await.unwrap();
    old.purge_removed(id).await.unwrap();
    drop(old);
    let (service, router) = picked_service(&world);
    let mut env = world.env(store.clone());
    env.transport = router.clone();
    let mut declaring = Signer::open(env, world.keyring()).await.unwrap();
    declaring
        .declare_provider_loss("https://unreached.example", confirmed())
        .await
        .unwrap_err();
    drop(declaring);
    let ns = signer_namespace(&world.key.public());
    let mut batch = WriteBatch::new();
    batch.put(&ns, b"state".to_vec(), b"{".to_vec()).unwrap();
    store.commit(batch).unwrap();
    remove_file(&world, SIGNER_BACKUP_PATH);
    let shown = survey(&world, &store, &router).await.unwrap();
    assert!(shown.revoked.contains(&id));
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    assert!(service.kept_app_ids().contains(&id));
    signs_at(&world, &service, &mut signer, 1).await;
}

/// The missing backup's alert on `signer`, raised by the next version.
async fn backup_missing(world: &World, signer: &mut Signer, seconds: u64) -> AlertOccurrence {
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    signer.set_record_max_age(Some(seconds)).await.unwrap();
    signer
        .alert_occurrences()
        .into_iter()
        .find(|held| held.alert == Alert::BackupMissing)
        .unwrap()
}

#[tokio::test]
async fn test_key_provider_loss_keeps_the_installs_alert_numbers() {
    // A provider loss declared with the key on the install that holds the records rebuilds
    // them for the same install: its alerts go on being numbered where they were, so an
    // occurrence cleared before is never confused with a later one.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let first = backup_missing(&world, &mut signer, 86_400).await;
    signer.clear_alert(&first).await.unwrap();
    drop(signer);
    let (_service, router) = picked_service(&world);
    let mut signer = lost_with_key(&world, &store, &router, &[]).await.unwrap();
    let later = backup_missing(&world, &mut signer, 3_600).await;
    assert_ne!(later.number, first.number);
    // The cleared occurrence's clear leaves the later one.
    signer.clear_alert(&first).await.unwrap();
    assert!(signer.alerts().contains(&Alert::BackupMissing));
}

#[tokio::test]
async fn test_key_provider_loss_restore_in_place_sends_a_taken_revocation_to_the_new_service() {
    // Install A revokes an app and the old service takes it, but the version removing it
    // isn't backed up or delivered. The old service is lost, and install B declares the
    // provider loss at a new service with the key alone, still listing the app. The user then
    // restores in place on A, and A's removal delivery fails: the revocation the old service
    // took is sent to the new service all the same, which cuts the app off there at once
    // (Dispatch spec 12.2 step 1, 12.6 step 1). The removal is still dated by the old
    // service's revocation time.
    let world = World::new();
    let (mut a, store_a) = world.enrolled().await;
    let (app, _) = joined(&world, &mut a, 60).await;
    let id = app.keys.app_id_bytes();
    // The backup write before the removal's delivery fails, so neither the old service nor
    // the backup B reads learns of the removal.
    *world.homeserver.failing_puts.lock().unwrap() = true;
    a.revoke(id, None, confirmed()).await.unwrap_err();
    *world.homeserver.failing_puts.lock().unwrap() = false;
    let revoked_at = world.dispatch.app(&id).revoked_at.unwrap();
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    drop(a);

    world.clock.advance_ms(3_600_000);
    let (service, router) = picked_service(&world);
    let store_b = Arc::new(MemoryStore::new());
    let b = lost_with_key(&world, &store_b, &router, &[]).await.unwrap();
    assert!(
        b.identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    assert!(!service.app(&id).departed);
    drop(b);

    // A finds B signing, and the user restores in place; its removal delivery fails.
    let mut a = Signer::open(env_on(&world, &store_a, &router), world.keyring())
        .await
        .unwrap();
    assert!(matches!(
        a.run_due().await.unwrap_err(),
        SignerError::NotNamed { .. }
    ));
    service.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    let restored = a.restore(confirmed()).await.unwrap();
    assert_eq!(restored.inbox().url, NEW_ORIGIN);
    a.run_due().await.unwrap_err();
    assert!(service.app(&id).departed);
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());

    a.run_due().await.unwrap();
    let removal = service.identity_doc().unwrap();
    let removed = removal
        .body()
        .removed
        .iter()
        .find(|r| r.app_id == id)
        .unwrap();
    assert_eq!(removed.distrust_from, revoked_at);
    assert!(service.app(&id).revoked_at.unwrap() > revoked_at);
}

#[tokio::test]
async fn test_key_provider_loss_at_the_same_service_restore_in_place_sends_a_taken_revocation_again()
 {
    // Install A revokes an app and the service takes it, but the run stops before the
    // removal is signed. The service's database is set back to before the revocation, and
    // install B declares the provider loss at the same service with the key alone, still
    // listing the app. A adopts B's version and stops; the user restores in place on A, and
    // A's removal delivery fails. The revocation was taken at the generation before, so it
    // is sent again, and the service cuts the app off in that run (Dispatch spec 12.2 step 1,
    // 12.6 step 1).
    let world = World::new();
    let (mut a, store_a) = world.enrolled().await;
    let (app, _) = joined(&world, &mut a, 62).await;
    let id = app.keys.app_id_bytes();
    // `GET /apps`, then `POST /apps/{app_id}/revoke` go through; the read after them fails.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 2,
    });
    a.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    drop(a);

    world.dispatch.forget_removal(id);
    let store_b = Arc::new(MemoryStore::new());
    let shown = Signer::survey_provider_loss_with_key(
        world.env(store_b.clone()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    let b = Signer::declare_provider_loss_with_key(
        world.env(store_b),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert!(
        b.identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    assert!(!world.dispatch.app(&id).departed);
    drop(b);

    let mut a = Signer::open(world.env(store_a), world.keyring())
        .await
        .unwrap();
    assert!(matches!(
        a.run_due().await.unwrap_err(),
        SignerError::NotNamed { .. }
    ));
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    a.restore(confirmed()).await.unwrap();
    // The alert no longer says the Dispatch took it: the generation it was taken at is gone.
    let pending = |at_dispatch| Alert::RevocationPending {
        app_id: id,
        at_dispatch,
    };
    assert!(a.alerts().contains(&pending(false)));
    assert!(!a.alerts().contains(&pending(true)));
    a.run_due().await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
}

/// A copy of the signer's records in `store`, as a device restored from an older copy holds.
fn records_copy(world: &World, store: &MemoryStore) -> Arc<MemoryStore> {
    let ns = signer_namespace(&world.key.public());
    let copy = Arc::new(MemoryStore::new());
    let mut batch = WriteBatch::new();
    for (key, value) in store.scan(&ns, b"", None, u32::MAX).unwrap() {
        batch.put(&ns, key, value).unwrap();
    }
    copy.commit(batch).unwrap();
    copy
}

/// `app`'s revocation is asked for while the Dispatch can't be reached, and these records are
/// kept. Later the revocation is taken, and the version removing `app` backed up but not
/// delivered. The provider loss declared with the key alone over the kept records builds on
/// that backup, and the new service can't be reached at `path`: no Dispatch took the removal,
/// so the alert about `app` stays, also once the records are opened again. The recovery's
/// version, once delivered, completes the revocation and the alert goes (Dispatch spec 12.2,
/// 12.6 step 1).
async fn key_provider_loss_over_an_undelivered_removal(path: &str) {
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut old, 74).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    old.revoke(id, None, confirmed()).await.unwrap_err();
    drop(old);
    let kept = records_copy(&world, &store);
    let mut old = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.run_due().await.unwrap_err();
    drop(old);
    assert!(world.backup().identity_doc().listed_cert(&id).is_none());
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    let pending = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { app_id, .. } if *app_id == id))
    };
    let (service, router) = picked_service(&world);
    service.fail_next(DispatchFault::Unreachable {
        path: path.into(),
        after: 0,
    });
    lost_with_key(&world, &kept, &router, &[])
        .await
        .unwrap_err();
    let mut signer = Signer::open(env_on(&world, &kept, &router), world.keyring())
        .await
        .unwrap();
    assert!(matches!(signer.status(), SignerStatus::Recovering { .. }));
    assert!(pending(&signer), "{:?}", signer.alerts());
    signer.resume().await.unwrap();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_none());
    assert!(!pending(&signer), "{:?}", signer.alerts());
}

#[tokio::test]
async fn test_key_provider_loss_keeps_a_revocation_alert_until_its_removal_is_delivered() {
    key_provider_loss_over_an_undelivered_removal("/identity").await;
}

#[tokio::test]
async fn test_key_provider_loss_keeps_a_revocation_alert_when_its_enrollment_fails() {
    key_provider_loss_over_an_undelivered_removal("/enroll").await;
}

/// The service at the account's own origin started empty: the same key, another store.
fn emptied(world: &World, store_id: u8) -> Arc<ScriptedDispatch> {
    world.clock.advance_ms(1_000);
    ScriptedDispatch::unenrolled_at_in_store(
        &world.key,
        SERVICE_SECRET,
        Arc::clone(&world.clock),
        DISPATCH_ORIGIN,
        [store_id; 16],
    )
}

/// The install of `store` declares the loss with the key at the account's own origin, where
/// `service` answers.
async fn lost_at_its_origin(
    world: &World,
    store: &Arc<MemoryStore>,
    service: &Arc<ScriptedDispatch>,
) -> Result<Signer, SignerError> {
    let env = || {
        let mut env = world.env(store.clone());
        env.transport = service.transport();
        env
    };
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), DISPATCH_ORIGIN);
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&shown.await?, &[]);
    Signer::declare_provider_loss_with_key(env(), world.keyring(), shown).await
}

/// An earlier account that came back at its service after the install of `starter` had started
/// the account again there, generations below that start.
struct CameBack {
    world: World,
    /// The version the account serves, whose install's store is `old`.
    held: IdentityDoc,
    old: Arc<MemoryStore>,
    /// The start the emptied service took.
    start: IdentityDoc,
    starter: Arc<MemoryStore>,
    /// The newest generation and version signed.
    newest: (u64, u64),
}

/// The service starts empty and an install starts the account again there; of that start only
/// `written` reached the Homeserver, the signer backup or `identity.json`. A `second` start at
/// a service emptied once more stops at its delivery. Then the operator brings the first
/// account back with its mark.
async fn earlier_account_came_back(written: &str, second: bool) -> CameBack {
    let world = World::new();
    let (mut signer, old) = world.enrolled().await;
    joined(&world, &mut signer, 7).await;
    drop(signer);
    let held = world.dispatch.identity_doc().unwrap();
    let unwritten = match written {
        SIGNER_BACKUP_PATH => IDENTITY_PATH,
        _ => SIGNER_BACKUP_PATH,
    };
    let before = world.homeserver.file(unwritten).unwrap();
    let starter = Arc::new(MemoryStore::new());
    let signer = lost_at_its_origin(&world, &starter, &emptied(&world, 0xe1)).await;
    let start = signer.unwrap().identity_doc().unwrap().unwrap();
    assert_eq!(start.generation(), held.generation() + 1);
    world.homeserver.set(unwritten, before);
    let mut newest = (start.generation(), start.version());
    if second {
        let again = emptied(&world, 0xe2);
        again.fail_next(unreachable("/identity"));
        let backup = world.homeserver.file(SIGNER_BACKUP_PATH);
        let cut_off = lost_at_its_origin(&world, &starter, &again).await;
        cut_off.unwrap_err();
        // Only its own records show it: the backup waits for a delivery that is taken.
        let flow = stored(&world, &starter).1.unwrap();
        let flow: serde_json::Value = serde_json::from_slice(&flow).unwrap();
        let signed = serde_json::from_value(flow["Deliver"]["doc"].clone()).unwrap();
        let signed = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
        assert!(signed.version() > start.version());
        assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), backup);
        newest = (signed.generation(), signed.version());
    }
    world.clock.advance_ms(1_000);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), held.hash());
    CameBack {
        world,
        held,
        old,
        start,
        starter,
        newest,
    }
}

/// The install of `store` declares the loss at the account that came back: the service takes
/// the generation after the newest one, readers of the start take the version as a later one,
/// and the install signs on (Dispatch wire 3.3; Dispatch spec 12.8).
async fn declares_where_it_came_back(back: &CameBack, store: &Arc<MemoryStore>, case: &str) {
    let declared = lost_at_its_origin(&back.world, store, &back.world.dispatch).await;
    let mut signer = declared.unwrap_or_else(|error| panic!("{case}: {error:?}"));
    signs_past_the_start(back, &mut signer, case).await;
}

async fn signs_past_the_start(back: &CameBack, signer: &mut Signer, case: &str) {
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.generation() > back.newest.0, "{case}");
    assert!(doc.version() > back.newest.1, "{case}");
    back.start.check_successor(&doc).unwrap();
    let lost = doc.generation() - 1;
    signs_at_origin(
        &back.world,
        &back.world.dispatch,
        signer,
        lost,
        DISPATCH_ORIGIN,
    )
    .await;
}

#[tokio::test]
async fn test_key_provider_loss_above_a_start_only_its_install_knows() {
    for second in [false, true] {
        let back = earlier_account_came_back(SIGNER_BACKUP_PATH, second).await;
        let case = format!("second start: {second}");
        declares_where_it_came_back(&back, &back.starter, &case).await;
    }
}

#[tokio::test]
async fn test_key_provider_loss_above_a_start_the_homeserver_shows() {
    for case in ["the old install", "the starter", "a new one"] {
        let back = earlier_account_came_back(IDENTITY_PATH, false).await;
        let store = match case {
            "the old install" => Arc::clone(&back.old),
            "the starter" => Arc::clone(&back.starter),
            _ => Arc::new(MemoryStore::new()),
        };
        declares_where_it_came_back(&back, &store, case).await;
    }
}

#[tokio::test]
async fn test_key_provider_loss_goes_on_with_a_start_generations_above_the_service() {
    // The start two generations above the account that came back stops at its delivery. The
    // service still serves the earlier generation, whose copy counts as none until it takes
    // the version: the declaring install goes on with it. The backup is still the one from
    // before (Dispatch spec 12.8), so a new install declares the loss once more.
    for on in ["a new install", "the declaring install"] {
        let back = earlier_account_came_back(SIGNER_BACKUP_PATH, false).await;
        let world = &back.world;
        world.dispatch.fail_next(unreachable("/identity"));
        let backup = world.homeserver.file(SIGNER_BACKUP_PATH);
        let cut_off = lost_at_its_origin(world, &back.starter, &world.dispatch).await;
        cut_off.unwrap_err();
        assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), backup, "{on}");
        let served = world.dispatch.identity_doc().unwrap();
        assert_eq!(served.hash(), back.held.hash(), "{on}");

        let store = match on {
            "a new install" => Arc::new(MemoryStore::new()),
            _ => Arc::clone(&back.starter),
        };
        let env = world.env(store.clone());
        let taken = Signer::take_over_signing(env, world.keyring(), UserAction::started()).await;
        if on == "a new install" {
            let behind = |error: &SignerError| {
                matches!(
                    error,
                    SignerError::Refused(Refusal::KeyRecovery(
                        KeyRecoveryStop::ServiceBehind { .. }
                    ))
                )
            };
            assert!(taken.as_ref().is_err_and(behind), "{on}: {taken:?}");
            declares_where_it_came_back(&back, &store, on).await;
            continue;
        }
        let taken = taken.unwrap_or_else(|error| panic!("{on}: {error:?}"));
        let mut signer = taken.signer;
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.generation(), back.held.generation() + 2, "{on}");
        signs_past_the_start(&back, &mut signer, on).await;
    }
}

/// An install that signed at generation 1, with its backup, started the account again at its
/// service, emptied. The service took that start, and no write reached the Homeserver: the
/// install owes the backup of its new generation, or that of a version `signed_since` too,
/// over the good one of the generation before.
struct OwesItsBackup {
    world: World,
    store: Arc<MemoryStore>,
    app: [u8; 16],
    service: Arc<ScriptedDispatch>,
    /// The version the service holds, of generation 2.
    start: IdentityDoc,
    /// `identity.json` and the backup, both of generation 1.
    files: [Option<Vec<u8>>; 2],
}

fn on_homeserver(world: &World) -> [Option<Vec<u8>>; 2] {
    [IDENTITY_PATH, SIGNER_BACKUP_PATH].map(|path| world.homeserver.file(path))
}

impl OwesItsBackup {
    async fn new(signed_since: bool) -> Self {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let install = signer.install_id();
        let (app, _) = joined(&world, &mut signer, 7).await;
        drop(signer);
        let files = on_homeserver(&world);
        let service = emptied(&world, 0xe1);
        *world.homeserver.failing_puts.lock().unwrap() = true;
        let started = lost_at_its_origin(&world, &store, &service).await;
        assert!(matches!(started, Err(SignerError::Homeserver(_))));
        let case = Self {
            app: app.keys.app_id_bytes(),
            start: service.identity_doc().unwrap(),
            world,
            store,
            service,
            files,
        };
        if signed_since {
            let mut signer = case.open_at(&case.service).await;
            let signed = signer.set_record_max_age(Some(60)).await;
            assert!(matches!(signed, Err(SignerError::Homeserver(_))));
        }
        *case.world.homeserver.failing_puts.lock().unwrap() = false;
        let good = case.world.backup();
        for (doc, generation) in [(good.identity_doc(), 1), (&case.start, 2)] {
            assert_eq!(doc.generation(), generation);
            assert_eq!(doc.body().signer, install);
        }
        assert!(on_homeserver(&case.world) == case.files);
        case.world.clock.advance_ms(1_000);
        case
    }

    /// The install's signer, opened again where `service` answers.
    async fn open_at(&self, service: &Arc<ScriptedDispatch>) -> Signer {
        let mut env = self.world.env(self.store.clone());
        env.transport = service.transport();
        Signer::open(env, self.world.keyring()).await.unwrap()
    }
}

#[tokio::test]
async fn test_key_provider_loss_leaves_its_own_backup_of_the_account_that_came_back() {
    // The operator had the earlier account back, and the install that started the account again
    // runs before any other took over. It asks the service before it writes over its own backup
    // of the generation before, so that one stays and the account can be signed for with the
    // key: on a new device, or by that install once its user has it take over.
    for signed_since in [false, true] {
        for next in ["a new device", "the one that started"] {
            let label = format!("signed since: {signed_since}, then {next}");
            let case = OwesItsBackup::new(signed_since).await;
            let world = &case.world;
            for _ in 0..2 {
                let mut signer = case.open_at(&world.dispatch).await;
                for stopped in [signer.resume().await, signer.run_due().await.map(drop)] {
                    let stopped = stopped.unwrap_err();
                    assert!(
                        matches!(&stopped, SignerError::Dispatch(e) if e.is_creation_conflict()),
                        "{label}: {stopped:?}"
                    );
                }
                assert!(on_homeserver(world) == case.files, "{label}");
            }

            let store = match next {
                "a new device" => Arc::new(MemoryStore::new()),
                _ => Arc::clone(&case.store),
            };
            let env = world.env(store.clone());
            let taken = Signer::take_over_signing(env, world.keyring(), UserAction::started());
            let taken = taken.await;
            let mut signer = if next == "a new device" {
                let taken = taken.unwrap_or_else(|error| panic!("{label}: {error:?}"));
                assert_eq!(taken.cut_off, [] as [[u8; 16]; 0], "{label}");
                taken.signer
            } else {
                // Its records saw a later generation than the service has.
                assert!(
                    matches!(
                        taken,
                        Err(SignerError::Refused(Refusal::KeyRecovery(
                            KeyRecoveryStop::ServiceBehind { .. }
                        )))
                    ),
                    "{label}: {taken:?}"
                );
                let declared = lost_at_its_origin(world, &store, &world.dispatch).await;
                declared.unwrap_or_else(|error| panic!("{label}: {error:?}"))
            };
            let doc = signer.identity_doc().unwrap().unwrap();
            assert!(doc.listed_cert(&case.app).is_some(), "{label}");
            signs_on(world, &mut signer).await;
        }
    }
}

#[tokio::test]
async fn test_key_provider_loss_leaves_its_own_backup_of_a_generation_that_came_back() {
    // As above, where the service kept the account over the loss: it went back to an earlier
    // copy of its database, so the account and its creation are the same and only the
    // generation tells.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    joined(&world, &mut signer, 7).await;
    drop(signer);
    let held = world.dispatch.identity_doc().unwrap();
    let (files, created) = (on_homeserver(&world), world.dispatch.created());
    *world.homeserver.failing_puts.lock().unwrap() = true;
    let started = lost_at_its_origin(&world, &store, &world.dispatch).await;
    assert!(matches!(started, Err(SignerError::Homeserver(_))));
    *world.homeserver.failing_puts.lock().unwrap() = false;
    let start = world.dispatch.identity_doc().unwrap();
    assert_eq!(start.generation(), held.generation() + 1);
    assert_eq!(start.body().signer, held.body().signer);
    assert_eq!(world.dispatch.created(), created);

    world.dispatch.set_back_to(&held);
    let env = world.env(store.clone());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    for _ in 0..2 {
        let stopped = signer.resume().await.unwrap_err();
        assert!(
            matches!(&stopped, SignerError::Alarm(Alert::Rollback { version, .. })
                if *version == Some(held.version())),
            "{stopped:?}"
        );
        assert!(on_homeserver(&world) == files);
    }
    // The backup is still the one of the version served, so a new device can go on from it.
    let env = world.env(Arc::new(MemoryStore::new()));
    let shown = Signer::survey_key_recovery_new(env, world.keyring()).await;
    assert_eq!(shown.unwrap().backup, BackupFound::Matches);
}

#[tokio::test]
async fn test_key_provider_loss_writes_its_backup_over_its_own_earlier_one() {
    // The service still holds the start: the next run writes the backup it owes, or, where the
    // service can't be asked then, the first run that can. From then on a version asks no more
    // than before the loss.
    for answers in [true, false] {
        for signed_since in [false, true] {
            let label = format!("answers: {answers}, signed since: {signed_since}");
            let case = OwesItsBackup::new(signed_since).await;
            let world = &case.world;
            let mut signer = case.open_at(&case.service).await;
            if !answers {
                // A version not delivered yet stops there. For one that is, the backup waits and
                // the publication asks once more.
                for _ in 0..=u8::from(!signed_since) {
                    case.service.fail_next(unreachable("/apps"));
                }
                signer.resume().await.unwrap_err();
                assert!(on_homeserver(world) == case.files, "{label}");
                let owed = signer.alerts().contains(&Alert::BackupNotWritten);
                assert!(owed, "{label}");
                drop(signer);
                signer = case.open_at(&case.service).await;
            }
            signer.resume().await.unwrap();
            let doc = signer.identity_doc().unwrap().unwrap();
            let signed = case.start.version() + u64::from(signed_since);
            assert_eq!((doc.generation(), doc.version()), (2, signed), "{label}");
            assert_eq!(world.backup().identity_doc().hash(), doc.hash(), "{label}");
            assert_eq!(world.published().unwrap().hash(), doc.hash(), "{label}");
            assert!(!signer.alerts().contains(&Alert::BackupNotWritten));

            // One read before it is signed, one before it is published.
            drop(signer);
            let mut env = world.env(case.store.clone());
            let transport = case.service.transport();
            env.transport = transport.clone();
            let mut signer = Signer::open(env, world.keyring()).await.unwrap();
            signer.set_record_max_age(Some(3_600)).await.unwrap();
            let asked = transport.requests();
            let asked = asked.iter().filter(|r| r.path_and_query.ends_with("/apps"));
            assert_eq!(asked.count(), 2, "{label}");
        }
    }
}
