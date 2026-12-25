//! Recovering with the identity key alone against the scripted Dispatch (Dispatch spec 12.8;
//! Dispatch wire 3.13 "Restoring"): the backup missing, unreadable, stale, or a losing
//! delivery's, on a new device, in place and over unusable records; each case ends with the
//! recovering install named and signing on. Then the rules that hold it back, what it keeps,
//! and its crash points.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::{KeyValue, MemoryStore, StateStore, WriteBatch};
use pubky_dispatch_client::testing::{
    DISPATCH_ORIGIN, Fault as DispatchFault, Router, ScriptedDispatch,
};
use pubky_dispatch_client::transport::{MockTransport, Response};
use pubky_dispatch_client::{ClientError, StoreError};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, IDENTITY_PATH, IdentityDoc, RemovedApp, SIGNER_BACKUP_PATH,
    app_record_path,
};
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    Alert, AppFate, BackupFound, KeyRecoveryConfirmed, KeyRecoveryStop, KeyRecoverySurvey,
    RecordsDiscarded, Refusal, Signer, SignerError, SignerStatus, Source, UserConfirmed,
};

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

fn refused(stop: KeyRecoveryStop) -> SignerError {
    SignerError::Refused(Refusal::KeyRecovery(stop))
}

/// The survey of a recovery on the store `store`, which holds no usable records.
async fn survey(world: &World, store: &Arc<MemoryStore>) -> Result<KeyRecoverySurvey, SignerError> {
    Signer::survey_key_recovery_new(world.env(store.clone()), world.keyring()).await
}

/// A new install on a store of its own, recovered with the key alone once the user saw the
/// survey, dropping `dropped`.
async fn recovered(world: &World, dropped: &[[u8; 16]]) -> Result<Signer, SignerError> {
    let store = Arc::new(MemoryStore::new());
    let shown = survey(world, &store).await?;
    Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, dropped),
    )
    .await
}

/// A new install on a store of its own, restored from the backup.
async fn restored(world: &World) -> Result<Signer, SignerError> {
    Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
}

/// In place: the survey, then the restore under its confirmation.
async fn recovered_in_place(signer: &mut Signer) -> Result<IdentityDoc, SignerError> {
    let shown = signer.survey_key_recovery().await?;
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
}

/// A racing delivery won and its owed backup write failed: an install restored on another
/// device, then lost. The backup is the one it restored from; the Dispatch and the Homeserver
/// hold its version.
async fn racer_won_and_lost(world: &World) -> [u8; 16] {
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let racer = restored(world).await.unwrap();
    let install = racer.install_id();
    assert!(racer.alerts().contains(&Alert::BackupNotWritten));
    drop(racer);
    *world.homeserver.failing_path.lock().unwrap() = None;
    install
}

/// A backup holding `doc` and `revoked`, of the account the backup on the Homeserver names.
fn backup_holding(world: &World, doc: &IdentityDoc, revoked: &[[u8; 16]]) -> Vec<u8> {
    backup_of(world, doc, world.backup().account_created(), revoked)
}

#[tokio::test]
async fn test_key_recovery_new_device_after_a_racer_lost_its_backup() {
    // The original sequence of the lock-out: an install restored on another device wins its
    // delivery, its backup write fails, and it is lost. The backup is stale, so a restore is
    // refused; the recovery with the key alone builds on the racer's version.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    let before = first.identity_doc().unwrap().unwrap();
    drop(first);
    let racer = racer_won_and_lost(&world).await;
    // The app's certificate is in the stale backup only.
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(&app_record_path(&app.keys.app_id_bytes()));
    assert_eq!(
        restored(&world).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.signer, racer);
    assert_eq!(shown.version, before.version() + 1);
    assert_eq!(
        shown.backup,
        BackupFound::Stale {
            version: before.version()
        }
    );
    assert_eq!(shown.apps, [(app.keys.app_id_bytes(), AppFate::Stays)]);
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), before.version() + 2);
    assert_eq!(doc.body().apps, before.body().apps);
    assert_eq!(doc.generation(), before.generation());
    assert_eq!(doc.data_epoch(), before.data_epoch());
    // Its backup, written once it won.
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
    signs_on(&world, &mut signer).await;
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_key_recovery_in_place_after_a_racer_lost_its_backup() {
    // The install the racer took over from is not named; its restore finds the backup stale,
    // and the recovery in place makes it the signer again, under a new signer ID.
    let world = World::new();
    let (mut first, memory) = world.enrolled().await;
    joined(&world, &mut first, 3).await;
    let install = first.install_id();
    drop(first);
    let racer = racer_won_and_lost(&world).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed { install: racer }
    );
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    let doc = recovered_in_place(&mut signer).await.unwrap();
    assert_eq!(doc.body().signer, signer.install_id());
    assert_ne!(signer.install_id(), install);
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_waits_to_check_a_backup_its_service_cant_answer_for() {
    // The backup is good, and `GET /apps` is answered with a server error the install can't
    // check, as a service without trusted time answers while it changes its key: the
    // confirmed recovery doesn't go on without the backup, which would lose what only the
    // backup holds. The same call restores from it afterwards (Dispatch spec 10.1, 12.8).
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (x, _) = joined(&world, &mut first, 3).await;
    let before = first.identity_doc().unwrap().unwrap();
    drop(first);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    world.dispatch.fail_next(DispatchFault::ErrorSignedWith {
        path: "/apps".into(),
        code: ErrorCode::Unavailable,
        secret: OTHER_KEY,
    });
    let error = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        confirmation.clone(),
    )
    .await
    .unwrap_err();
    assert!(unavailable_for_now(&error), "{error:?}");
    assert!(records(&world, &store).is_empty());
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x.keys.app_id_bytes(), &before).await;
}

/// An answer of `status` that carries no signature, as an intermediary gives.
fn unsigned(status: u16) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: b"{}".to_vec(),
    }
}

#[tokio::test]
async fn test_key_recovery_keeps_a_backup_through_unsigned_answers() {
    // The backup is good, and an intermediary answers for the service, `GET /apps` alone or
    // every call. Nobody signed that answer, so it says nothing about the backup, whatever its
    // status: the confirmed recovery doesn't go on without it, and the same call restores
    // from it once the service answers (Dispatch spec 12.8, Dispatch wire 3.13).
    for (status, every_call) in [(403, false), (404, false), (429, false), (200, false)]
        .into_iter()
        .chain([(403, true), (404, true)])
    {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let (x, _) = joined(&world, &mut first, 3).await;
        let before = first.identity_doc().unwrap().unwrap();
        drop(first);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let mut env = world.env(store.clone());
        let dispatch = Arc::clone(&world.dispatch);
        env.transport = Arc::new(MockTransport::with_handler(move |request| {
            if every_call || request.path_and_query.ends_with("/apps") {
                return Ok(unsigned(status));
            }
            dispatch.handle(request)
        }));
        let error = Signer::restore_new(env, world.keyring(), confirmation.clone())
            .await
            .unwrap_err();
        assert!(
            dispatch_error(
                &error,
                |e| matches!(e, ClientError::BadServiceSignature { status: got } if *got == status)
            ),
            "{status}, {every_call}: {error:?}"
        );
        assert!(records(&world, &store).is_empty());
        let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
            .await
            .unwrap();
        restored_from_the_backup(&world, &mut signer, x.keys.app_id_bytes(), &before).await;
    }
}

#[tokio::test]
async fn test_key_recovery_past_a_backup_naming_its_services_earlier_key() {
    // The service changed its key and the account followed, but the Homeserver holds the
    // backup and the `identity.json` from before. The answer to `GET /apps` doesn't verify
    // under the key both name, and the account discovery verifies under another: the
    // confirmed recovery goes on without the backup, which nothing could check any more
    // (Dispatch spec 12.8, Dispatch wire 3.13).
    let world = World::new();
    let (first, store) = world.enrolled().await;
    let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let published = world.homeserver.file(IDENTITY_PATH).unwrap();
    drop(first);
    let current = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x6e; 32],
        Arc::clone(&world.clock),
        DISPATCH_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &current);
    let mut signer = Signer::open(routed(&world, &store, &router), world.keyring())
        .await
        .unwrap();
    let before = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    drop(signer);
    assert_eq!(before.inbox().service_key, current.service_key());

    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    world.homeserver.set(IDENTITY_PATH, published);
    let store = Arc::new(MemoryStore::new());
    let shown = Signer::survey_key_recovery_new(routed(&world, &store, &router), world.keyring())
        .await
        .unwrap();
    assert_eq!(shown.backup, BackupFound::Stale { version: 1 });
    let signer = Signer::restore_new(
        routed(&world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(recovered.inbox(), before.inbox());
    assert_eq!(recovered.version(), before.version() + 1);
    assert_eq!(current.identity_doc().unwrap().hash(), recovered.hash());
}

#[tokio::test]
async fn test_key_recovery_over_a_losing_siblings_backup() {
    // The live install removes an app, from a time the user picked, writing its backup
    // first; its delivery doesn't arrive, and a racer's version lands at the Dispatch on the
    // same base. The backup on the Homeserver is that losing sibling, the racer is lost
    // before its own backup, and so is the live install. The picked time is kept.
    let world = World::new();
    let (mut live, _) = world.enrolled().await;
    let (keep, _) = joined(&world, &mut live, 3).await;
    let (gone, _) = joined(&world, &mut live, 5).await;
    let base = live.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let picked = START_MS - 86_400_000;
    live.revoke(gone.keys.app_id_bytes(), Some(picked), confirmed())
        .await
        .unwrap_err();
    drop(live);
    let racing = world.other_install_version(&base, [7; 16]);
    world.dispatch.deliver_identity(&racing).unwrap();
    let sibling = world.backup();
    assert_eq!(sibling.identity_doc().version(), racing.version());
    assert_ne!(sibling.identity_doc().hash(), racing.hash());
    assert_eq!(
        restored(&world).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert!(shown.apps.contains(&(
        gone.keys.app_id_bytes(),
        AppFate::RemovedAtDispatch {
            distrust_from: Some(picked)
        }
    )));
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    // The recovery's version, on the racer's, then the removal.
    assert!(
        world
            .sent_docs()
            .iter()
            .any(|doc| doc.version() == racing.version() + 1
                && doc.body().signer == signer.install_id()
                && doc.body().apps == racing.body().apps)
    );
    let newest = signer.identity_doc().unwrap().unwrap();
    let removed: Vec<_> = newest
        .body()
        .removed
        .iter()
        .map(|r| (r.app_id, r.distrust_from))
        .collect();
    assert_eq!(removed, [(gone.keys.app_id_bytes(), picked)]);
    assert!(newest.listed_cert(&keep.keys.app_id_bytes()).is_some());
    signs_on(&world, &mut signer).await;
}

/// An identity with two apps, `kept` whose record is on the Homeserver and `lost` whose
/// record isn't and whose certificate the service doesn't show, and its first install dropped.
async fn two_apps(world: &World) -> (App, App, IdentityDoc) {
    let (kept, unpublished, doc) = one_unpublished(world).await;
    withhold_certificate(world, unpublished.keys.app_id_bytes());
    (kept, unpublished, doc)
}

/// Two apps joined, the second of which publishes no record on the Homeserver, with the
/// newest version.
async fn one_unpublished(world: &World) -> (App, App, IdentityDoc) {
    let (mut first, _) = world.enrolled().await;
    let (kept, _) = joined(world, &mut first, 3).await;
    let (lost, _) = joined(world, &mut first, 5).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(&app_record_path(&lost.keys.app_id_bytes()));
    let doc = first.identity_doc().unwrap().unwrap();
    drop(first);
    (kept, lost, doc)
}

#[tokio::test]
async fn test_key_recovery_with_the_backup_missing_corrupt_or_rolled_back() {
    for backup in ["missing", "corrupt", "rolled back"] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let older = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        let (kept, _) = joined(&world, &mut first, 3).await;
        let (lost, _) = joined(&world, &mut first, 5).await;
        withhold_certificate(&world, lost.keys.app_id_bytes());
        let before = first.identity_doc().unwrap().unwrap();
        drop(first);
        let refusal = match backup {
            "missing" => {
                world
                    .homeserver
                    .files
                    .lock()
                    .unwrap()
                    .remove(SIGNER_BACKUP_PATH);
                Refusal::NoBackup
            }
            "corrupt" => {
                world.homeserver.set(SIGNER_BACKUP_PATH, b"{}".to_vec());
                Refusal::UnreadableBackup
            }
            _ => {
                world.homeserver.set(SIGNER_BACKUP_PATH, older.clone());
                Refusal::StaleBackup
            }
        };
        assert_eq!(
            restored(&world).await.unwrap_err(),
            refusal.into(),
            "{backup}"
        );
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        let found = match backup {
            "missing" => BackupFound::Missing,
            "corrupt" => BackupFound::Unreadable,
            _ => BackupFound::Stale { version: 1 },
        };
        assert_eq!(shown.backup, found, "{backup}");
        assert_eq!(
            shown.apps,
            [
                (kept.keys.app_id_bytes(), AppFate::Stays),
                (lost.keys.app_id_bytes(), AppFate::CertificateNotFound)
            ],
            "{backup}"
        );
        let mut signer = Signer::restore_new(
            world.env(store),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap();
        // The recovery's version, the copy's content, then the one that removes the app whose
        // certificate wasn't found, revoked at the Dispatch first.
        let sent = world.sent_docs();
        let recovery = &sent[sent.len() - 2];
        assert_eq!(recovery.body().apps, before.body().apps, "{backup}");
        assert_eq!(recovery.body().signer, signer.install_id());
        let newest = signer.identity_doc().unwrap().unwrap();
        assert!(newest.listed_cert(&kept.keys.app_id_bytes()).is_some());
        assert!(newest.listed_cert(&lost.keys.app_id_bytes()).is_none());
        assert_eq!(newest.body().removed.len(), 1);
        assert!(
            world
                .dispatch
                .app(&lost.keys.app_id_bytes())
                .revoked_at
                .is_some()
        );
        assert_eq!(newest.data_epoch(), before.data_epoch() + 1);
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_with_no_backup() {
    // The local flow doesn't decode and the backup is gone: both confirmations together
    // recover with the key alone. The version the readable state spent stays spent, and the
    // client ID it holds for the app stays known.
    let world = World::new();
    let (mut first, memory) = world.enrolled().await;
    joined(&world, &mut first, 3).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    first.set_record_max_age(Some(60)).await.unwrap_err();
    let spent = world.backup().identity_doc().version();
    drop(first);
    damage_flow(&world, &memory);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let shown = survey(&world, &memory).await.unwrap();
    let mut signer = Signer::restore_over_unusable(
        world.env(memory),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])),
    )
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.version() > spent);
    let apps = signer.apps().unwrap();
    assert_eq!(apps[0].client_id.as_deref(), Some("app.example"));
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_over_damaged_account_binding_without_a_backup() {
    let world = World::new();
    let (first, store) = world.enrolled().await;
    let original = first.identity_doc().unwrap().unwrap();
    drop(first);
    edit_state(&world, &store, |state| {
        state["newest"]["account"] = serde_json::Value::Null;
    });
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    assert_eq!(
        Signer::restore_over_unusable(
            world.env(store.clone()),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed()
        )
        .await
        .unwrap_err(),
        SignerError::Refused(Refusal::NoBackup)
    );
    let shown = survey(&world, &store).await.unwrap();
    let signer = Box::pin(Signer::restore_over_unusable(
        world.env(store.clone()),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])),
    ))
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.version() > original.version());
    assert_eq!(doc.generation(), original.generation());
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_in_place_with_records_behind_and_no_backup() {
    // An install put back to an older state, its records behind its own newer version, and
    // the backup unreadable: it recovers in place.
    let world = World::new();
    let (mut first, memory) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(&app_record_path(&app.keys.app_id_bytes()));
    let install = first.install_id();
    drop(first);
    let earlier: Vec<_> = memory
        .scan(&signer_namespace(&world.key.public()), b"", None, 10)
        .unwrap();
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap();
    let second = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let ns = signer_namespace(&world.key.public());
    let mut batch = WriteBatch::new();
    for (key, value) in earlier {
        batch.put(&ns, key, value).unwrap();
    }
    memory.commit(batch).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, b"not a backup".to_vec());
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(61)).await.unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::RecordsBehind {
            version: second.version()
        }
    );
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::UnreadableBackup)
    );
    let doc = recovered_in_place(&mut signer).await.unwrap();
    assert_eq!(doc.version(), second.version() + 1);
    assert_eq!(doc.body().signer, signer.install_id());
    assert_ne!(signer.install_id(), install);
    // Its certificate came from the records.
    assert!(doc.listed_cert(&app.keys.app_id_bytes()).is_some());
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_leaves_a_matching_backup_to_the_restore() {
    // A backup the Dispatch's copy matches is restored from as without the key confirmation:
    // nothing is enrolled and nothing is lost.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    joined(&world, &mut first, 3).await;
    let before = first.identity_doc().unwrap().unwrap();
    drop(first);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    let requests = world.transport.requests().len();
    let signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    world.assert_request_attempts(requests, "POST", "/enroll", 0);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), before.version() + 1);
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
}

#[tokio::test]
async fn test_key_recovery_retries_a_matching_backup_after_a_temporary_failure() {
    // A temporary failure at the current service doesn't disqualify the backup, nor does any
    // answer given before the body was read, which is final for nothing (Dispatch wire 3.13,
    // 7.1, Dispatch spec 6.4).
    for (code, before_body) in [
        (ErrorCode::RateLimited, false),
        (ErrorCode::Unavailable, false),
        (ErrorCode::StaleTimestamp, false),
        (ErrorCode::RateLimited, true),
        (ErrorCode::TooLarge, true),
        (ErrorCode::NotFound, true),
    ] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let (app, _) = joined(&world, &mut first, 3).await;
        let before = first.identity_doc().unwrap().unwrap();
        drop(first);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let requests = world.transport.requests().len();
        let path = "/apps".into();
        world.dispatch.fail_next(if before_body {
            DispatchFault::BeforeTheBody { path, code }
        } else {
            DispatchFault::Error {
                path,
                code,
                current: serde_json::Value::Null,
            }
        });
        let error = Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            confirmation.clone(),
        )
        .await
        .unwrap_err();
        assert!(
            dispatch_error(&error, |e| match e {
                ClientError::Dispatch { code: got, .. } => !before_body && *got == code,
                ClientError::BodyUnread { code: got, .. } => before_body && *got == code,
                _ => false,
            }),
            "{error:?}"
        );
        assert!(records(&world, &store).is_empty());
        world.assert_request_attempts(requests, "GET", "/apps", 1);
        let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
            .await
            .unwrap();
        world.assert_request_attempts(requests, "POST", "/enroll", 0);
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(world.backup().identity_doc().signed(), doc.signed());
        restored_from_the_backup(&world, &mut signer, app.keys.app_id_bytes(), &before).await;
    }
}

#[tokio::test]
async fn test_key_recovery_unknown_code_to_try_again_later_keeps_a_matching_backup() {
    // Read by its status, the answer is a temporary failure: it doesn't disqualify the
    // backup, and the same call restores from it (Dispatch wire 3.13, 7.6).
    for status in [408, 425, 429, 503] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let (app, _) = joined(&world, &mut first, 3).await;
        let before = first.identity_doc().unwrap().unwrap();
        drop(first);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        world.dispatch.fail_next(DispatchFault::UnknownCode {
            path: "/apps".into(),
            status,
            code: "teapot".into(),
            retry_after: None,
        });
        let error = Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            confirmation.clone(),
        )
        .await
        .unwrap_err();
        assert!(
            dispatch_error(&error, |error| error.code_text() == Some("teapot")),
            "{status}: {error:?}"
        );
        assert!(records(&world, &store).is_empty(), "{status}");
        let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
            .await
            .unwrap();
        restored_from_the_backup(&world, &mut signer, app.keys.app_id_bytes(), &before).await;
    }
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_retries_the_backup_after_an_unread_answer() {
    // An answer given before the body was read doesn't turn the restore of a matching backup
    // into a recovery with the key alone (Dispatch wire 3.13, 7.1).
    let world = World::new();
    let (mut first, store) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    let before = first.identity_doc().unwrap().unwrap();
    drop(first);
    damage_flow(&world, &store);
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    let restore = || {
        Box::pin(Signer::restore_over_unusable(
            world.env(store.clone()),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed()
                .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])),
        ))
    };
    let requests = world.transport.requests().len();
    world.dispatch.fail_next(DispatchFault::BeforeTheBody {
        path: "/apps".into(),
        code: ErrorCode::TooLarge,
    });
    let error = restore().await.unwrap_err();
    assert!(
        dispatch_error(&error, |e| matches!(
            e,
            ClientError::BodyUnread {
                code: ErrorCode::TooLarge,
                ..
            }
        )),
        "{error:?}"
    );
    let mut signer = restore().await.unwrap();
    world.assert_request_attempts(requests, "POST", "/enroll", 0);
    restored_from_the_backup(&world, &mut signer, app.keys.app_id_bytes(), &before).await;
}

#[tokio::test]
async fn test_key_recovery_lost_race_ends_not_named_and_runs_again() {
    // Two new devices recover at once. The first signs its version, and its delivery doesn't
    // arrive; the second's wins. The first, resumed, finds the other install named, keeps
    // its key, and recovers again in place.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let late_store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &late_store).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    Signer::restore_new(
        world.env(late_store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    let winner = recovered(&world, &[]).await.unwrap();
    let mut late = Signer::open(world.env(late_store), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        late.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: winner.install_id()
        }
    );
    drop(winner);
    let doc = recovered_in_place(&mut late).await.unwrap();
    assert_eq!(doc.body().signer, late.install_id());
    signs_on(&world, &mut late).await;
}

#[tokio::test]
async fn test_key_recovery_twice_in_a_row_after_a_lost_device() {
    // A recovery wins, its backup write fails, and its device is lost; the next recovery
    // builds on its version.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let lost = recovered(&world, &[]).await.unwrap();
    assert!(lost.alerts().contains(&Alert::BackupNotWritten));
    let lost_doc = lost.identity_doc().unwrap().unwrap();
    drop(lost);
    *world.homeserver.failing_path.lock().unwrap() = None;
    let mut signer = recovered(&world, &[]).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), lost_doc.version() + 1);
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_crash_after_its_commit_resends_the_same_bytes() {
    // The version is committed with the records and sent; the Dispatch takes it and the
    // answer is lost. Opened again, the install sends the same bytes and finds them taken.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    let requests = world.transport.requests().len();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    world.assert_request_attempts(requests, "PUT", "/identity", 2);
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_crash_before_its_version_goes_on() {
    // The enrollment is committed with fresh records, and its send doesn't arrive: resume
    // goes on with it, and so does the recovery run again on that store.
    for again in [
        "resume",
        "restore_new",
        "over unusable",
        "account unreachable",
        "apps unreachable",
        "copy gone",
    ] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        });
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            confirmation.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(survey(&world, &store).await.unwrap(), shown);
        let mut signer = match again {
            "restore_new" => Signer::restore_new(world.env(store), world.keyring(), confirmation)
                .await
                .unwrap(),
            "over unusable" => Signer::restore_over_unusable(
                world.env(store),
                world.keyring(),
                RecordsDiscarded::shown_and_confirmed().and_key_recovery(confirmation),
            )
            .await
            .unwrap(),
            _ => {
                let mut signer = Signer::open(world.env(store), world.keyring())
                    .await
                    .unwrap();
                // A read the recovery makes doesn't arrive: it is kept, and goes on.
                let path = match again {
                    "account unreachable" => Some("/account"),
                    "apps unreachable" => Some("/apps"),
                    _ => None,
                };
                // The service the recovery chose stays its own, whatever copy goes since.
                if again == "copy gone" {
                    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
                }
                if let Some(path) = path {
                    world.dispatch.fail_next(DispatchFault::Unreachable {
                        path: path.into(),
                        after: 0,
                    });
                    signer.resume().await.unwrap_err();
                }
                signer.resume().await.unwrap();
                signer
            }
        };
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_key_recovery_refused_before_signing_leaves_nothing() {
    // The survey changes after the enrollment is committed: the records made for the
    // recovery are deleted, and the signer reads as not set up; a new survey recovers.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    // Neither the Homeserver nor the service holds the app's certificate any more.
    withhold_certificate(&world, app.keys.app_id_bytes());
    assert_eq!(
        signer.resume().await.unwrap_err(),
        refused(KeyRecoveryStop::SurveyChanged)
    );
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::NotSetUp)
    );
    drop(signer);
    assert!(
        store
            .scan(&signer_namespace(&world.key.public()), b"", None, 10)
            .unwrap()
            .is_empty()
    );
    let mut signer = recovered(&world, &[]).await.unwrap();
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_in_place_refused_keeps_the_records() {
    // In place, a survey that changed ends the recovery's flow; the records stay as they
    // were.
    let world = World::new();
    let (first, memory) = world.enrolled().await;
    drop(first);
    let racer = racer_won_and_lost(&world).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    let shown = signer.survey_key_recovery().await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    let other = world.other_install_version(&world.dispatch.identity_doc().unwrap(), [8; 16]);
    world.dispatch.deliver_identity(&other).unwrap();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        refused(KeyRecoveryStop::SurveyChanged)
    );
    assert_eq!(signer.status(), SignerStatus::ManagedBy { install: racer });
    // The flow ended: a restore meets the stale backup, not a flow in progress.
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    assert!(matches!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed { .. }
    ));
    let doc = recovered_in_place(&mut signer).await.unwrap();
    assert_eq!(doc.version(), other.version() + 1);
}

#[tokio::test]
async fn test_key_recovery_needs_the_confirmed_survey() {
    // A confirmation of another survey is refused before anything is signed or sent.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    withhold_certificate(&world, app.keys.app_id_bytes());
    let requests = world.transport.requests().len();
    assert_eq!(
        Signer::restore_new(
            world.env(store),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err(),
        refused(KeyRecoveryStop::SurveyChanged)
    );
    world.assert_request_attempts(requests, "POST", "/enroll", 0);
}

#[tokio::test]
async fn test_key_recovery_removes_an_app_the_user_dropped() {
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (dropped, _) = joined(&world, &mut first, 3).await;
    let (kept, _) = joined(&world, &mut first, 5).await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    // An ID the copy doesn't list is no app to drop: it isn't kept as revoked.
    let mut signer = recovered(&world, &[dropped.keys.app_id_bytes(), [9; 16]])
        .await
        .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&dropped.keys.app_id_bytes()).is_none());
    assert!(newest.listed_cert(&kept.keys.app_id_bytes()).is_some());
    assert!(!world.backup().revoked_apps().contains(&[9; 16]));
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_takes_no_certificate_the_copy_doesnt_name() {
    // The record on the Homeserver at the app's path carries another app's certificate,
    // valid for the identity, but not the one the copy lists: it isn't taken.
    let world = World::new();
    let (kept, lost, _) = two_apps(&world).await;
    let cert = world.dispatch.app(&kept.keys.app_id_bytes()).cert.unwrap();
    let record =
        AppRecord::sign(&kept.keys, AppRecordBody::new(&cert, Vec::new(), START_MS)).unwrap();
    world.homeserver.set(
        &app_record_path(&lost.keys.app_id_bytes()),
        serde_json::to_vec(record.signed()).unwrap(),
    );
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert!(
        shown
            .apps
            .contains(&(lost.keys.app_id_bytes(), AppFate::CertificateNotFound))
    );
}

#[tokio::test]
async fn test_key_recovery_rule_1_needs_a_serving_account() {
    // The service the copy names holds no account, a staged one, only its mark, or answers
    // the account read or `GET /apps` with an error it signs: the recovery doesn't go ahead
    // there.
    for case in ["erased", "staged", "error", "account error", "mark"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        match case {
            "erased" => {
                let created = world.dispatch.created();
                let following = world
                    .dispatch
                    .identity_doc()
                    .as_ref()
                    .map(IdentityDoc::hash);
                world
                    .signer_client(Some(created))
                    .erase(Some(created), following)
                    .await
                    .unwrap();
            }
            "staged" => {
                world.create_after_erasure().await;
            }
            "mark" => world.dispatch.fail_next(DispatchFault::Replace {
                path: "/account".into(),
                member: "association".into(),
                value: "mark".into(),
            }),
            "account error" => world.dispatch.fail_next(DispatchFault::Error {
                path: "/account".into(),
                code: ErrorCode::RateLimited,
                current: serde_json::Value::Null,
            }),
            _ => world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::Staged,
                current: serde_json::Value::Null,
            }),
        }
        let store = Arc::new(MemoryStore::new());
        assert_eq!(
            survey(&world, &store).await.unwrap_err(),
            refused(KeyRecoveryStop::NotServing),
            "{case}"
        );
    }
}

/// Whether `error` is the service's `503 unavailable`, as it answers without trusted time:
/// checked, or unchecked where the call has no service key yet.
fn unavailable_for_now(error: &SignerError) -> bool {
    dispatch_error(error, |error| {
        error.code() == Some(ErrorCode::Unavailable)
            || matches!(error, ClientError::BadServiceSignature { status: 503 })
    })
}

#[tokio::test]
async fn test_key_recovery_service_unavailable_is_asked_again_not_lost() {
    // The service answers `503 unavailable` for a while, as without trusted time: the survey
    // of a recovery, and that of a provider loss, answer that error and never that the
    // account isn't served, which can lead the user to declare the provider lost (Dispatch
    // wire 7.3). The next call goes on.
    for path in ["/account", "/apps"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let fault = || DispatchFault::Error {
            path: path.into(),
            code: ErrorCode::Unavailable,
            current: serde_json::Value::Null,
        };
        let store = Arc::new(MemoryStore::new());
        world.dispatch.fail_next(fault());
        let error = survey(&world, &store).await.unwrap_err();
        assert!(unavailable_for_now(&error), "{path}: {error:?}");
        survey(&world, &store).await.unwrap();
        // The service the copy names is the one the user picks here, so it is read once.
        let loss = || {
            Signer::survey_provider_loss_with_key(
                world.env(store.clone()),
                world.keyring(),
                DISPATCH_ORIGIN,
            )
        };
        let shown = loss().await.unwrap();
        world.dispatch.fail_next(fault());
        let error = loss().await.unwrap_err();
        assert!(unavailable_for_now(&error), "{path}: {error:?}");
        assert_eq!(loss().await.unwrap(), shown);
    }
}

#[tokio::test]
async fn test_key_recovery_unknown_code_is_read_by_its_status() {
    // A code the signer doesn't know: a status that asks to try again later is that error,
    // never a service that doesn't serve the account; any other refusal is one, as a known
    // refusal is (Dispatch wire 7.6). The next call goes on.
    for (status, again) in [(403, false), (408, true), (429, true), (503, true)] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let store = Arc::new(MemoryStore::new());
        world.dispatch.fail_next(DispatchFault::UnknownCode {
            path: "/apps".into(),
            status,
            code: "teapot".into(),
            retry_after: None,
        });
        let error = survey(&world, &store).await.unwrap_err();
        if again {
            assert!(
                dispatch_error(&error, |error| error.code_text() == Some("teapot")),
                "{status}: {error:?}"
            );
        } else {
            assert_eq!(error, refused(KeyRecoveryStop::NotServing), "{status}");
        }
        survey(&world, &store).await.unwrap();
    }
}

#[tokio::test]
async fn test_key_recovery_rule_2_needs_the_copy_at_that_origin_and_key() {
    // The service's copy names another key, another origin, doesn't verify, or is missing.
    for case in ["key", "origin", "forged", "none", "another signature"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        let doc = first.identity_doc().unwrap().unwrap();
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let mut body = doc.body().clone();
        body.version += 1;
        let value = match case {
            "key" => {
                body.inbox.service_key = [9; 32];
                serde_json::to_value(IdentityDoc::sign(&world.key, body).unwrap().signed()).unwrap()
            }
            "origin" => {
                body.inbox.url = "https://other.example".into();
                serde_json::to_value(IdentityDoc::sign(&world.key, body).unwrap().signed()).unwrap()
            }
            "forged" => {
                let other = pubky_dispatch_core::keys::IdentityKey::from_secret([44; 32]);
                body.identity = other.public();
                serde_json::to_value(IdentityDoc::sign(&other, body).unwrap().signed()).unwrap()
            }
            _ => serde_json::Value::Null,
        };
        if case == "another signature" {
            world.dispatch.fail_next(DispatchFault::SignWith {
                path: "/apps".into(),
                secret: [33; 32],
            });
        } else {
            world.dispatch.fail_next(DispatchFault::Replace {
                path: "/apps".into(),
                member: "identity".into(),
                value,
            });
        }
        let store = Arc::new(MemoryStore::new());
        assert_eq!(
            survey(&world, &store).await.unwrap_err(),
            refused(KeyRecoveryStop::DispatchCopy),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_rule_3_refuses_a_copy_above_the_services() {
    // The service went back to an older version: the Homeserver's copy is newer, by version
    // or generation, or another body at its version; or the backup is above it.
    for case in [
        "version",
        "generation",
        "other body",
        "backup",
        "backup generation",
    ] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let older = first.identity_doc().unwrap().unwrap();
        let older_backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        first.set_record_max_age(Some(60)).await.unwrap();
        let newer = first.identity_doc().unwrap().unwrap();
        drop(first);
        world.dispatch.deliver_identity(&older).unwrap();
        match case {
            "version" => world.homeserver.set(SIGNER_BACKUP_PATH, older_backup),
            "generation" => {
                // The service holds the newer version; the Homeserver a higher generation at
                // a lower one.
                world.dispatch.deliver_identity(&newer).unwrap();
                world.homeserver.set(SIGNER_BACKUP_PATH, older_backup);
                let mut body = older.body().clone();
                body.generation += 1;
                body.recovery_from = Some(older.generation());
                let higher = IdentityDoc::sign(&world.key, body).unwrap();
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(higher.signed()).unwrap());
            }
            "other body" => {
                world.homeserver.set(SIGNER_BACKUP_PATH, older_backup);
                let mut body = older.body().clone();
                body.record_max_age = Some(7);
                let other = IdentityDoc::sign(&world.key, body).unwrap();
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
            }
            "backup" => {
                // A backup above the copy that doesn't build on it: no restore delivers it.
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
                let mut body = newer.body().clone();
                body.version += 1;
                let ahead = IdentityDoc::sign(&world.key, body).unwrap();
                world
                    .homeserver
                    .set(SIGNER_BACKUP_PATH, backup_holding(&world, &ahead, &[]));
            }
            _ => {
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
                let mut body = older.body().clone();
                body.generation += 1;
                body.recovery_from = Some(older.generation());
                let higher = IdentityDoc::sign(&world.key, body).unwrap();
                world
                    .homeserver
                    .set(SIGNER_BACKUP_PATH, backup_holding(&world, &higher, &[]));
            }
        }
        let seen = match case {
            "version" => newer.version(),
            "backup" => newer.version() + 1,
            _ => older.version(),
        };
        let store = Arc::new(MemoryStore::new());
        assert_eq!(
            survey(&world, &store).await.unwrap_err(),
            refused(KeyRecoveryStop::ServiceBehind {
                dispatch_version: if case == "generation" {
                    newer.version()
                } else {
                    older.version()
                },
                seen_version: seen,
            }),
            "{case}"
        );
    }
}

/// Rewrite the stored state of `store` with `edit`.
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

#[tokio::test]
async fn test_key_recovery_rule_3_in_place_refuses_its_own_newer_marks() {
    // In place: the install's own mark above the service's copy, its records behind a newer
    // version than the copy, or its epochs past the copy's next one.
    for case in ["mark", "records behind", "epoch"] {
        let world = World::new();
        let (mut signer, memory) = world.enrolled().await;
        let older = signer.identity_doc().unwrap().unwrap();
        signer.set_record_max_age(Some(60)).await.unwrap();
        let newer = signer.identity_doc().unwrap().unwrap();
        drop(signer);
        world.homeserver.set(SIGNER_BACKUP_PATH, b"{}".to_vec());
        let (dispatch_version, seen) = match case {
            "mark" => {
                world.dispatch.deliver_identity(&older).unwrap();
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
                (older.version(), newer.version())
            }
            "records behind" => {
                edit_state(&world, &memory, |state| {
                    state["records_behind"] = (newer.version() + 3).into();
                });
                (newer.version(), newer.version() + 3)
            }
            _ => {
                edit_state(&world, &memory, |state| {
                    state["epoch_through"] = (newer.data_epoch() + 2).into();
                });
                (newer.version(), newer.version())
            }
        };
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        assert_eq!(
            signer.survey_key_recovery().await.unwrap_err(),
            refused(KeyRecoveryStop::ServiceBehind {
                dispatch_version,
                seen_version: seen,
            }),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_in_place_never_clears_an_alarm_or_a_recovery() {
    // A held alarm, or a provider loss in progress, stops the recovery in place: the alarm
    // is cleared first, and the loss is declared again.
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let earlier = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap();
    world.dispatch.deliver_identity(&earlier).unwrap();
    let alarm = signer.set_record_max_age(Some(61)).await.unwrap_err();
    assert!(matches!(alarm, SignerError::Alarm(_)));
    assert_eq!(signer.survey_key_recovery().await.unwrap_err(), alarm);
    drop(signer);
    edit_state(&world, &memory, |state| {
        state["newest"]["account"] = serde_json::Value::Null;
    });
    assert_eq!(survey(&world, &memory).await.unwrap_err(), alarm);

    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    signer
        .declare_provider_loss("https://nowhere.example", confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        signer.survey_key_recovery().await.unwrap_err(),
        SignerError::Refused(Refusal::FlowInProgress)
    );
}

/// A status of `GET /apps` for an app it doesn't list (Dispatch wire 7.4.12).
fn status(app: [u8; 16], change: impl FnOnce(&mut serde_json::Value)) -> serde_json::Value {
    let mut status = serde_json::json!({
        "app_id": pubky_dispatch_core::enc::zbase32_encode(&app),
        "current": false,
        "last_seen": null,
        "revoked_at": null,
        "departed_at": null,
        "awaiting_rotation": false,
        "open_attempts": [],
        "unread_entries": 0,
        "sole_target_unread": 0,
        "record_cert": null,
        "record_at": null,
        "lagging": false,
        "keys_through": null,
        "full_bundle_requested": null,
        "bundle_ranges": [],
        "cert_expires_at": null,
    });
    change(&mut status);
    status
}

#[tokio::test]
async fn test_key_recovery_rule_6_takes_revoked_ids_but_not_pending_apps() {
    // The Dispatch shows App IDs the copy neither lists nor removes: one kept with no record,
    // one revoked, one departed, all revoked for good; one that joined and isn't approved,
    // one current, and one the Dispatch has seen, which aren't.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let at = pubky_dispatch_core::time::rfc3339(START_MS);
    let hash = pubky_dispatch_core::enc::b64(&[1; 32]);
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "apps".into(),
        value: serde_json::Value::Array(vec![
            status([1; 16], |_| {}),
            status([2; 16], |s| {
                s["revoked_at"] = at.clone().into();
                s["last_seen"] = at.clone().into();
            }),
            status([3; 16], |s| {
                s["departed_at"] = at.clone().into();
                s["last_seen"] = at.clone().into();
            }),
            status([4; 16], |s| s["record_cert"] = hash.clone().into()),
            status([5; 16], |s| s["current"] = true.into()),
            status([6; 16], |s| s["last_seen"] = at.clone().into()),
        ]),
    });
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.revoked, [[1; 16], [2; 16], [3; 16]]);
}

/// The signer backup is gone from the Homeserver.
fn lose_backup(world: &World) {
    let mut files = world.homeserver.files.lock().unwrap();
    files.remove(SIGNER_BACKUP_PATH).unwrap();
}

#[tokio::test]
async fn test_key_recovery_keeps_an_app_whose_certificate_only_the_service_holds() {
    // The app publishes no record on the Homeserver and the backup is gone: the service's
    // answer shows the certificate the copy lists, and the app stays, under its App ID and
    // certificate (Dispatch spec 12.8).
    let world = World::new();
    let (published, unpublished, before) = one_unpublished(&world).await;
    lose_backup(&world);
    let id = unpublished.keys.app_id_bytes();
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Missing);
    assert_eq!(
        shown.apps,
        [
            (published.keys.app_id_bytes(), AppFate::Stays),
            (id, AppFate::Stays)
        ]
    );
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    // One version, naming this install: nothing was removed, so nothing rotated.
    assert_eq!(newest.version(), before.version() + 1);
    assert_eq!(newest.body().apps, before.body().apps);
    assert!(newest.body().removed.is_empty());
    assert_eq!(newest.data_epoch(), before.data_epoch());
    assert!(world.dispatch.app(&id).revoked_at.is_none());
    // The records hold the certificate: the backup is sealed with it, and it can be renewed.
    let listed = before.listed_cert(&id).unwrap();
    assert!(world.backup().certs().iter().any(|c| c.hash() == listed));
    signs_on(&world, &mut signer).await;
    let change = pubky_dispatch_signer::CertChange::default();
    let renewed = signer.renew(id, change).await.unwrap();
    let certificate = world.dispatch.app(&id).renewed.unwrap();
    assert_eq!(renewed.listed_cert(&id), Some(certificate.hash()));
}

#[tokio::test]
async fn test_key_recovery_keeps_an_app_by_the_services_expired_certificate() {
    use pubky_dispatch_client::clock::Clock as _;

    // The certificate lapsed while the device was lost: the app is still listed, so it stays,
    // and a renewal brings it back (Dispatch wire 3.8 "An expired certificate").
    let world = World::new();
    let (_, unpublished, _) = one_unpublished(&world).await;
    lose_backup(&world);
    let id = unpublished.keys.app_id_bytes();
    world.clock.advance_ms(3 * 365 * 86_400_000);
    let mut signer = recovered(&world, &[]).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&id).is_some());
    let change = pubky_dispatch_signer::CertChange::default();
    signer.renew(id, change).await.unwrap();
    let renewed = world.dispatch.app(&id).renewed.unwrap();
    assert!(renewed.expires_at() > world.clock.now_ms());
}

#[tokio::test]
async fn test_key_recovery_takes_the_listed_certificate_during_a_renewal() {
    // The app hasn't taken its renewal: the record the service holds carries the earlier
    // certificate, and the listed one is the stored renewed one, which the recovery takes.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (app, earlier) = joined(&world, &mut first, 3).await;
    let id = app.keys.app_id_bytes();
    let change = pubky_dispatch_signer::CertChange::default();
    let renewing = first.renew(id, change).await.unwrap();
    drop(first);
    lose_backup(&world);
    let record = app_record_path(&id);
    let removed = world.homeserver.files.lock().unwrap().remove(&record);
    assert!(removed.is_some());
    let listed = renewing.listed_cert(&id).unwrap();
    assert_ne!(listed, earlier.hash());
    assert_eq!(world.dispatch.app(&id).cert.unwrap().hash(), earlier.hash());
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.apps, [(id, AppFate::Stays)]);
    // The earlier one is in no source, so its `renewed` entry goes.
    assert_eq!(shown.renewals_dropped, [id]);
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(newest.listed_cert(&id), Some(listed));
    assert!(world.backup().certs().iter().any(|c| c.hash() == listed));
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_takes_no_certificate_the_service_plants() {
    // Only the listed certificate, signed by the identity key, counts. Anything else the
    // service shows is as if it showed none: the app is approved again, and the recovery ends
    // (Dispatch spec 12.8, Dispatch wire 3.13).
    for shows in [
        "none",
        "another app's",
        "another hash",
        "another identity's",
        "unreadable",
        "undecodable",
    ] {
        let world = World::new();
        let (published, unpublished, before) = one_unpublished(&world).await;
        lose_backup(&world);
        let id = unpublished.keys.app_id_bytes();
        let issued = |key: &pubky_dispatch_core::keys::IdentityKey| {
            let held = world.dispatch.app(&id).cert.unwrap();
            let mut body = held.body().clone();
            body.identity = key.public();
            body.issued_at += 1_000;
            serde_json::to_value(AppCert::issue(key, body).unwrap().signed()).unwrap()
        };
        let value = match shows {
            "none" => serde_json::Value::Null,
            "another app's" => {
                let other = world.dispatch.app(&published.keys.app_id_bytes());
                serde_json::to_value(other.cert.unwrap().signed()).unwrap()
            }
            // The identity key's own, for this very app, but not the one listed.
            "another hash" => issued(&world.key),
            "another identity's" => issued(&pubky_dispatch_core::keys::IdentityKey::from_secret(
                [0x77; 32],
            )),
            "unreadable" => serde_json::json!({ "body": 1 }),
            _ => serde_json::json!({ "body": "!", "sig": "AA" }),
        };
        world.dispatch.show_listed_cert(id, value);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        assert_eq!(
            shown.apps,
            [
                (published.keys.app_id_bytes(), AppFate::Stays),
                (id, AppFate::CertificateNotFound)
            ],
            "{shows}"
        );
        let mut signer = Signer::restore_new(
            world.env(store),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap();
        let newest = signer.identity_doc().unwrap().unwrap();
        assert_eq!(newest.version(), before.version() + 2, "{shows}");
        assert!(newest.listed_cert(&id).is_none(), "{shows}");
        assert!(newest.lists_removed(&id), "{shows}");
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_key_recovery_owed_backup_waits_for_the_certificates() {
    // The recovery's version lists an app whose certificate wasn't found: its backup can't be
    // sealed, stays owed with the alert, and the next version, which removes that app, writes
    // its own.
    let world = World::new();
    let (_kept, lost, _) = two_apps(&world).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    // Both sends of the revocation the recovery makes.
    for _ in 0..2 {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert!(world.homeserver.file(SIGNER_BACKUP_PATH).is_none());
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    signer.set_record_max_age(Some(60)).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&lost.keys.app_id_bytes()).is_none());
    assert_eq!(newest.body().record_max_age, Some(60));
    assert_eq!(world.backup().identity_doc().signed(), newest.signed());
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
}

#[tokio::test]
async fn test_key_recovery_only_past_a_refused_backup() {
    // The restore from a backup that matches fails for another reason than the backup: the
    // error stands, and no recovery with the key alone is made.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/apps".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    let requests = world.transport.requests().len();
    let error = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    world.assert_request_attempts(requests, "POST", "/enroll", 0);
}

#[tokio::test]
async fn test_key_recovery_needs_a_store_without_usable_records() {
    // A store holding usable records is surveyed and recovered in place, not as new.
    let world = World::new();
    let (first, memory) = world.enrolled().await;
    let shown = {
        let mut first = first;
        first.survey_key_recovery().await.unwrap()
    };
    assert_eq!(
        survey(&world, &memory).await.unwrap_err(),
        SignerError::Refused(Refusal::AlreadySetUp)
    );
    assert_eq!(
        Signer::restore_new(
            world.env(memory),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err(),
        SignerError::Refused(Refusal::AlreadySetUp)
    );
}

#[tokio::test]
async fn test_key_recovery_needs_a_copy() {
    // No copy of `identity.json` anywhere: no service to recover at.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world.homeserver.files.lock().unwrap().clear();
    let store = Arc::new(MemoryStore::new());
    assert_eq!(
        survey(&world, &store).await.unwrap_err(),
        refused(KeyRecoveryStop::NoCopy)
    );
}

#[tokio::test]
async fn test_key_recovery_refused_after_its_commit_leaves_nothing() {
    // The enrollment's send doesn't arrive; then the account is erased, or the service
    // answers `GET /apps` with an error it signs. The recovery ends, and the records made for
    // it are deleted.
    for case in ["erased", "apps"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        });
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err();
        let mut signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        match case {
            "erased" => {
                let created = world.dispatch.created();
                let following = world
                    .dispatch
                    .identity_doc()
                    .as_ref()
                    .map(IdentityDoc::hash);
                world
                    .signer_client(Some(created))
                    .erase(Some(created), following)
                    .await
                    .unwrap();
            }
            _ => world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::Staged,
                current: serde_json::Value::Null,
            }),
        }
        assert_eq!(
            signer.resume().await.unwrap_err(),
            refused(KeyRecoveryStop::NotServing),
            "{case}"
        );
        assert!(
            store
                .scan(&signer_namespace(&world.key.public()), b"", None, 10)
                .unwrap()
                .is_empty(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_refuses_an_enrollment_signed_by_a_key_it_doesnt_name() {
    let world = World::new();
    let (store, _, _, before) = pending_with_x(&world, Pending::NewStore, true).await;
    let mut env = world.env(store.clone());
    env.transport = other_key_at(&world, &["/enroll"], false);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let kept = records(&world, &store);
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Dispatch(ClientError::BadServiceSignature { status: 200 })
    );
    assert_eq!(records(&world, &store), kept);
    // A refusal carries no key. Only the pin from discovery can verify it
    // (Dispatch wire 7.4.1).
    world.dispatch.fail_next(DispatchFault::ErrorSignedWith {
        path: "/enroll".into(),
        code: ErrorCode::Unavailable,
        secret: [82; 32],
    });
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Dispatch(ClientError::BadServiceSignature { status: 503 })
    );
    assert_eq!(records(&world, &store), kept);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/enroll".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    assert!(matches!(
        signer.resume().await,
        Err(SignerError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::Unavailable,
            ..
        }))
    ));
    assert_eq!(records(&world, &store), kept);
    assert!(signer.identity_doc().unwrap().is_none());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
    assert_eq!(world.published().unwrap().hash(), before.hash());
    assert!(world.homeserver.file(SIGNER_BACKUP_PATH).is_none());
}

#[tokio::test]
async fn test_key_recovery_at_a_rotated_enrollment_key_keeps_an_unfinished_survey() {
    let world = World::new();
    let (first, _) = world.enrolled().await;
    let service_key = first.identity_doc().unwrap().unwrap().inbox().service_key;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    assert!(
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])
        )
        .await
        .is_err()
    );
    let ns = signer_namespace(&world.key.public());
    let pending = store.get(&ns, b"flow").unwrap().unwrap();

    // The operator's new current key answers successful enrollments while this account
    // remains served under the previous key (Dispatch spec 12.5, Dispatch wire 3.7).
    let mut env = world.env(store.clone());
    env.transport = other_key_at(&world, &["/enroll"], true);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    assert_eq!(
        signer.cancel_key_recovery(confirmed()).await.unwrap_err(),
        refused(KeyRecoveryStop::NotServing)
    );
    assert_eq!(store.get(&ns, b"flow").unwrap().as_ref(), Some(&pending));

    world.dispatch.fail_next(DispatchFault::Error {
        path: "/account".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    assert!(unavailable_for_now(&signer.resume().await.unwrap_err()));
    assert!(
        store.get(&ns, b"flow").unwrap().as_ref() == Some(&pending),
        "unresolved enrollment was discarded when the original account could not complete its survey"
    );
    signer.resume().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.inbox().service_key, service_key);
    assert!(
        signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::ServiceKeyNotFollowed { .. }))
    );
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_answers_a_held_alarm_while_its_service_is_unreadable() {
    // The enrollment is answered under a new service key, and the discovery that would show
    // the change fails for now. The alarm this install holds is still the answer, with the
    // recovery kept, and the discovery's next success ends it.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let shown = signer.survey_key_recovery().await.unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    drop(signer);
    let alarm = Alert::Equivocation {
        source: Source::Homeserver,
        version: 1,
    };
    edit_state(&world, &store, |state| {
        let number = state["next_alert_number"].as_u64().unwrap();
        let alerts = state["alerts"].as_array_mut().unwrap();
        alerts.push(serde_json::to_value(&alarm).unwrap());
        let numbers = state["alert_numbers"].as_array_mut().unwrap();
        numbers.push(number.into());
        state["next_alert_number"] = (number + 1).into();
    });
    let mut env = world.env(store);
    env.transport = other_key_at(&world, &["/enroll", "/account"], true);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/account".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    let held = SignerError::Alarm(alarm);
    assert_eq!(signer.resume().await.unwrap_err(), held);
    assert!(signer.pending_key_recovery().is_some());
    assert_eq!(signer.resume().await.unwrap_err(), held);
    assert_eq!(signer.pending_key_recovery(), None);
}

#[tokio::test]
async fn test_key_recovery_saved_enrollment_cannot_move_to_a_recreated_account() {
    use pubky_dispatch_client::store::{Fault, FaultStore};

    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let memory = Arc::new(MemoryStore::new());
    let shown = survey(&world, &memory).await.unwrap();
    // The original existing enrollment succeeded; the answer is durable before the
    // signer starts reading the survey again. Its commit acknowledgement is lost.
    let cut = Arc::new(FaultStore::new(memory.clone(), Fault::FailAfter(3)));
    let result = Signer::restore_new(
        world.env(cut),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await;
    assert!(matches!(
        result,
        Err(SignerError::Store(
            pubky_dispatch_client::StoreError::Unknown
        ))
    ));
    let created = world.dispatch.created();
    old.close_account(confirmed()).await.unwrap();
    world.clock.advance_ms(2000);
    let (mut current, _) = world.enrolled().await;
    assert!(world.dispatch.created() > created);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let current_survey = survey(&world, &memory).await.unwrap();
    assert_ne!(current_survey, shown);
    let before = current.identity_doc().unwrap().unwrap();
    assert_eq!(
        Signer::restore_new(
            world.env(memory),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&current_survey, &[])
        )
        .await
        .unwrap_err(),
        refused(KeyRecoveryStop::SurveyChanged)
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        before.signed()
    );
    signs_on(&world, &mut current).await;
}

#[tokio::test]
async fn test_key_recovery_in_place_goes_on_under_a_new_confirmation() {
    // In place, the recovery's enrollment doesn't arrive; the user surveys again and
    // confirms, and the recovery goes on from its flow.
    let world = World::new();
    let (first, memory) = world.enrolled().await;
    drop(first);
    racer_won_and_lost(&world).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    let shown = signer.survey_key_recovery().await.unwrap();
    let requests = world.transport.requests().len();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    let shown = signer.survey_key_recovery().await.unwrap();
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap();
    // The same enrollment, sent again.
    world.assert_request_attempts(requests, "POST", "/enroll", 2);
    signs_on(&world, &mut signer).await;
}

/// Revoke `app` with `signer`, then purge it from `removed`: the Dispatch keeps its App ID.
async fn revoked_and_purged(signer: &mut Signer, app: &App) {
    signer
        .revoke(app.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    signer.purge_removed(app.keys.app_id_bytes()).await.unwrap();
}

/// The next `GET /apps` shows no app.
fn dispatch_shows_no_apps(world: &World) {
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "apps".into(),
        value: serde_json::Value::Array(Vec::new()),
    });
}

#[tokio::test]
async fn test_key_recovery_takes_revoked_ids_from_each_source() {
    // An App ID revoked for good that only one source still shows: a copy's `removed`, a
    // stale backup's revoked App IDs, or, in place, the install's own records.
    for case in ["copy", "backup", "records"] {
        let world = World::new();
        let (mut first, memory) = world.enrolled().await;
        let (app, _) = joined(&world, &mut first, 3).await;
        let id = app.keys.app_id_bytes();
        match case {
            "copy" => {
                first.revoke(id, None, confirmed()).await.unwrap();
                world
                    .homeserver
                    .files
                    .lock()
                    .unwrap()
                    .remove(SIGNER_BACKUP_PATH);
            }
            "backup" => {
                revoked_and_purged(&mut first, &app).await;
                racer_won_and_lost(&world).await;
            }
            _ => {
                revoked_and_purged(&mut first, &app).await;
                world
                    .homeserver
                    .files
                    .lock()
                    .unwrap()
                    .remove(SIGNER_BACKUP_PATH);
            }
        }
        drop(first);
        dispatch_shows_no_apps(&world);
        let shown = match case {
            "records" => {
                let mut signer = Signer::open(world.env(memory), world.keyring())
                    .await
                    .unwrap();
                signer.survey_key_recovery().await.unwrap()
            }
            _ => survey(&world, &Arc::new(MemoryStore::new())).await.unwrap(),
        };
        assert!(shown.revoked.contains(&id), "{case}");
    }
}

#[tokio::test]
async fn test_key_recovery_takes_a_picked_distrust_time_from_each_source() {
    // A revocation the Dispatch never took, with a time the user picked: a stale backup holds
    // it, or, in place, the install's own records.
    for case in ["backup", "records"] {
        let world = World::new();
        let (mut first, memory) = world.enrolled().await;
        let (app, _) = joined(&world, &mut first, 3).await;
        let id = app.keys.app_id_bytes();
        let picked = START_MS - 3_600_000;
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        first
            .revoke(id, Some(picked), confirmed())
            .await
            .unwrap_err();
        // The next version's backup holds the revocation with its time.
        first.set_record_max_age(Some(60)).await.unwrap();
        drop(first);
        let shown = match case {
            "backup" => {
                racer_won_and_lost(&world).await;
                survey(&world, &Arc::new(MemoryStore::new())).await.unwrap()
            }
            _ => {
                world.homeserver.set(SIGNER_BACKUP_PATH, b"{}".to_vec());
                let mut signer = Signer::open(world.env(memory), world.keyring())
                    .await
                    .unwrap();
                signer.survey_key_recovery().await.unwrap()
            }
        };
        assert!(
            shown.apps.contains(&(
                id,
                AppFate::RevocationPending {
                    distrust_from: Some(picked)
                }
            )),
            "{case}: {:?}",
            shown.apps
        );
    }
}

#[tokio::test]
async fn test_key_recovery_drops_a_renewal_whose_earlier_certificate_is_gone() {
    // The app renewed its certificate; its record carries the new one, and the earlier one
    // is in no backup: its `renewed` entry goes, with no rotation, and the app stays.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    let id = app.keys.app_id_bytes();
    let change = pubky_dispatch_signer::CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * 86_400_000),
    };
    first.renew(id, change).await.unwrap();
    let renewed = first.identity_doc().unwrap().unwrap();
    assert_eq!(renewed.body().renewed.len(), 1);
    let current = world.dispatch.app(&id).renewed.unwrap();
    publish_record(&world, &app, &current);
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.apps, [(id, AppFate::Stays)]);
    assert_eq!(shown.renewals_dropped, [id]);
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.body().renewed.is_empty());
    assert!(newest.listed_cert(&id).is_some());
    assert_eq!(newest.data_epoch(), renewed.data_epoch());
    assert_eq!(world.backup().identity_doc().signed(), newest.signed());
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_waits_for_a_removal_time_before_removing() {
    // The Dispatch took the revocation of the app whose certificate wasn't found, but shows no
    // time for it: nothing is signed that would list it with no backup possible.
    let world = World::new();
    let (_kept, lost, _) = two_apps(&world).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    // Both sends of the revocation the recovery makes.
    for _ in 0..2 {
        world.dispatch.fail_next(DispatchFault::LoseAnswer {
            path: "/revoke".into(),
        });
    }
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    let error = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    world.dispatch.forget_removal_time(lost.keys.app_id_bytes());
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    let sent = world.sent_docs().len();
    let error = signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert!(
        matches!(&error, SignerError::InvalidData(e) if e.to_string().contains("7.4.12")),
        "{error:?}"
    );
    assert_eq!(world.sent_docs().len(), sent);
    // Nothing is left in flight: the next call asks the Dispatch again.
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        error
    );
}

/// Whether `signer` holds [`Alert::RevocationPending`] for `app`.
fn revocation_pending(signer: &Signer, app: &[u8; 16]) -> bool {
    signer
        .alerts()
        .iter()
        .any(|a| matches!(a, Alert::RevocationPending { app_id, .. } if app_id == app))
}

#[tokio::test]
async fn test_key_recovery_run_returns_the_dispatch_error_of_its_revocation() {
    // The recovery's revocation of the app whose certificate wasn't found doesn't reach the
    // Dispatch. In a later run the Dispatch can't be reached for it, rate limits it, or
    // refuses it: the run returns the Dispatch's error, not one about a missing time, and the
    // app stays listed with its revocation pending (Dispatch spec 12.2 step 1, 12.8).
    let faults: [fn() -> DispatchFault; 3] = [
        || DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        },
        || DispatchFault::Error {
            path: "/revoke".into(),
            code: ErrorCode::RateLimited,
            current: serde_json::Value::Null,
        },
        || DispatchFault::Error {
            path: "/revoke".into(),
            code: ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        },
    ];
    for fault in faults {
        let world = World::new();
        let (_kept, lost, _) = two_apps(&world).await;
        let id = lost.keys.app_id_bytes();
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        // Both sends of the revocation the recovery makes.
        for _ in 0..2 {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/revoke".into(),
                after: 0,
            });
        }
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err();
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        // Every send of it in the run.
        for _ in 0..16 {
            world.dispatch.fail_next(fault());
        }
        let error = signer.run_due().await.unwrap_err();
        assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
        assert!(
            signer
                .identity_doc()
                .unwrap()
                .unwrap()
                .listed_cert(&id)
                .is_some()
        );
        assert!(revocation_pending(&signer, &id), "{:?}", signer.alerts());
    }
}

#[tokio::test]
async fn test_key_recovery_removal_waits_for_a_revocation_the_dispatch_refuses_again() {
    // The recovery's revocation of the app whose certificate wasn't found is taken with its
    // time, and the version removing the app is refused for good. The Dispatch then loses the
    // revocation and serves the app again, and refuses it when it is sent again: the earlier
    // time doesn't remove the app while the Dispatch serves it, and the revocation stays
    // pending (Dispatch spec 12.2 step 1, 12.8).
    let world = World::new();
    let (_kept, lost, _) = two_apps(&world).await;
    let id = lost.keys.app_id_bytes();
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    // The recovery's version goes through; the removal after it doesn't.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    let listed = |signer: &Signer| {
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    };
    assert!(listed(&signer));
    world.dispatch.forget_removal(id);
    // Every send of the revocation and every delivery in the run.
    for _ in 0..16 {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/revoke".into(),
            code: ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        });
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
    }
    let error = signer.run_due().await.unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    assert!(!world.dispatch.app(&id).departed);
    assert!(listed(&signer));
    assert!(revocation_pending(&signer, &id), "{:?}", signer.alerts());
}

#[tokio::test]
async fn test_key_recovery_removes_past_an_epoch_a_given_up_rotation_sent() {
    // A reduction's rotation stored the next epoch's keys and its version never arrived; the
    // device and the backup are lost. The app whose certificate isn't found is removed at
    // that epoch, which it may hold the keys of, so one more rotation follows.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (reduced, _) = joined(&world, &mut first, 3).await;
    let (lost, _) = joined(&world, &mut first, 5).await;
    let before = first.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes".into()]),
        expires_at: None,
    };
    first
        .renew(reduced.keys.app_id_bytes(), change)
        .await
        .unwrap_err();
    drop(first);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    withhold_certificate(&world, lost.keys.app_id_bytes());
    let mut signer = recovered(&world, &[]).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&lost.keys.app_id_bytes()).is_none());
    assert_eq!(newest.data_epoch(), before.data_epoch() + 2);
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_closes_a_reduction_after_the_removal() {
    // A reduction delivered, its closing never: the stale backup holds the earlier
    // certificate and the app's record the new one, so the closing is owed; another app's
    // certificate isn't found. The version that removes that app comes first, then the
    // closing.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (reduced, _) = joined(&world, &mut first, 3).await;
    let older_backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let (lost, _) = joined(&world, &mut first, 5).await;
    let id = reduced.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes".into()]),
        expires_at: None,
    };
    first.renew(id, change).await.unwrap_err();
    drop(first);
    let open = world.dispatch.identity_doc().unwrap();
    assert!(
        open.body()
            .renewed
            .iter()
            .any(|r| r.app_id == id && r.until.is_none())
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, older_backup);
    let current = world.dispatch.app(&id).renewed.unwrap();
    publish_record(&world, &reduced, &current);
    withhold_certificate(&world, lost.keys.app_id_bytes());
    let mut signer = recovered(&world, &[]).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&lost.keys.app_id_bytes()).is_none());
    assert!(newest.body().renewed.iter().all(|r| r.until.is_some()));
    signs_on(&world, &mut signer).await;
}

/// Damage the store's flow record, so the state stays readable and the records unusable.
fn damage_flow(world: &World, store: &MemoryStore) {
    let ns = signer_namespace(&world.key.public());
    let mut batch = WriteBatch::new();
    batch.put(&ns, b"flow".to_vec(), b"{".to_vec()).unwrap();
    store.commit(batch).unwrap();
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_keeps_their_floors_and_marks() {
    // The records are unusable, their state readable: its epochs past the service's next
    // one, or its own copy above the service's, stop the recovery.
    for case in ["epoch", "mark", "records behind"] {
        let world = World::new();
        let (mut first, memory) = world.enrolled().await;
        let older = first.identity_doc().unwrap().unwrap();
        first.set_record_max_age(Some(60)).await.unwrap();
        let newer = first.identity_doc().unwrap().unwrap();
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let expected = match case {
            "epoch" => {
                edit_state(&world, &memory, |state| {
                    state["epoch_through"] = (newer.data_epoch() + 2).into();
                });
                (newer.version(), newer.version())
            }
            "records behind" => {
                let seen = newer.version() + 1;
                edit_state(&world, &memory, |state| {
                    state["records_behind"] = seen.into();
                });
                (newer.version(), seen)
            }
            _ => {
                world.dispatch.deliver_identity(&older).unwrap();
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
                (older.version(), newer.version())
            }
        };
        damage_flow(&world, &memory);
        assert_eq!(
            survey(&world, &memory).await.unwrap_err(),
            refused(KeyRecoveryStop::ServiceBehind {
                dispatch_version: expected.0,
                seen_version: expected.1,
            }),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_keeps_the_signed_distrust_time() {
    // A replacement service started from the last backup before the revocation. The old
    // install's signed copy still holds the time the user picked, even after local damage.
    let old = World::new();
    let (mut first, store) = old.enrolled().await;
    let (app, _) = joined(&old, &mut first, 3).await;
    let id = app.keys.app_id_bytes();
    let backup = old.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let picked = START_MS - 3_600_000;
    first.revoke(id, Some(picked), confirmed()).await.unwrap();
    drop(first);
    damage_flow(&old, &store);

    let world = World::new();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup.clone());
    let replacement = Arc::new(MemoryStore::new());
    let loss = Signer::survey_provider_loss_with_key(
        world.env(replacement.clone()),
        world.keyring(),
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    let mut signer = Box::pin(Signer::declare_provider_loss_with_key(
        world.env(replacement),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&loss, &[]),
    ))
    .await
    .unwrap();
    let served = signer.set_record_max_age(Some(60)).await.unwrap();
    assert!(served.listed_cert(&id).is_some());
    drop(signer);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);

    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(
        shown.apps,
        [(
            id,
            AppFate::RevocationPending {
                distrust_from: Some(picked)
            }
        )]
    );
    let confirm = |shown: &KeyRecoverySurvey| {
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(shown, &[]))
    };
    // The older backup reappears after the first confirmation read. The enrollment
    // can go through, but the signer must still ask again before replacing the store.
    let home = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        IDENTITY_PATH.into(),
        1,
        Box::new(move || home.set(SIGNER_BACKUP_PATH, backup)),
    ));
    let snapshot = || {
        store
            .scan(&signer_namespace(&world.key.public()), b"", None, 10)
            .unwrap()
    };
    let before = snapshot();
    let enrollments = world.distinct_requests("POST", "/enroll");
    assert_eq!(
        Signer::restore_over_unusable(world.env(store.clone()), world.keyring(), confirm(&shown))
            .await
            .unwrap_err(),
        refused(KeyRecoveryStop::SurveyChanged)
    );
    assert_eq!(world.distinct_requests("POST", "/enroll"), enrollments + 1);
    assert_eq!(snapshot(), before);
    let again = survey(&world, &store).await.unwrap();
    assert!(matches!(again.backup, BackupFound::Stale { .. }));
    assert_eq!(again.apps, shown.apps);
    let mut signer =
        Signer::restore_over_unusable(world.env(store), world.keyring(), confirm(&again))
            .await
            .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(
        newest
            .body()
            .removed
            .iter()
            .any(|r| r.app_id == id && r.distrust_from == picked)
    );
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_goes_on_at_the_service_they_named() {
    // The only copy naming the service is the unusable records' own. The recovery's
    // enrollment doesn't arrive: nothing was written over the records, and run again the
    // recovery goes ahead.
    let world = World::new();
    let (first, memory) = world.enrolled().await;
    drop(first);
    world.homeserver.files.lock().unwrap().clear();
    damage_flow(&world, &memory);
    let shown = survey(&world, &memory).await.unwrap();
    let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    Signer::restore_over_unusable(
        world.env(memory.clone()),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed().and_key_recovery(confirmation),
    )
    .await
    .unwrap_err();
    let shown_again = survey(&world, &memory).await.unwrap();
    assert_eq!(shown_again, shown);
    let mut signer = Signer::restore_over_unusable(
        world.env(memory),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown_again, &[])),
    )
    .await
    .unwrap();
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_flow_holds_only_an_existing_enrollment() {
    // A stored recovery whose enrollment names App IDs or a document, or another creation
    // than its observation, that isn't signed, or that has none, doesn't load.
    use pubky_dispatch_core::records::{
        Enrollment, EnrollmentBody, EnrollmentIntent, IdentityPolicy,
    };
    for case in [
        "revoked",
        "document",
        "creation",
        "preparing",
        "observation signature",
        "enrollment signature",
    ] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        let doc = first.identity_doc().unwrap().unwrap();
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        });
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err();
        let ns = signer_namespace(&world.key.public());
        let bytes = store.get(&ns, b"flow").unwrap().unwrap();
        let mut flow: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let ready = &mut flow["KeyRecover"]["enrollment"]["Ready"];
        let created = world.dispatch.created();
        let mut body = EnrollmentBody {
            identity: world.key.public(),
            origin: pubky_dispatch_client::testing::DISPATCH_ORIGIN.into(),
            nonce: [1; 16],
            intent: EnrollmentIntent::Existing { created },
            policy: IdentityPolicy::default(),
            identity_doc: None,
            revoked_apps: None,
        };
        match case {
            "revoked" => body.revoked_apps = Some(vec![[9; 16]]),
            "document" => body.identity_doc = Some(doc.signed().clone()),
            "creation" => {
                body.intent = EnrollmentIntent::Existing {
                    created: created - 1,
                }
            }
            _ => {}
        }
        let flip = |value: &mut serde_json::Value| {
            let text = value.as_str().unwrap().to_owned();
            let mut bytes = pubky_dispatch_core::enc::unb64(&text).unwrap();
            bytes[0] ^= 1;
            *value = pubky_dispatch_core::enc::b64(&bytes).into();
        };
        match case {
            "preparing" => {
                flow["KeyRecover"]["enrollment"] = serde_json::json!({ "Preparing": {
                    "nonce": vec![1u8; 16],
                    "policy": serde_json::to_value(IdentityPolicy::default()).unwrap(),
                    "revoked_apps": [],
                }});
            }
            "observation signature" => flip(&mut ready["observation"]["sig"]),
            "enrollment signature" => flip(&mut ready["enrollment"]["sig"]),
            _ => {
                let signed = Enrollment::sign(&world.key, body).unwrap();
                ready["enrollment"] = serde_json::to_value(signed.signed()).unwrap();
            }
        }
        let mut batch = WriteBatch::new();
        batch
            .put(&ns, b"flow".to_vec(), serde_json::to_vec(&flow).unwrap())
            .unwrap();
        store.commit(batch).unwrap();
        assert!(
            Signer::open(world.env(store), world.keyring())
                .await
                .is_err(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_survey_binds_the_revoked_set_the_backup_and_the_copy() {
    // Between the survey and its confirmation the Dispatch shows another revoked App ID, the
    // backup goes, or the service takes another version: the recovery is refused.
    for case in ["revoked", "backup", "copy"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        drop(first);
        racer_won_and_lost(&world).await;
        let store = Arc::new(MemoryStore::new());
        let shown = survey(&world, &store).await.unwrap();
        match case {
            // The recovery's own read of `GET /apps` comes after the restore's.
            "revoked" => {
                for _ in 0..2 {
                    world.dispatch.fail_next(DispatchFault::Replace {
                        path: "/apps".into(),
                        member: "apps".into(),
                        value: serde_json::Value::Array(vec![status([1; 16], |_| {})]),
                    });
                }
            }
            "backup" => {
                world
                    .homeserver
                    .files
                    .lock()
                    .unwrap()
                    .remove(SIGNER_BACKUP_PATH);
            }
            _ => {
                let other =
                    world.other_install_version(&world.dispatch.identity_doc().unwrap(), [8; 16]);
                world.dispatch.deliver_identity(&other).unwrap();
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
            }
        }
        assert_eq!(
            Signer::restore_new(
                world.env(store),
                world.keyring(),
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            )
            .await
            .unwrap_err(),
            refused(KeyRecoveryStop::SurveyChanged),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_leaves_a_departure_to_the_routine_removal() {
    // A listed app left at the Dispatch: the version after the recovery's removes it as a
    // routine run does, telling the user it left.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    drop(first);
    world.dispatch.leave(app.keys.app_id_bytes()).unwrap();
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(
        shown.apps,
        [(
            app.keys.app_id_bytes(),
            AppFate::RemovedAtDispatch {
                distrust_from: None
            }
        )]
    );
    assert!(!shown.revoked.contains(&app.keys.app_id_bytes()));
    let signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&app.keys.app_id_bytes()).is_none());
    assert!(signer.alerts().contains(&Alert::RemovedAtDispatch {
        app_id: app.keys.app_id_bytes(),
        left: true,
    }));
}

#[tokio::test]
async fn test_key_recovery_survey_shows_a_backup_one_version_ahead_as_matching() {
    // The backup's version was signed and not delivered: the restore delivers it first and
    // loses nothing, and the survey says so instead of refusing.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    first.set_record_max_age(Some(86_400)).await.unwrap_err();
    drop(first);
    let shown = survey(&world, &Arc::new(MemoryStore::new())).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
}

#[tokio::test]
async fn test_key_recovery_then_a_provider_loss_before_the_removal() {
    // The recovery's version lists an app whose certificate wasn't found, and the service is
    // lost before the version removing it: the provider loss goes on at another service, its
    // backup written once its version has won, and the app is removed there.
    const NEW_ORIGIN: &str = "https://recovery.example";
    let world = World::new();
    let (kept, lost, _) = two_apps(&world).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    for _ in 0..2 {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    let service = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(NEW_ORIGIN, &service);
    let mut env = world.env(store);
    env.transport = router.clone();
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(newest.inbox().url, NEW_ORIGIN);
    assert!(newest.listed_cert(&lost.keys.app_id_bytes()).is_none());
    assert!(newest.listed_cert(&kept.keys.app_id_bytes()).is_some());
    assert_eq!(world.backup().identity_doc().signed(), newest.signed());
    let later = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(world.backup().identity_doc().signed(), later.signed());
}

#[tokio::test]
async fn test_key_recovery_provider_loss_backup_waits_for_the_removal() {
    // As above, and the revocation at the new service fails too: the provider loss's version
    // is delivered, and its backup stays owed, shown, until the version removing the app
    // writes it.
    const NEW_ORIGIN: &str = "https://recovery.example";
    let world = World::new();
    let (kept, lost, _) = two_apps(&world).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    for _ in 0..2 {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    let service = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(NEW_ORIGIN, &service);
    let mut env = world.env(store);
    env.transport = router.clone();
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let before = world.homeserver.file(SIGNER_BACKUP_PATH);
    for _ in 0..4 {
        service.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    let delivered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(delivered.inbox().url, NEW_ORIGIN);
    assert!(delivered.listed_cert(&lost.keys.app_id_bytes()).is_some());
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH), before);
    // The revocation is sent again until the service takes it.
    let mut later = signer.set_record_max_age(Some(60)).await;
    for _ in 0..4 {
        if later.is_ok() {
            break;
        }
        later = signer.set_record_max_age(Some(60)).await;
    }
    let later = later.unwrap();
    assert!(later.listed_cert(&lost.keys.app_id_bytes()).is_none());
    assert!(later.listed_cert(&kept.keys.app_id_bytes()).is_some());
    assert_eq!(world.backup().identity_doc().signed(), later.signed());
}

#[tokio::test]
async fn test_key_recovery_counts_retained_revocations_before_taking_new_ids() {
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let older = first.identity_doc().unwrap().unwrap();
    let (app, _) = joined(&world, &mut first, 3).await;
    revoked_and_purged(&mut first, &app).await;
    let served = first.identity_doc().unwrap().unwrap();
    drop(first);

    // Only the service still lists the revoked app. A signer with room takes its ID.
    let store = Arc::new(MemoryStore::new());
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &older, &[]));
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.revoked, [app.keys.app_id_bytes()]);

    // This backup already accounts for more than seven eighths of a move's enrollment.
    // Its revocations stay, and recovering again leaves room to approve a new app.
    let retained: Vec<_> = (0..6_000_u128).map(u128::to_be_bytes).collect();
    let bytes = pubky_dispatch_core::records::Enrollment::max_request_len(
        &served.body().policy,
        Some(served.signed()),
        &retained,
    )
    .unwrap();
    let limit = pubky_dispatch_core::http::body_cap("POST", "/v1/enroll").unwrap();
    assert!((limit - limit / 8..limit).contains(&bytes));
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_holding(&world, &older, &retained),
    );
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.revoked.len(), retained.len());
    assert_eq!(shown.revoked, retained);
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let again = signer.survey_key_recovery().await.unwrap();
    assert_eq!(again.revoked, retained);
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&again, &[]))
        .await
        .unwrap();
    let mut saved = world.backup().revoked_apps().to_vec();
    saved.sort_unstable();
    assert_eq!(saved, retained);
    joined(&world, &mut signer, 5).await;
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_leaves_room_for_the_identitys_own_versions() {
    // The service shows ten thousand App IDs revoked that no copy names: the recovery takes
    // no more than leave room for the identity's own later versions, and a new app is
    // approved afterwards.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let at = pubky_dispatch_core::time::rfc3339(START_MS);
    let many: Vec<serde_json::Value> = (0..10_000u32)
        .map(|i| {
            let mut id = [7; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            status(id, |s| {
                s["revoked_at"] = at.clone().into();
                s["last_seen"] = at.clone().into();
            })
        })
        .collect();
    // The survey's read, the recovery's, and its step's.
    for _ in 0..3 {
        world.dispatch.fail_next(DispatchFault::Replace {
            path: "/apps".into(),
            member: "apps".into(),
            value: serde_json::Value::Array(many.clone()),
        });
    }
    let mut signer = recovered(&world, &[]).await.unwrap();
    assert!(!world.backup().revoked_apps().is_empty());
    joined(&world, &mut signer, 3).await;
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_keeps_their_revocations() {
    // The user revoked an app, from a time they picked, and the Dispatch never took it; then
    // the flow record is damaged and the backup is gone. The readable state binds the
    // recovery: the app is removed from the picked time, and another app, whose record is
    // gone, stays with the certificate the state holds. A refusal before the recovery's
    // commit leaves the records as found.
    let world = World::new();
    let (mut first, memory) = world.enrolled().await;
    let (app, _) = joined(&world, &mut first, 3).await;
    let (other, _) = joined(&world, &mut first, 5).await;
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(&app_record_path(&other.keys.app_id_bytes()));
    let id = app.keys.app_id_bytes();
    let picked = START_MS - 3_600_000;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    first
        .revoke(id, Some(picked), confirmed())
        .await
        .unwrap_err();
    drop(first);
    damage_flow(&world, &memory);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let shown = survey(&world, &memory).await.unwrap();
    assert_eq!(
        shown.apps,
        [
            (
                id,
                AppFate::RevocationPending {
                    distrust_from: Some(picked)
                }
            ),
            (other.keys.app_id_bytes(), AppFate::Stays)
        ]
    );
    let confirm = || {
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
    };
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/enroll".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    let error =
        Signer::restore_over_unusable(world.env(memory.clone()), world.keyring(), confirm())
            .await
            .unwrap_err();
    assert!(unavailable_for_now(&error), "{error:?}");
    assert_eq!(survey(&world, &memory).await.unwrap(), shown);
    let mut signer = Signer::restore_over_unusable(world.env(memory), world.keyring(), confirm())
        .await
        .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert!(newest.listed_cert(&id).is_none());
    assert!(newest.listed_cert(&other.keys.app_id_bytes()).is_some());
    let removed: Vec<_> = newest
        .body()
        .removed
        .iter()
        .map(|r| (r.app_id, r.distrust_from))
        .collect();
    assert_eq!(removed, [(id, picked)]);
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_reads_the_copy_as_signed() {
    // A copy carrying a member this signer doesn't read, signed by the identity key: at the
    // service, the recovery refuses rather than drop it; on the Homeserver, at the service's
    // version, it is another document there, though both read alike.
    for case in ["service", "homeserver"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        let doc = first.identity_doc().unwrap().unwrap();
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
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
        let unknown = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
        assert_eq!(unknown.body(), plain.body());
        let expected = match case {
            "service" => {
                world.dispatch.deliver_identity(&unknown).unwrap();
                Refusal::WrittenByLaterVersion
            }
            _ => {
                world.dispatch.deliver_identity(&plain).unwrap();
                world
                    .homeserver
                    .set(IDENTITY_PATH, serde_json::to_vec(unknown.signed()).unwrap());
                Refusal::KeyRecovery(KeyRecoveryStop::ServiceBehind {
                    dispatch_version: plain.version(),
                    seen_version: plain.version(),
                })
            }
        };
        assert_eq!(
            survey(&world, &Arc::new(MemoryStore::new()))
                .await
                .unwrap_err(),
            SignerError::Refused(expected),
            "{case}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_takes_a_copy_in_another_writers_encoding() {
    // Another conforming signer wrote the copy: pretty-printed, or with its members in
    // another order and an absent one written as `null`. Nothing in it is unknown, so the
    // recovery goes ahead (Dispatch wire 1.1).
    for case in ["pretty", "reordered"] {
        let world = World::new();
        let (first, _) = world.enrolled().await;
        let doc = first.identity_doc().unwrap().unwrap();
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let mut body = doc.body().clone();
        body.version += 1;
        let plain = IdentityDoc::sign(&world.key, body).unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&plain.signed().body_bytes().unwrap()).unwrap();
        let bytes = match case {
            "pretty" => serde_json::to_vec_pretty(&value).unwrap(),
            _ => {
                value["record_max_age"] = serde_json::Value::Null;
                let mut members: Vec<(String, serde_json::Value)> =
                    value.as_object().unwrap().clone().into_iter().collect();
                members.reverse();
                let reordered = members
                    .iter()
                    .map(|(name, value)| {
                        format!("{}:{}", serde_json::to_string(name).unwrap(), value)
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{{{reordered}}}").into_bytes()
            }
        };
        assert_ne!(bytes, plain.signed().body_bytes().unwrap(), "{case}");
        let signed = world
            .key
            .sign_doc(pubky_dispatch_core::labels::sig::IDENTITY, &[], bytes);
        let other = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
        assert_eq!(other.body(), plain.body(), "{case}");
        world.dispatch.deliver_identity(&other).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
        let mut signer = recovered(&world, &[]).await.unwrap();
        assert_eq!(
            signer.identity_doc().unwrap().unwrap().version(),
            other.version() + 1,
            "{case}"
        );
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_key_recovery_past_a_backup_naming_a_service_gone_or_limiting_its_rate() {
    // The backup was rolled back to a version that named a former service, now gone or
    // answering with a `429`, while the account is served elsewhere: under the key
    // confirmation that backup counts as stale, and the recovery goes ahead at the service
    // the newest copy names.
    for limited in [false, true] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let doc = first.identity_doc().unwrap().unwrap();
        first.set_record_max_age(Some(60)).await.unwrap();
        drop(first);
        let service = ScriptedDispatch::unenrolled_at(
            &world.key,
            [0x6e; 32],
            Arc::clone(&world.clock),
            FORMER,
        );
        let mut body = doc.body().clone();
        body.inbox = pubky_dispatch_core::records::Inbox::new(FORMER, service.service_key());
        let former = IdentityDoc::sign(&world.key, body).unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, backup_holding(&world, &former, &[]));
        let router = Arc::new(Router::new());
        router.add_dispatch(
            pubky_dispatch_client::testing::DISPATCH_ORIGIN,
            &world.dispatch,
        );
        let store = Arc::new(MemoryStore::new());
        let mut env = world.env(store.clone());
        env.transport = router.clone();
        let shown = Signer::survey_key_recovery_new(env, world.keyring())
            .await
            .unwrap();
        assert_eq!(shown.backup, BackupFound::Stale { version: 1 });
        if limited {
            router.add_dispatch(FORMER, &service);
            service.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::RateLimited,
                current: serde_json::Value::Null,
            });
        }
        let mut env = world.env(store);
        env.transport = router;
        let mut signer = Signer::restore_new(
            env,
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap();
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_key_recovery_at_a_given_service_past_a_backup_naming_a_former_one() {
    // The Homeserver lost its copy, and the backup names a former service, which can't be
    // reached, or whose origin now answers without a signature. Only the user knows the
    // service that serves the account: the recovery they confirmed there goes on past that
    // backup, which the former service can't check any more (Dispatch spec 12.8).
    for parked in [false, true] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let doc = first.identity_doc().unwrap().unwrap();
        first.set_record_max_age(Some(60)).await.unwrap();
        drop(first);
        let mut body = doc.body().clone();
        body.inbox = pubky_dispatch_core::records::Inbox::new(FORMER, body.inbox.service_key);
        let former = IdentityDoc::sign(&world.key, body).unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, backup_holding(&world, &former, &[]));
        world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
        let router = Arc::new(Router::new());
        router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
        if parked {
            let answers = MockTransport::with_handler(|_| Ok(unsigned(404)));
            router.add(FORMER, Arc::new(answers));
        }
        let store = Arc::new(MemoryStore::new());
        let shown = Signer::survey_key_recovery_new_at(
            routed(&world, &store, &router),
            world.keyring(),
            DISPATCH_ORIGIN,
        )
        .await
        .unwrap();
        assert_eq!(shown.backup, BackupFound::Stale { version: 1 });
        let mut signer = Signer::restore_new(
            routed(&world, &store, &router),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap();
        signs_on(&world, &mut signer).await;
    }
}

/// How the former service answers for the account.
#[derive(Clone, Copy, Debug)]
enum FormerAnswer {
    /// It can't be reached.
    Unreachable,
    /// Its origin is someone else's, whose answer carries no signature.
    Parked,
    /// `503 staged`, signed.
    Staged,
    /// `503 recovery_required`, signed, naming the generation the recovery there left.
    RecoveryRequired,
}

/// A recovery with the key alone at a service the user gave, [`CURRENT`], past a backup that
/// holds the version that started a recovery at [`FORMER`], which answers `answer`. The
/// Homeserver's copy is there only if `published`.
async fn past_a_mid_recovery_backup(answer: FormerAnswer, published: bool) {
    let world = World::new();
    let moved = moved_twice(&world).await;
    let newest = moved.current.identity_doc().unwrap();
    let backup = moved.former_files.0.clone();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    if !published {
        world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    }
    let refuse = |code, current| {
        moved.former.fail_next(DispatchFault::Error {
            path: "/apps".into(),
            code,
            current,
        });
    };
    match answer {
        FormerAnswer::Unreachable => moved.router.remove(FORMER),
        FormerAnswer::Parked => {
            let answers = MockTransport::with_handler(|_| Ok(unsigned(404)));
            moved.router.add(FORMER, Arc::new(answers));
        }
        FormerAnswer::Staged => refuse(ErrorCode::Staged, serde_json::Value::Null),
        FormerAnswer::RecoveryRequired => {
            let notice = pubky_dispatch_core::http::RecoveryNotice {
                generation: moved.first.generation(),
                reason: pubky_dispatch_core::http::NoticeReason::Behind,
                permanent: false,
            };
            refuse(ErrorCode::RecoveryRequired, notice.to_current());
        }
    }
    let store = Arc::new(MemoryStore::new());
    let shown = Signer::survey_key_recovery_new_at(
        routed(&world, &store, &moved.router),
        world.keyring(),
        CURRENT,
    )
    .await
    .unwrap();
    let version = moved.at_former.version();
    assert_eq!(shown.backup, BackupFound::Stale { version });
    let signer = Signer::restore_new(
        routed(&world, &store, &moved.router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_or_else(|error| panic!("{answer:?}, {published}: {error:?}"));
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.inbox(), newest.inbox(), "{answer:?}, {published}");
    assert_eq!(doc.generation(), newest.generation());
    assert_eq!(doc.version(), newest.version() + 1);
    assert_eq!(doc.body().signer, signer.install_id());
}

#[tokio::test]
async fn test_key_recovery_at_a_given_service_past_a_mid_recovery_backup_unchecked() {
    // The former service's origin answers without a signature. The user gave the service that
    // serves the account now, and confirmed the recovery there: it goes on, also where the
    // Homeserver lost its copy (Dispatch spec 12.8, Dispatch wire 3.13).
    for published in [false, true] {
        past_a_mid_recovery_backup(FormerAnswer::Parked, published).await;
    }
}

#[tokio::test]
async fn test_key_recovery_at_a_given_service_past_a_mid_recovery_backup_holding_no_copy() {
    // The former service can't be reached, holds the account staged, or awaits a recovery:
    // restoring the backup would count each as no copy and take the old recovery up again
    // there, in place of the one the user confirmed at the service that serves the account
    // now (Dispatch spec 12.8, Dispatch wire 3.13).
    for answer in [
        FormerAnswer::Unreachable,
        FormerAnswer::Staged,
        FormerAnswer::RecoveryRequired,
    ] {
        for published in [false, true] {
            past_a_mid_recovery_backup(answer, published).await;
        }
    }
}

#[tokio::test]
async fn test_key_recovery_survey_returns_a_read_the_store_failed() {
    // A read that fails says nothing about the records, whether there are none or damaged ones:
    // the survey returns the store's error, asks nothing, and goes on once the store reads.
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    drop(signer);
    let damaged = unreadable_state(&snapshot(&world, &store));
    replace(&world, &store, &damaged);
    for held in [Arc::new(MemoryStore::new()), store] {
        let flaky = FlakyStore::new(held);
        let survey = || Signer::survey_key_recovery_new(world.env(flaky.clone()), world.keyring());
        let sent = world.transport.requests().len();
        flaky.fail_read(1);
        assert_eq!(
            survey().await.unwrap_err(),
            SignerError::Store(StoreError::Unavailable)
        );
        assert_eq!(world.transport.requests().len(), sent);
        survey().await.unwrap();
    }
}

#[tokio::test]
async fn test_key_only_surveys_wait_out_an_outage_after_the_discovery() {
    // The service stops answering between its account discovery and `GET /apps`, whose server
    // error an intermediary gives: the discovery asked again gets no answer, so nothing shows
    // that the account is refused. Both surveys return the error, and the same call goes
    // through once the service answers (Dispatch spec 12.8).
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    for loss in [false, true] {
        let survey = async || {
            let env = world.env(Arc::new(MemoryStore::new()));
            if loss {
                Signer::survey_provider_loss_with_key(env, world.keyring(), DISPATCH_ORIGIN).await
            } else {
                Signer::survey_key_recovery_new(env, world.keyring()).await
            }
        };
        world.dispatch.fail_next(DispatchFault::ErrorSignedWith {
            path: "/apps".into(),
            code: ErrorCode::Unavailable,
            secret: [0x77; 32],
        });
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/account".into(),
            after: 1,
        });
        let error = survey().await.unwrap_err();
        assert!(
            dispatch_error(&error, |error| matches!(
                error,
                ClientError::BadServiceSignature { status: 503 }
            )),
            "{loss}: {error:?}"
        );
        survey().await.unwrap();
    }
}

#[tokio::test]
async fn test_key_recovery_only_the_local_copy_names_the_current_service() {
    let world = World::new();
    let (first, store) = world.enrolled().await;
    let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    drop(first);
    let current =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), CURRENT);
    let router = Arc::new(Router::new());
    router.add_dispatch(CURRENT, &current);
    let mut signer = Signer::open(routed(&world, &store, &router), world.keyring())
        .await
        .unwrap();
    let before = signer
        .declare_provider_loss(CURRENT, confirmed())
        .await
        .unwrap();
    drop(signer);

    // The former service is unreachable. Only the install's verified copy puts the
    // backup behind a change of service (Dispatch wire 3.13).
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let mut signer = Signer::open(routed(&world, &store, &router), world.keyring())
        .await
        .unwrap();
    let shown = signer.survey_key_recovery().await.unwrap();
    assert_eq!(shown.origin, CURRENT);
    assert_eq!(shown.backup, BackupFound::Stale { version: 1 });
    let from = router.log().len();
    let recovered = signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap();
    assert!(
        router.log()[from..]
            .iter()
            .any(|line| line.contains(DISPATCH_ORIGIN) && line.ends_with("/apps"))
    );
    assert_eq!(recovered.inbox(), before.inbox());
    assert_eq!(recovered.version(), before.version() + 1);
    assert_eq!(current.identity_doc().unwrap().hash(), recovered.hash());
}

#[tokio::test]
async fn test_key_recovery_waits_out_its_own_service_failing_for_now() {
    // The backup names the service the newest copy names, which can't be reached for now:
    // the restore returns that error, and the next try goes on, here past the stale backup.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let doc = first.identity_doc().unwrap().unwrap();
    first.set_record_max_age(Some(60)).await.unwrap();
    drop(first);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &doc, &[]));
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let error = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_takes_the_earliest_picked_time() {
    // The install's records and the backup picked different times to distrust one app from:
    // whichever holds the earlier one, the survey and the recovery take it.
    for records_earlier in [true, false] {
        let world = World::new();
        let (mut first, memory) = world.enrolled().await;
        let (app, _) = joined(&world, &mut first, 3).await;
        let id = app.keys.app_id_bytes();
        let backed_up = START_MS - 3_600_000;
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        first
            .revoke(id, Some(backed_up), confirmed())
            .await
            .unwrap_err();
        // The next version's backup holds the revocation with that time.
        first.set_record_max_age(Some(60)).await.unwrap();
        drop(first);
        let own = if records_earlier {
            backed_up - 3_600_000
        } else {
            backed_up + 1_800_000
        };
        edit_state(&world, &memory, |state| {
            state["revoking"][0]["distrust_from"] = own.into();
        });
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        let shown = signer.survey_key_recovery().await.unwrap();
        let earliest = own.min(backed_up);
        assert!(
            shown.apps.contains(&(
                id,
                AppFate::RevocationPending {
                    distrust_from: Some(earliest)
                }
            )),
            "{records_earlier}: {:?}",
            shown.apps
        );
    }
}

#[tokio::test]
async fn test_key_recovery_at_a_service_the_user_gives() {
    // No copy names the service that serves the account: the Homeserver lost its copy and
    // the backup, or its copy names a former service. The user gives the origin; the
    // service's copy there passes every rule, and the recovery goes ahead.
    for case in ["no copy", "former service"] {
        let world = World::new();
        let (mut first, _) = world.enrolled().await;
        let (app, _) = joined(&world, &mut first, 5).await;
        let doc = first.identity_doc().unwrap().unwrap();
        drop(first);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        let router = Arc::new(Router::new());
        router.add_dispatch(
            pubky_dispatch_client::testing::DISPATCH_ORIGIN,
            &world.dispatch,
        );
        if case == "no copy" {
            world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
        } else {
            let mut body = doc.body().clone();
            body.version -= 1;
            body.inbox = pubky_dispatch_core::records::Inbox::new(
                "https://former.example",
                doc.inbox().service_key,
            );
            let former = IdentityDoc::sign(&world.key, body).unwrap();
            world
                .homeserver
                .set(IDENTITY_PATH, serde_json::to_vec(former.signed()).unwrap());
        }
        let store = Arc::new(MemoryStore::new());
        let env = || {
            let mut env = world.env(store.clone());
            env.transport = router.clone();
            env
        };
        let refusal = Signer::survey_key_recovery_new(env(), world.keyring())
            .await
            .unwrap_err();
        match case {
            "no copy" => assert_eq!(refusal, refused(KeyRecoveryStop::NoCopy)),
            _ => assert!(matches!(refusal, SignerError::Dispatch(_)), "{refusal:?}"),
        }
        let shown = Signer::survey_key_recovery_new_at(
            env(),
            world.keyring(),
            pubky_dispatch_client::testing::DISPATCH_ORIGIN,
        )
        .await
        .unwrap();
        assert!(shown.origin_supplied, "{case}");
        assert_eq!(shown.version, doc.version(), "{case}");
        let mut signer = Signer::restore_new(
            env(),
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
                .is_some(),
            "{case}"
        );
        signs_on(&world, &mut signer).await;
    }
}

#[tokio::test]
async fn test_key_recovery_at_a_given_service_keeps_the_rules() {
    // An origin the user gives is held to every rule: a service whose copy is behind the
    // Homeserver's is refused there as anywhere.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let doc = first.identity_doc().unwrap().unwrap();
    first.set_record_max_age(Some(60)).await.unwrap();
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let mut body = doc.body().clone();
    body.version += 5;
    let ahead = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(ahead.signed()).unwrap());
    let refusal = Signer::survey_key_recovery_new_at(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        refusal,
        SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::ServiceBehind { .. }))
    ));
}

/// The next version after the Dispatch's copy, its body edited by `edit` and signed by the
/// identity key, delivered to the Dispatch and published; the backup removed.
fn copy_edited(world: &World, edit: impl FnOnce(&mut serde_json::Value)) -> IdentityDoc {
    let doc = world.dispatch.identity_doc().unwrap();
    let mut body = doc.body().clone();
    body.version += 1;
    let plain = IdentityDoc::sign(&world.key, body).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&plain.signed().body_bytes().unwrap()).unwrap();
    edit(&mut value);
    let signed = world.key.sign_doc(
        pubky_dispatch_core::labels::sig::IDENTITY,
        &[],
        serde_json::to_vec(&value).unwrap(),
    );
    let edited = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
    assert_eq!(edited.body(), plain.body());
    world.dispatch.deliver_identity(&edited).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(edited.signed()).unwrap());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    edited
}

/// Puts a member's value somewhere in a copy's body.
type Put = fn(&mut serde_json::Value, serde_json::Value);

#[tokio::test]
async fn test_key_recovery_refuses_an_unknown_member_whatever_its_value() {
    // A member this signer doesn't read, at the top or nested in an app, the inbox, the
    // policy or a removal, is refused even when it is `null`, `[]` or `{}`: an empty list
    // may be a later signer's restriction, which the recovery's version would drop.
    let places: Vec<(&str, Put)> = vec![
        ("top", |v, x| v["later_member"] = x),
        ("app", |v, x| v["apps"][0]["later_member"] = x),
        ("inbox", |v, x| v["inbox"]["later_member"] = x),
        ("policy", |v, x| v["policy"]["later_member"] = x),
        ("connect requests", |v, x| {
            v["policy"]["connect_requests"]["later_member"] = x;
        }),
        ("removal", |v, x| v["removed"][0]["later_member"] = x),
    ];
    for (place, put) in places {
        for value in [
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::Value::Null,
        ] {
            let world = World::new();
            let (mut first, _) = world.enrolled().await;
            let (_, _) = joined(&world, &mut first, 3).await;
            let (gone, _) = joined(&world, &mut first, 5).await;
            first
                .revoke(gone.keys.app_id_bytes(), None, confirmed())
                .await
                .unwrap();
            drop(first);
            copy_edited(&world, |v| put(v, value.clone()));
            assert_eq!(
                survey(&world, &Arc::new(MemoryStore::new()))
                    .await
                    .unwrap_err(),
                SignerError::Refused(Refusal::WrittenByLaterVersion),
                "{place} {value}"
            );
        }
    }
}

#[tokio::test]
async fn test_key_recovery_takes_members_it_leaves_out_written_empty() {
    // The members this signer leaves out when absent or empty, written `null` or empty by
    // another writer, are no unknown members: the recovery goes ahead.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    let edited = copy_edited(&world, |v| {
        v["record_max_age"] = serde_json::Value::Null;
        v["service_keys"] = serde_json::json!([]);
        v["renewed"] = serde_json::json!([]);
    });
    let mut signer = recovered(&world, &[]).await.unwrap();
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().version(),
        edited.version() + 1
    );
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_past_a_backup_its_service_refuses() {
    // The backup names the service and key the newest copy names, but an account creation
    // that service no longer answers for: without the key confirmation the restore returns
    // the service's refusal, as before; with it, the recovery goes ahead without the backup.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let doc = first.identity_doc().unwrap().unwrap();
    first.set_record_max_age(Some(60)).await.unwrap();
    drop(first);
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        doc.clone(),
        world.backup().account_created() - 1_000,
        &[],
        &[],
        pubky_dispatch_core::records::Limits::default(),
        &[],
        None,
    )
    .unwrap();
    let backup = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    let error = restored(&world).await.unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    let mut signer = recovered(&world, &[]).await.unwrap();
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_never_delivers_into_a_replaced_account() {
    // The account is erased and created again between the recovery's commit and its step:
    // its enrollment, bound to the account surveyed, is refused there, and nothing is
    // delivered into the replacement. Surveyed afresh, the replacement is shown as such.
    let world = World::new();
    let (first, _) = world.enrolled().await;
    drop(first);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    world.create_after_erasure().await;
    let result = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await;
    assert!(result.is_err());
    assert!(world.dispatch.identity_doc().is_none());
    assert!(survey(&world, &Arc::new(MemoryStore::new())).await.is_err());
}

// A recovery with the key alone left pending, then the backup back (Dispatch spec 12.8).

/// Where a recovery with the key alone was left pending: a store of its own, or in place.
#[derive(Clone, Copy, PartialEq)]
enum Pending {
    NewStore,
    InPlace,
}

/// An install with the app X listed, its backup gone, and a recovery with the key alone
/// left pending `at`: the answer to its enrollment was lost. The backup is put back unless
/// `missing`. Returns the store the recovery is pending on, the in-place install, X's App ID
/// and the version before.
async fn pending_with_x(
    world: &World,
    at: Pending,
    missing: bool,
) -> (Arc<MemoryStore>, Option<Signer>, [u8; 16], IdentityDoc) {
    let (mut first, memory) = world.enrolled().await;
    let (x, _) = joined(world, &mut first, 3).await;
    let before = first.identity_doc().unwrap().unwrap();
    let backup = world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    let (store, kept) = match at {
        Pending::NewStore => {
            drop(first);
            let store = Arc::new(MemoryStore::new());
            let shown = survey(world, &store).await.unwrap();
            Signer::restore_new(
                world.env(store.clone()),
                world.keyring(),
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            )
            .await
            .unwrap_err();
            (store, None)
        }
        Pending::InPlace => {
            let shown = first.survey_key_recovery().await.unwrap();
            first
                .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
                .await
                .unwrap_err();
            assert!(first.pending_key_recovery().is_some());
            (memory, Some(first))
        }
    };
    if !missing {
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    }
    (store, kept, x.keys.app_id_bytes(), before)
}

/// A fresh survey on the store the recovery is pending on, shown and confirmed with X
/// dropped; with the backup back, it shows that backup matching and X staying.
async fn dropping_x(
    world: &World,
    store: &Arc<MemoryStore>,
    signer: Option<&mut Signer>,
    x: [u8; 16],
    matching: bool,
) -> KeyRecoveryConfirmed {
    let shown = match signer {
        Some(signer) => signer.survey_key_recovery().await.unwrap(),
        None => survey(world, store).await.unwrap(),
    };
    if matching {
        assert_eq!(shown.backup, BackupFound::Matches);
        assert!(shown.apps.contains(&(x, AppFate::Stays)));
    }
    KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[x])
}

/// The backup was restored from: X still listed and not revoked, the version after `before`
/// naming this install, and no recovery left pending; then it signs on.
async fn restored_from_the_backup(
    world: &World,
    signer: &mut Signer,
    x: [u8; 16],
    before: &IdentityDoc,
) {
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&x).is_some());
    assert_eq!(doc.version(), before.version() + 1);
    assert_eq!(doc.body().signer, signer.install_id());
    assert_eq!(signer.pending_key_recovery(), None);
    signs_on(world, signer).await;
    // Nothing revokes it: not the version signed since, not the backup it wrote.
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&x)
            .is_some()
    );
    assert!(!world.backup().revoked_apps().contains(&x));
}

/// The signer records `store` holds.
fn records(world: &World, store: &MemoryStore) -> Vec<pubky_dispatch_client::store::KeyValue> {
    store
        .scan(&signer_namespace(&world.key.public()), b"", None, 1_000)
        .unwrap()
}

#[tokio::test]
async fn test_key_recovery_pending_on_a_new_store_gives_way_to_a_matching_backup() {
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_over_unusable_records_gives_way_to_a_matching_backup() {
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let mut signer = Signer::restore_over_unusable(
        world.env(store),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed().and_key_recovery(confirmation),
    )
    .await
    .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_in_place_gives_way_to_a_matching_backup() {
    let world = World::new();
    let (store, signer, x, before) = pending_with_x(&world, Pending::InPlace, false).await;
    let mut signer = signer.unwrap();
    let confirmation = dropping_x(&world, &store, Some(&mut signer), x, true).await;
    signer.restore(confirmation).await.unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_with_its_outcome_still_unknown_keeps_it() {
    // The enrollment, sent again, still gets no answer: nothing of the new confirmation is
    // kept, and the same call made again settles it and takes the backup.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let kept = records(&world, &store);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        confirmation.clone(),
    )
    .await
    .unwrap_err();
    assert_eq!(records(&world, &store), kept);
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_restore_from_the_backup_fails_midway_then_goes_on() {
    // The enrollment settles and the backup's records replace the recovery's; the version
    // naming this install doesn't arrive. Opened again, the install goes on from the backup.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    Signer::restore_new(world.env(store.clone()), world.keyring(), confirmation)
        .await
        .unwrap_err();
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert_eq!(signer.pending_key_recovery(), None);
    signer.resume().await.unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_with_the_backup_still_missing_goes_on() {
    // With no backup to take, the pending recovery goes on under the new confirmation, and
    // the app the user dropped is removed.
    let world = World::new();
    let (store, _, x, _) = pending_with_x(&world, Pending::NewStore, true).await;
    let confirmation = dropping_x(&world, &store, None, x, false).await;
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&x)
            .is_none()
    );
    assert_eq!(signer.pending_key_recovery(), None);
    signs_on(&world, &mut signer).await;
}

#[tokio::test]
async fn test_key_recovery_pending_whose_enrollment_is_refused_keeps_it() {
    // The enrollment, sent again, is refused: the refusal is the answer, nothing of the new
    // confirmation is kept, and once it is answered the backup is taken.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let kept = records(&world, &store);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/enroll".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    assert!(matches!(
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            confirmation.clone()
        )
        .await,
        Err(SignerError::Dispatch(_))
    ));
    assert_eq!(records(&world, &store), kept);
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

/// What `store` holds of the recovery pending on it: its flow, as stored, and every other
/// record.
fn pending_records(world: &World, store: &MemoryStore) -> (serde_json::Value, Vec<KeyValue>) {
    let (flow, rest): (Vec<KeyValue>, Vec<KeyValue>) = records(world, store)
        .into_iter()
        .partition(|(key, _)| key.as_slice() == b"flow");
    let [(_, flow)] = <[KeyValue; 1]>::try_from(flow).unwrap();
    (serde_json::from_slice(&flow).unwrap(), rest)
}

/// Asserts that `store` holds what it held `before` a call that settled the pending
/// recovery's enrollment and kept nothing of its own confirmation: the flow's step moved to
/// `Applied`, its digest, its dropped apps and every other record as they were.
fn only_settled(world: &World, store: &MemoryStore, before: &(serde_json::Value, Vec<KeyValue>)) {
    let (mut flow, rest) = pending_records(world, store);
    let mut kept = before.0.clone();
    let step = flow["KeyRecover"]["step"].take();
    assert!(step.get("Applied").is_some(), "{step:?}");
    kept["KeyRecover"]["step"].take();
    assert_eq!(flow, kept);
    assert_eq!(rest, before.1);
}

/// A recovery left pending on a store of its own with the backup back: under `fault`, set
/// before each call, the call is answered with an error `answered` takes, twice, settling
/// the enrollment as a stop does and keeping nothing else. With no fault, the same call
/// takes the backup.
async fn answered_then_taken(
    world: &World,
    fault: impl Fn(),
    answered: impl Fn(&SignerError) -> bool,
    clear: impl Fn(),
) {
    let (store, _, x, before) = pending_with_x(world, Pending::NewStore, false).await;
    let confirmation = dropping_x(world, &store, None, x, true).await;
    let pending = pending_records(world, &store);
    assert_eq!(pending.0["KeyRecover"]["step"], "Sending");
    for _ in 0..2 {
        fault();
        let error = Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            confirmation.clone(),
        )
        .await
        .unwrap_err();
        assert!(answered(&error), "{error:?}");
        only_settled(world, &store, &pending);
    }
    clear();
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(world, &mut signer, x, &before).await;
}

/// A recovery left pending on a store of its own with the backup back: under `fault`, the
/// service's `GET /apps` fails, which the recovery's own survey refuses with `stop`. The
/// call is the recovery going on with that survey, as it goes on without a backup: it ends
/// with `stop`, its records deleted. With no fault, the same confirmation then takes the
/// backup.
async fn ended_then_taken(world: &World, fault: impl Fn(), stop: KeyRecoveryStop) {
    let (store, _, x, before) = pending_with_x(world, Pending::NewStore, false).await;
    let confirmation = dropping_x(world, &store, None, x, true).await;
    fault();
    let error = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        confirmation.clone(),
    )
    .await
    .unwrap_err();
    assert_eq!(error, refused(stop));
    assert!(records(world, &store).is_empty());
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(world, &mut signer, x, &before).await;
}

/// Whether `error` is the service's `failure`.
fn dispatch_error(error: &SignerError, failure: impl Fn(&ClientError) -> bool) -> bool {
    matches!(error, SignerError::Dispatch(error) if failure(error))
}

#[tokio::test]
async fn test_key_recovery_pending_answers_its_own_service_failing_for_now() {
    // The backup names the service the recovery enrolls at, whose `GET /apps` doesn't
    // arrive: whether the backup matches is unknown, and the recovery needs that service
    // too, so the error is the answer, and the backup is taken once it arrives.
    let world = World::new();
    answered_then_taken(
        &world,
        || {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/apps".into(),
                after: 0,
            });
        },
        |error| dispatch_error(error, |error| matches!(error, ClientError::Transport(_))),
        || {},
    )
    .await;
}

#[tokio::test]
async fn test_key_recovery_pending_waits_for_its_own_service_unavailable() {
    // The service answers `GET /apps` with `503 unavailable`, as without trusted time: the
    // recovery is kept, as when that service isn't reached, and the backup is taken once it
    // answers (Dispatch wire 7.3).
    let world = World::new();
    answered_then_taken(
        &world,
        || {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::Unavailable,
                current: serde_json::Value::Null,
            });
        },
        unavailable_for_now,
        || {},
    )
    .await;
}

#[tokio::test]
async fn test_key_recovery_pending_ends_on_its_own_service_limiting_its_rate() {
    let world = World::new();
    ended_then_taken(
        &world,
        || {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::RateLimited,
                current: serde_json::Value::Null,
            });
        },
        KeyRecoveryStop::NotServing,
    )
    .await;
}

#[tokio::test]
async fn test_key_recovery_pending_waits_for_an_answer_its_own_service_signed() {
    // `GET /apps` is answered under a key the recovery doesn't know: an intermediary's
    // answer, or the service's own `503 unavailable`, which it signs with the key it is
    // changing to. It proves nothing about the account, whatever its status, so the recovery
    // is kept and the backup is taken once the service's answer verifies (Dispatch spec
    // 10.1, 12.8).
    for (code, status) in [
        (ErrorCode::Unavailable, 503),
        (ErrorCode::RateLimited, 429),
        (ErrorCode::NotFound, 404),
    ] {
        let world = World::new();
        answered_then_taken(
            &world,
            || {
                world.dispatch.fail_next(DispatchFault::ErrorSignedWith {
                    path: "/apps".into(),
                    code,
                    secret: [0x33; 32],
                });
            },
            |error| {
                dispatch_error(
                    error,
                    |error| matches!(error, ClientError::BadServiceSignature { status: got } if *got == status),
                )
            },
            || {},
        )
        .await;
    }
}

#[tokio::test]
async fn test_key_recovery_pending_reads_the_account_its_own_service_signed() {
    // The account discovery is signed under another key than the one the recovery enrolls
    // with. Where it doesn't name that key, nothing is known, and the recovery is kept as
    // it was. Where it names it, the service answers under that key now: the recovery ends,
    // and never as an account that isn't served (Dispatch spec 12.8).
    for named in [false, true] {
        let world = World::new();
        let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
        let confirmation = dropping_x(&world, &store, None, x, true).await;
        let pending = pending_records(&world, &store);
        let mut env = world.env(store.clone());
        env.transport = other_key_at(&world, &["/account"], named);
        let error = Signer::restore_new(env, world.keyring(), confirmation.clone())
            .await
            .unwrap_err();
        if named {
            assert_eq!(error, refused(KeyRecoveryStop::DispatchCopy));
            assert!(records(&world, &store).is_empty());
        } else {
            assert!(
                dispatch_error(&error, |error| matches!(
                    error,
                    ClientError::BadServiceSignature { status: 200 }
                )),
                "{error:?}"
            );
            only_settled(&world, &store, &pending);
        }
        let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
            .await
            .unwrap();
        restored_from_the_backup(&world, &mut signer, x, &before).await;
    }
}

#[tokio::test]
async fn test_key_recovery_pending_ends_on_its_own_service_staged() {
    let world = World::new();
    ended_then_taken(
        &world,
        || {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::Staged,
                current: serde_json::Value::Null,
            });
        },
        KeyRecoveryStop::NotServing,
    )
    .await;
}

#[tokio::test]
async fn test_key_recovery_pending_ends_on_its_own_service_requiring_recovery() {
    let world = World::new();
    let notice = pubky_dispatch_core::http::RecoveryNotice {
        generation: 1,
        reason: pubky_dispatch_core::http::NoticeReason::Behind,
        permanent: false,
    };
    ended_then_taken(
        &world,
        || {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::RecoveryRequired,
                current: notice.to_current(),
            });
        },
        KeyRecoveryStop::NotServing,
    )
    .await;
}

/// The service the recovery enrolls at answers its `GET /apps` with `code` before it read the
/// body, which is final for nothing (Dispatch wire 7.1): the survey refuses the copy.
async fn ended_before_the_body(code: ErrorCode) {
    let world = World::new();
    ended_then_taken(
        &world,
        || {
            world.dispatch.fail_next(DispatchFault::BeforeTheBody {
                path: "/apps".into(),
                code,
            });
        },
        KeyRecoveryStop::DispatchCopy,
    )
    .await;
}

#[tokio::test]
async fn test_key_recovery_pending_ends_on_its_own_service_not_finding_it_before_the_body() {
    ended_before_the_body(ErrorCode::NotFound).await;
}

#[tokio::test]
async fn test_key_recovery_pending_ends_on_its_own_service_too_large_before_the_body() {
    ended_before_the_body(ErrorCode::TooLarge).await;
}

#[tokio::test]
async fn test_key_recovery_pending_answered_by_its_own_service_can_still_be_stopped() {
    // The service the recovery enrolls at keeps failing its `GET /apps` for now, and every
    // call is answered with that error. Holding the key, the holder stops the recovery with
    // no service reachable, surveys again and restores from the backup.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    for _ in 0..2 {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
        let error = Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            confirmation.clone(),
        )
        .await
        .unwrap_err();
        assert!(
            dispatch_error(&error, |error| matches!(error, ClientError::Transport(_))),
            "{error:?}"
        );
    }
    let mut offline = world.env(store.clone());
    offline.transport = Arc::new(Router::new());
    let mut signer = Signer::open(offline, world.keyring()).await.unwrap();
    signer.cancel_key_recovery(confirmed()).await.unwrap();
    assert_eq!(signer.pending_key_recovery(), None);
    drop(signer);
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    let mut signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_answers_the_homeserver_failing_for_now() {
    // One read of the backup fails: the recovery reads the Homeserver too, so the error is
    // the answer, and the backup is taken on the next call.
    let world = World::new();
    answered_then_taken(
        &world,
        || {
            let homeserver = Arc::clone(&world.homeserver);
            *homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
            *world.homeserver.after_get.lock().unwrap() = Some((
                SIGNER_BACKUP_PATH.into(),
                1,
                Box::new(move || *homeserver.failing_read_path.lock().unwrap() = None),
            ));
        },
        |error| matches!(error, SignerError::Homeserver(_)),
        || {},
    )
    .await;
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_backup_at_a_service_it_doesnt_use() {
    // The backup names a service gone for good, the newest copy it reads naming it too,
    // while the recovery is pending at another service: that backup holds nothing back,
    // and the recovery ends on the first call, the app the user dropped removed.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let mut body = before.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(
        "https://gone.example",
        before.inbox().service_key,
    );
    body.apps.clear();
    body.renewed.clear();
    let former = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_holding(&world, &former, &[]));
    let router = Arc::new(Router::new());
    router.add_dispatch(
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
        &world.dispatch,
    );
    let env = || {
        let mut env = world.env(store.clone());
        env.transport = router.clone();
        env
    };
    let shown = Signer::survey_key_recovery_new(env(), world.keyring())
        .await
        .unwrap();
    let mut signer = Signer::restore_new(
        env(),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[x]),
    )
    .await
    .unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&x)
            .is_none()
    );
    assert_eq!(signer.pending_key_recovery(), None);
    signs_on(&world, &mut signer).await;
}

/// The signer on `store`, reached through `router`.
fn routed(
    world: &World,
    store: &Arc<MemoryStore>,
    router: &Arc<Router>,
) -> pubky_dispatch_signer::SignerEnv {
    let mut env = world.env(store.clone());
    env.transport = router.clone();
    env
}

const FORMER: &str = "https://former.example";
const CURRENT: &str = "https://current.example";

/// An account moved by a provider loss to [`FORMER`], then by another to [`CURRENT`], which
/// signed one more version, with a recovery with the key alone left pending on a new store
/// at [`CURRENT`]: the answer to its enrollment was lost. The Homeserver holds no backup.
struct MovedTwice {
    router: Arc<Router>,
    former: Arc<ScriptedDispatch>,
    current: Arc<ScriptedDispatch>,
    /// The store the recovery is pending on.
    store: Arc<MemoryStore>,
    /// The first version, at the Dispatch the account was lost at.
    first: IdentityDoc,
    /// The version that started the recovery at [`FORMER`], and the backup and copy of it
    /// the Homeserver held then.
    at_former: IdentityDoc,
    former_files: (Vec<u8>, Vec<u8>),
    /// The version that started the recovery at [`CURRENT`], and the backup of it.
    at_current: IdentityDoc,
    current_backup: Vec<u8>,
}

async fn moved_twice(world: &World) -> MovedTwice {
    let (old, enrolled) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    drop(old);
    let former =
        ScriptedDispatch::unenrolled_at(&world.key, [0x5e; 32], Arc::clone(&world.clock), FORMER);
    let current =
        ScriptedDispatch::unenrolled_at(&world.key, [0x6e; 32], Arc::clone(&world.clock), CURRENT);
    let router = Arc::new(Router::new());
    router.add_dispatch(FORMER, &former);
    router.add_dispatch(CURRENT, &current);
    let mut signer = Signer::open(routed(world, &enrolled, &router), world.keyring())
        .await
        .unwrap();
    let files = |paths: [&str; 2]| {
        let files = world.homeserver.files.lock().unwrap();
        paths.map(|path| files.get(path).unwrap().clone())
    };
    signer
        .declare_provider_loss(FORMER, confirmed())
        .await
        .unwrap();
    let at_former = world.backup().identity_doc().clone();
    let [backup, copy] = files([SIGNER_BACKUP_PATH, IDENTITY_PATH]);
    signer
        .declare_provider_loss(CURRENT, confirmed())
        .await
        .unwrap();
    let at_current = world.backup().identity_doc().clone();
    let [current_backup, _] = files([SIGNER_BACKUP_PATH, IDENTITY_PATH]);
    assert_eq!(at_former.inbox().url, FORMER);
    assert_eq!(at_current.inbox().url, CURRENT);
    assert_eq!(
        at_current.body().recovery_from,
        Some(at_former.generation())
    );
    signer.set_record_max_age(Some(60)).await.unwrap();
    drop(signer);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    current.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    let store = Arc::new(MemoryStore::new());
    let shown = Signer::survey_key_recovery_new(routed(world, &store, &router), world.keyring())
        .await
        .unwrap();
    assert_eq!(shown.origin, CURRENT);
    Signer::restore_new(
        routed(world, &store, &router),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    MovedTwice {
        router,
        former,
        current,
        store,
        first,
        at_former,
        former_files: (backup, copy),
        at_current,
        current_backup,
    }
}

impl MovedTwice {
    /// A fresh survey of the pending recovery, shown and confirmed.
    async fn confirmed(&self, world: &World) -> KeyRecoveryConfirmed {
        let shown = Signer::survey_key_recovery_new(
            routed(world, &self.store, &self.router),
            world.keyring(),
        )
        .await
        .unwrap();
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])
    }

    /// The restore under `confirmation` on the store the recovery is pending on.
    async fn restore(
        &self,
        world: &World,
        confirmation: KeyRecoveryConfirmed,
    ) -> Result<Signer, SignerError> {
        Signer::restore_new(
            routed(world, &self.store, &self.router),
            world.keyring(),
            confirmation,
        )
        .await
    }

    /// The recovery finished at [`CURRENT`] on its generation, and opened again the install
    /// signs there, with nothing in progress at another service.
    async fn finished_at_current(&self, world: &World, signer: Signer) {
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.inbox().url, CURRENT);
        assert_eq!(doc.generation(), self.at_current.generation());
        assert_eq!(signer.pending_key_recovery(), None);
        assert_eq!(signer.status(), SignerStatus::Signing);
        drop(signer);
        let signer = Signer::open(routed(world, &self.store, &self.router), world.keyring())
            .await
            .unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing);
        assert_eq!(signer.identity_doc().unwrap().unwrap().inbox().url, CURRENT);
    }
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_stale_provider_loss_backup_at_a_former_service() {
    // The Homeserver shows the former service's backup and copy again, and that service is
    // offline: the backup neither replaces the recovery nor holds it back, and the recovery
    // finishes at the current service on its generation.
    let world = World::new();
    let moved = moved_twice(&world).await;
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, moved.former_files.0.clone());
    world
        .homeserver
        .set(IDENTITY_PATH, moved.former_files.1.clone());
    moved.router.remove(FORMER);
    let confirmation = moved.confirmed(&world).await;
    let signer = moved.restore(&world, confirmation).await.unwrap();
    moved.finished_at_current(&world, signer).await;
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_former_service_limiting_its_rate() {
    // The backup holds the former service's recovery version under a key that service
    // changed to, and the Homeserver's copy of the lost generation names that service under
    // the key it served with before. It would answer every read, under either key, with a
    // `429`: the backup is refused before any request to it, and the recovery finishes at
    // the current service on the first call.
    let world = World::new();
    let moved = moved_twice(&world).await;
    let changed_to =
        ScriptedDispatch::unenrolled_at(&world.key, [0x7e; 32], Arc::clone(&world.clock), FORMER)
            .service_key();
    let mut body = moved.at_former.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(FORMER, changed_to);
    let changed = IdentityDoc::sign(&world.key, body).unwrap();
    let mut body = moved.first.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(FORMER, moved.former.service_key());
    let served = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, moved.former_files.0.clone());
    let backup = backup_holding(&world, &changed, &[]);
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(served.signed()).unwrap());
    for _ in 0..4 {
        moved.former.fail_next(DispatchFault::Error {
            path: "/apps".into(),
            code: ErrorCode::RateLimited,
            current: serde_json::Value::Null,
        });
    }
    let confirmation = moved.confirmed(&world).await;
    let from = moved.router.log().len();
    let signer = moved.restore(&world, confirmation).await.unwrap();
    assert!(
        !moved.router.log()[from..]
            .iter()
            .any(|line| line.contains(FORMER)),
        "a request reached the former service"
    );
    moved.finished_at_current(&world, signer).await;
}

#[tokio::test]
async fn test_key_recovery_pending_answers_its_own_service_failing_under_a_mid_recovery_backup() {
    // The backup holds the recovery version of the current service, the one the recovery
    // enrolls at, and the Homeserver's copy is that version. Its `GET /apps` doesn't arrive:
    // that is no copy over the pending recovery, but the error, twice, keeping nothing. Once the service answers, holding a newer
    // copy than that backup, the recovery goes on and finishes there.
    let world = World::new();
    let moved = moved_twice(&world).await;
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, moved.current_backup.clone());
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(moved.at_current.signed()).unwrap(),
    );
    let confirmation = moved.confirmed(&world).await;
    let pending = pending_records(&world, &moved.store);
    for _ in 0..2 {
        moved.current.fail_next(DispatchFault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
        let error = moved
            .restore(&world, confirmation.clone())
            .await
            .unwrap_err();
        assert!(
            dispatch_error(&error, |error| matches!(error, ClientError::Transport(_))),
            "{error:?}"
        );
        only_settled(&world, &moved.store, &pending);
    }
    let signer = moved.restore(&world, confirmation).await.unwrap();
    moved.finished_at_current(&world, signer).await;
}

#[tokio::test]
async fn test_key_recovery_pending_reads_its_own_service_under_its_key_only() {
    // The backup holds the recovery version of the current service, the one the recovery
    // enrolls at, and the Homeserver's copy of the lost generation names that service under
    // an earlier key. `GET /apps` is answered under that earlier key: the recovery's own
    // survey, read once under the key it enrolled with, takes nothing from it, and the
    // recovery is kept. The same confirmation then finishes there.
    let world = World::new();
    let moved = moved_twice(&world).await;
    let earlier =
        ScriptedDispatch::unenrolled_at(&world.key, [0x8e; 32], Arc::clone(&world.clock), CURRENT)
            .service_key();
    let mut body = moved.at_former.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(CURRENT, earlier);
    let served = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, moved.current_backup.clone());
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(served.signed()).unwrap());
    let confirmation = moved.confirmed(&world).await;
    moved.current.fail_next(DispatchFault::SignWith {
        path: "/apps".into(),
        secret: [0x8e; 32],
    });
    let from = moved.router.log().len();
    let error = moved
        .restore(&world, confirmation.clone())
        .await
        .unwrap_err();
    assert!(
        dispatch_error(&error, |error| matches!(
            error,
            ClientError::BadServiceSignature { status: 200 }
        )),
        "{error:?}"
    );
    let reads = moved.router.log()[from..]
        .iter()
        .filter(|line| line.ends_with("/apps"))
        .count();
    assert_eq!(reads, 1);
    assert!(!records(&world, &moved.store).is_empty());
    let signer = moved.restore(&world, confirmation).await.unwrap();
    moved.finished_at_current(&world, signer).await;
}

/// Over the recovery pending at [`CURRENT`], with the Homeserver's copy of the first
/// generation naming [`CURRENT`] under the key seeded by `served`, or under the key the
/// recovery enrolls with, and a backup of the recovery version that moved the account to
/// [`FORMER`], naming [`CURRENT`] under the key seeded by `named`, or under the key the
/// recovery enrolls with: the requests the restore sends once it has finished there, the
/// identity's ID left out.
async fn sent_past_a_backup_at_its_origin(named: Option<u8>, served: Option<u8>) -> Vec<String> {
    let world = World::new();
    let moved = moved_twice(&world).await;
    let key = |seed: Option<u8>| match seed {
        Some(seed) => ScriptedDispatch::unenrolled_at(
            &world.key,
            [seed; 32],
            Arc::clone(&world.clock),
            CURRENT,
        )
        .service_key(),
        None => moved.current.service_key(),
    };
    let mut body = moved.first.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(CURRENT, key(served));
    let copy = IdentityDoc::sign(&world.key, body).unwrap();
    let mut body = moved.at_former.body().clone();
    body.inbox = pubky_dispatch_core::records::Inbox::new(CURRENT, key(named));
    let named = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, moved.former_files.0.clone());
    let backup = backup_holding(&world, &named, &[]);
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(copy.signed()).unwrap());
    let confirmation = moved.confirmed(&world).await;
    let from = moved.router.log().len();
    let signer = moved.restore(&world, confirmation).await.unwrap();
    let sent = moved.router.log()[from..]
        .iter()
        .map(|line| {
            let mut segments: Vec<&str> = line.split('/').collect();
            // "METHOD https:", "", "origin ", "v1", the ID, then the rest of the path.
            if segments.len() > 4 {
                segments[4] = "{id}";
            }
            segments.join("/")
        })
        .collect();
    moved.finished_at_current(&world, signer).await;
    sent
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_backup_at_its_origin_under_an_earlier_key() {
    // The backup names the current service's origin under a key it doesn't enroll under, and
    // the Homeserver's copy of the lost generation names it under the key the recovery
    // enrolls with. The survey shows the backup not matching, as for a backup naming that
    // service's key: the restore sends what it sends past that one, and reads nothing of
    // its own for the backup.
    assert_eq!(
        sent_past_a_backup_at_its_origin(Some(0x9e), None).await,
        sent_past_a_backup_at_its_origin(None, None).await
    );
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_backup_at_its_origin_under_an_unrelated_key() {
    assert_eq!(
        sent_past_a_backup_at_its_origin(Some(0x9e), Some(0xae)).await,
        sent_past_a_backup_at_its_origin(None, Some(0xae)).await
    );
}

#[tokio::test]
async fn test_key_recovery_pending_settles_its_enrollment_once_before_the_backup() {
    use pubky_dispatch_client::client::SentRequest;
    use pubky_dispatch_client::store::{Fault, FaultStore};
    use pubky_dispatch_client::transport::Header;
    use pubky_dispatch_core::enc::b64;
    use pubky_dispatch_core::http::{ResponseParts, header, not_hosted_current, sign_response};
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::EnrollmentAnswer;

    // Each row: the recovery left pending with the backup back, a matching survey dropping
    // X, then one call. `enrolls` counts the enrollments it sends. "taken": X stays;
    // "goes on": the recovery ends, X dropped; "answered": the error, and only the step may
    // have moved; "ended": the recovery ended and its records deleted.
    for (case, enrolls, outcome) in [
        ("sending", 1, "taken"),
        ("unsent", 0, "taken"),
        ("applied", 0, "taken"),
        ("another key", 1, "goes on"),
        ("not hosted", 1, "answered"),
        ("erased", 1, "ended"),
        ("store before", 1, "answered"),
        ("store after", 1, "answered"),
    ] {
        let world = World::new();
        let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
        let confirmation = dropping_x(&world, &store, None, x, true).await;
        let ns = signer_namespace(&world.key.public());
        let dispatch = world.dispatch.clone();
        let current = IdentityKey::from_secret([82; 32]);
        let rotated = case == "another key";
        let transport = Arc::new(MockTransport::with_handler(move |request| {
            let response = dispatch.handle(request)?;
            if !rotated || request.path_and_query != "/v1/enroll" || response.status != 200 {
                return Ok(response);
            }
            // The operator's new key answers enrollments while the account is still served
            // under the one the recovery selected (Dispatch spec 12.5).
            let mut answer = EnrollmentAnswer::from_json(&response.body).unwrap();
            answer.service_key = current.public();
            let body = answer.to_json().unwrap();
            let time = response.header(header::SERVER_TIME).unwrap();
            let signature = sign_response(
                &current,
                &ResponseParts {
                    status: 200,
                    request: SentRequest::of(request).received(true),
                    server_time: time,
                    head: None,
                    body: &body,
                },
            );
            Ok(Response {
                status: 200,
                headers: vec![
                    Header::new(header::SERVER_TIME, time),
                    Header::new(header::SERVICE_SIGNATURE, &b64(&signature)),
                ],
                body,
            })
        }));
        let mut env = world.env(store.clone());
        env.transport = transport.clone();
        match case {
            "unsent" => {
                let mut flow: serde_json::Value =
                    serde_json::from_slice(&store.get(&ns, b"flow").unwrap().unwrap()).unwrap();
                flow["KeyRecover"]["step"] = "Unsent".into();
                let mut batch = WriteBatch::new();
                batch
                    .put(&ns, b"flow".to_vec(), serde_json::to_vec(&flow).unwrap())
                    .unwrap();
                store.commit(batch).unwrap();
            }
            "applied" => {
                world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/apps".into(),
                    after: 0,
                });
                Signer::restore_new(
                    world.env(store.clone()),
                    world.keyring(),
                    confirmation.clone(),
                )
                .await
                .unwrap_err();
            }
            "not hosted" => world.dispatch.fail_next(DispatchFault::Error {
                path: "/enroll".into(),
                code: ErrorCode::NotFound,
                current: not_hosted_current(),
            }),
            "erased" => {
                let created = world.dispatch.created();
                let following = world
                    .dispatch
                    .identity_doc()
                    .as_ref()
                    .map(IdentityDoc::hash);
                world
                    .signer_client(Some(created))
                    .erase(Some(created), following)
                    .await
                    .unwrap();
            }
            "store before" | "store after" => {
                let fault = if case == "store before" {
                    Fault::FailBefore(1)
                } else {
                    Fault::FailAfter(1)
                };
                env = world.env(Arc::new(FaultStore::new(store.clone(), fault)));
                env.transport = transport.clone();
            }
            _ => {}
        }
        let pending = pending_records(&world, &store);
        let result = Signer::restore_new(env, world.keyring(), confirmation.clone()).await;
        let sent = transport
            .requests()
            .iter()
            .filter(|request| request.path_and_query == "/v1/enroll")
            .count();
        assert_eq!(sent, enrolls, "{case}");
        match outcome {
            "taken" => restored_from_the_backup(&world, &mut result.unwrap(), x, &before).await,
            "goes on" => {
                let signer = result.unwrap();
                let doc = signer.identity_doc().unwrap().unwrap();
                assert!(doc.listed_cert(&x).is_none(), "{case}");
                assert_eq!(signer.pending_key_recovery(), None, "{case}");
            }
            "answered" => {
                let error = result.unwrap_err();
                if case == "not hosted" {
                    assert_eq!(error, refused(KeyRecoveryStop::NotServing));
                    assert_eq!(pending_records(&world, &store), pending);
                } else if case == "store before" {
                    assert!(matches!(error, SignerError::Store(_)), "{error:?}");
                    assert_eq!(pending_records(&world, &store), pending);
                } else {
                    assert!(matches!(error, SignerError::Store(_)), "{error:?}");
                    only_settled(&world, &store, &pending);
                }
                // Answered, the same call then takes the backup.
                let mut signer =
                    Signer::restore_new(world.env(store.clone()), world.keyring(), confirmation)
                        .await
                        .unwrap();
                restored_from_the_backup(&world, &mut signer, x, &before).await;
            }
            _ => {
                assert_eq!(
                    result.unwrap_err(),
                    refused(KeyRecoveryStop::NotServing),
                    "{case}"
                );
                assert!(records(&world, &store).is_empty(), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_backup_its_former_service_still_matches() {
    // The account ran at a service, A, with X listed, and its backup was saved there; a
    // provider loss moved it to B, where X was revoked, and a recovery with the key alone was
    // left pending at B. A is still online, serving the first generation, and the Homeserver
    // holds A's backup again with no `identity.json`. The restore sends nothing to A, goes on
    // at B, and signs nothing for the first generation.
    for over_unusable in [false, true] {
        let world = World::new();
        let (mut first, enrolled) = world.enrolled().await;
        let (x, _) = joined(&world, &mut first, 3).await;
        drop(first);
        let x = x.keys.app_id_bytes();
        let at_a = world.dispatch.identity_doc().unwrap();
        let backup = world.homeserver.files.lock().unwrap()[SIGNER_BACKUP_PATH].clone();
        let b = ScriptedDispatch::unenrolled_at(
            &world.key,
            [0x6e; 32],
            Arc::clone(&world.clock),
            CURRENT,
        );
        let router = Arc::new(Router::new());
        router.add_dispatch(
            pubky_dispatch_client::testing::DISPATCH_ORIGIN,
            &world.dispatch,
        );
        router.add_dispatch(CURRENT, &b);
        let mut signer = Signer::open(routed(&world, &enrolled, &router), world.keyring())
            .await
            .unwrap();
        signer
            .declare_provider_loss(CURRENT, confirmed())
            .await
            .unwrap();
        signer.revoke(x, None, confirmed()).await.unwrap();
        let at_b = signer.identity_doc().unwrap().unwrap();
        assert!(at_b.listed_cert(&x).is_none());
        drop(signer);
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH);
        b.fail_next(DispatchFault::LoseAnswer {
            path: "/enroll".into(),
        });
        let store = Arc::new(MemoryStore::new());
        let shown =
            Signer::survey_key_recovery_new(routed(&world, &store, &router), world.keyring())
                .await
                .unwrap();
        assert_eq!(shown.origin, CURRENT);
        Signer::restore_new(
            routed(&world, &store, &router),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err();
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
        world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
        let shown =
            Signer::survey_key_recovery_new(routed(&world, &store, &router), world.keyring())
                .await
                .unwrap();
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let from = router.log().len();
        let signer = if over_unusable {
            Signer::restore_over_unusable(
                routed(&world, &store, &router),
                world.keyring(),
                RecordsDiscarded::shown_and_confirmed().and_key_recovery(confirmation),
            )
            .await
        } else {
            Signer::restore_new(
                routed(&world, &store, &router),
                world.keyring(),
                confirmation,
            )
            .await
        }
        .unwrap();
        assert!(
            !router.log()[from..]
                .iter()
                .any(|line| line.contains(pubky_dispatch_client::testing::DISPATCH_ORIGIN)),
            "a request reached the former service"
        );
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.inbox().url, CURRENT);
        assert_eq!(doc.generation(), at_b.generation());
        assert!(doc.listed_cert(&x).is_none());
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), at_a.hash());
        assert_eq!(signer.pending_key_recovery(), None);
    }
}

#[tokio::test]
async fn test_key_recovery_pending_answers_a_backup_the_store_refuses_then_takes_it() {
    // The survey the user confirmed shows the backup matching, and the store refuses its
    // records as over its sizes: that is the error, with nothing of the confirmation kept,
    // and the recovery, which would revoke X, doesn't run in its place. The next call takes
    // the backup.
    use pubky_dispatch_client::store::{Fault, FaultStore};

    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    // A first call settles the enrollment, so the next commit is the backup's records.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        confirmation.clone(),
    )
    .await
    .unwrap_err();
    let pending = pending_records(&world, &store);
    let faulty = Arc::new(FaultStore::new(store.clone(), Fault::None));
    faulty.refuse_puts_as_too_large_once(b"state");
    let error = Signer::restore_new(world.env(faulty), world.keyring(), confirmation.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(error, SignerError::Store(StoreError::TooLarge { .. })),
        "{error:?}"
    );
    only_settled(&world, &store, &pending);
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

/// A backup holding `doc`, for the account created at `created`, with `issued` its
/// certificates.
fn sealed_backup(world: &World, doc: &IdentityDoc, created: u64, issued: &[AppCert]) -> Vec<u8> {
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        doc.clone(),
        created,
        &[],
        issued,
        pubky_dispatch_core::records::Limits::default(),
        &[],
        None,
    )
    .unwrap();
    let backup = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    serde_json::to_vec(&backup).unwrap()
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_to_the_account_the_user_confirmed() {
    // A recovery is left pending at the account's first service, A, with app X listed.
    // Another install then moves the account to B by a provider loss and revokes X there. A
    // is still online with the backup that matches its copy, and the Homeserver holds that
    // backup and no `identity.json`. The user surveys at B and confirms that survey: the
    // restore acts on nothing else. It answers that the survey changed, as with no backup,
    // and signs nothing at A.
    for over_unusable in [false, true] {
        let world = World::new();
        let (mut first, enrolled) = world.enrolled().await;
        let (x, _) = joined(&world, &mut first, 3).await;
        let x = x.keys.app_id_bytes();
        drop(first);
        let backup = world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH)
            .unwrap();
        let b = ScriptedDispatch::unenrolled_at(
            &world.key,
            [0x6e; 32],
            Arc::clone(&world.clock),
            CURRENT,
        );
        let router = Arc::new(Router::new());
        router.add_dispatch(
            pubky_dispatch_client::testing::DISPATCH_ORIGIN,
            &world.dispatch,
        );
        router.add_dispatch(CURRENT, &b);
        let store = Arc::new(MemoryStore::new());
        world.dispatch.fail_next(DispatchFault::LoseAnswer {
            path: "/enroll".into(),
        });
        let shown = survey(&world, &store).await.unwrap();
        Signer::restore_new(
            world.env(store.clone()),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap_err();
        let mut other = Signer::open(routed(&world, &enrolled, &router), world.keyring())
            .await
            .unwrap();
        other
            .declare_provider_loss(CURRENT, confirmed())
            .await
            .unwrap();
        other.revoke(x, None, confirmed()).await.unwrap();
        drop(other);
        let at_a = world.dispatch.identity_doc().unwrap();
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
        world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
        let shown = Signer::survey_key_recovery_new_at(
            routed(&world, &store, &router),
            world.keyring(),
            CURRENT,
        )
        .await
        .unwrap();
        assert_eq!(shown.origin, CURRENT);
        assert!(shown.generation > at_a.generation());
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let result = if over_unusable {
            Signer::restore_over_unusable(
                routed(&world, &store, &router),
                world.keyring(),
                RecordsDiscarded::shown_and_confirmed().and_key_recovery(confirmation),
            )
            .await
        } else {
            Signer::restore_new(
                routed(&world, &store, &router),
                world.keyring(),
                confirmation,
            )
            .await
        };
        assert_eq!(
            result.unwrap_err(),
            refused(KeyRecoveryStop::SurveyChanged),
            "over unusable: {over_unusable}"
        );
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), at_a.hash());
    }
}

/// An install with app X listed that then revoked X for good; after that, the account's
/// service holds a newer version, signed by another install, that lists X again, and the
/// Homeserver holds the backup and copy of that version. Returns the install, X's removal
/// and the version that removed it.
async fn revoked_then_listed_again(world: &World) -> (Signer, RemovedApp, IdentityDoc) {
    let (mut signer, _) = world.enrolled().await;
    let (x, cert) = joined(world, &mut signer, 3).await;
    let x = x.keys.app_id_bytes();
    let listing = signer.identity_doc().unwrap().unwrap();
    signer.revoke(x, None, confirmed()).await.unwrap();
    let revoked = signer.identity_doc().unwrap().unwrap();
    let removed = *revoked
        .body()
        .removed
        .iter()
        .find(|r| r.app_id == x)
        .unwrap();
    let mut body = listing.body().clone();
    body.version = revoked.version() + 1;
    body.signer = [7; 16];
    let again = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&again).unwrap();
    // A replacement service started from before the revocation: it no longer shows it.
    world.dispatch.forget_removal(x);
    // A removal signed from now on would distrust it later.
    world.clock.advance_ms(60_000);
    let created = world.backup().account_created();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        sealed_backup(world, &again, created, &[cert]),
    );
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(again.signed()).unwrap());
    (signer, removed, revoked)
}

/// `signer`'s newest version neither lists X nor distrusts it later than `revoked` did.
fn still_revoked(signer: &Signer, revoked: RemovedApp) {
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&revoked.app_id).is_none());
    assert_eq!(
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == revoked.app_id),
        Some(&revoked)
    );
}

#[tokio::test]
async fn test_key_recovery_pending_in_place_keeps_an_app_it_revoked() {
    // Over a recovery pending in place, the backup lists an app this install revoked for
    // good. The survey keeps it revoked, and so does the backup taken in the recovery's
    // place: the version removing it again keeps the time picked.
    let world = World::new();
    let (mut signer, revoked, _) = revoked_then_listed_again(&world).await;
    let backup = world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    let shown = signer.survey_key_recovery().await.unwrap();
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    assert!(signer.pending_key_recovery().is_some());
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let shown = signer.survey_key_recovery().await.unwrap();
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap();
    // The restore made the revocation itself, as the recovery would have.
    still_revoked(&signer, revoked);
}

/// [`revoked_then_listed_again`] seen from a store of its own: only the published copy, the
/// version removing X, records the revocation. A recovery is left pending there, with the
/// backup gone, and the backup is then put back. Returns the store and X's removal.
async fn revoked_then_listed_again_on_a_new_store(world: &World) -> (Arc<MemoryStore>, RemovedApp) {
    let (signer, revoked, revoking) = revoked_then_listed_again(world).await;
    drop(signer);
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(revoking.signed()).unwrap(),
    );
    let backup = world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    let store = Arc::new(MemoryStore::new());
    let shown = survey(world, &store).await.unwrap();
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    (store, revoked)
}

#[tokio::test]
async fn test_key_recovery_pending_on_a_new_store_keeps_an_app_published_as_removed() {
    // Over a recovery pending on a store of its own, the backup lists an app that only the
    // published copy removes. The survey keeps it revoked, and so does the backup taken in
    // the recovery's place: the version removing it again keeps the time picked.
    let world = World::new();
    let (store, revoked) = revoked_then_listed_again_on_a_new_store(&world).await;
    let shown = survey(&world, &store).await.unwrap();
    let signer = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    still_revoked(&signer, revoked);
}

#[tokio::test]
async fn test_key_recovery_pending_reads_the_backup_once() {
    // The user confirmed a survey showing the backup matching, with X dropped. The restore's
    // one read of the backup finds none, and it is back right after: the recovery's own
    // survey, read on that read, isn't the one confirmed, so the recovery ends as it does
    // when its survey changed, dropping nothing, and the next call takes the backup.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let backup = world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, backup)),
    ));
    let error = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        confirmation.clone(),
    )
    .await
    .unwrap_err();
    assert_eq!(error, refused(KeyRecoveryStop::SurveyChanged));
    assert!(records(&world, &store).is_empty());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

/// `world`'s env for `store`, with a transport that records each request the Dispatch
/// receives.
fn counted(
    world: &World,
    store: &Arc<MemoryStore>,
) -> (
    pubky_dispatch_signer::SignerEnv,
    Arc<pubky_dispatch_client::transport::MockTransport>,
) {
    let dispatch = world.dispatch.clone();
    let transport = Arc::new(
        pubky_dispatch_client::transport::MockTransport::with_handler(move |request| {
            dispatch.handle(request)
        }),
    );
    let mut env = world.env(store.clone());
    env.transport = transport.clone();
    (env, transport)
}

/// The requests `transport` sent, by method and path.
fn sent(transport: &pubky_dispatch_client::transport::MockTransport) -> Vec<String> {
    transport
        .requests()
        .iter()
        .map(|request| format!("{} {}", request.method, request.path_and_query))
        .collect()
}

#[tokio::test]
async fn test_key_recovery_pending_without_a_backup_sends_what_it_sent_before() {
    // With the backup still missing, a restore under the confirmation the recovery was left
    // pending with goes on with it. It reads the recovery's survey once and passes it on: it
    // sends what the recovery resumed under that confirmation sends, every request in order.
    let resumed = {
        let world = World::new();
        let (store, _, _, _) = pending_with_x(&world, Pending::NewStore, true).await;
        let (env, transport) = counted(&world, &store);
        let mut signer = Signer::open(env, world.keyring()).await.unwrap();
        signer.resume().await.unwrap();
        signer.complete_removals().await.unwrap();
        sent(&transport)
    };
    let world = World::new();
    let (store, _, _, _) = pending_with_x(&world, Pending::NewStore, true).await;
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Missing);
    let (env, transport) = counted(&world, &store);
    let signer = Signer::restore_new(
        env,
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    assert_eq!(signer.pending_key_recovery(), None);
    assert_eq!(sent(&transport), resumed);
}

#[tokio::test]
async fn test_key_recovery_pending_takes_the_backup_with_its_own_reads() {
    // With the backup back and matching, the restore settles the enrollment and reads the
    // recovery's survey, whose `GET /apps` the restore from the backup takes as its own: it
    // sends the enrollment and the account's read, then what a restore from that backup on a
    // store with no recovery sends.
    let restored = {
        let world = World::new();
        pending_with_x(&world, Pending::NewStore, false).await;
        let (env, transport) = counted(&world, &Arc::new(MemoryStore::new()));
        Signer::restore_new(env, world.keyring(), confirmed())
            .await
            .unwrap();
        sent(&transport)
    };
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let (env, transport) = counted(&world, &store);
    let mut signer = Signer::restore_new(env, world.keyring(), confirmation)
        .await
        .unwrap();
    let taken = sent(&transport);
    let id = pubky_dispatch_core::enc::pubky_id(&world.key.public());
    let mut expected = vec![
        "POST /v1/enroll".to_owned(),
        format!("GET /v1/{id}/account"),
    ];
    expected.extend(restored);
    assert_eq!(taken, expected);
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

#[tokio::test]
async fn test_key_recovery_pending_ends_on_other_answers_of_its_own_service() {
    // Other answers to the recovery's own `GET /apps`: its survey refuses each as it did, and
    // the recovery goes on with that survey, which ends it with that refusal, its records
    // deleted. The same confirmation then takes the backup.
    let invalid = |member: &str, value: serde_json::Value| DispatchFault::Replace {
        path: "/apps".into(),
        member: member.into(),
        value,
    };
    for (case, stop) in [
        ("not hosted", KeyRecoveryStop::NotServing),
        ("no copy", KeyRecoveryStop::DispatchCopy),
        ("invalid", KeyRecoveryStop::DispatchCopy),
        ("stale timestamp", KeyRecoveryStop::NotServing),
    ] {
        let world = World::new();
        let fault = || {
            world.dispatch.fail_next(match case {
                "not hosted" => DispatchFault::Error {
                    path: "/apps".into(),
                    code: ErrorCode::NotFound,
                    current: pubky_dispatch_core::http::not_hosted_current(),
                },
                "no copy" => invalid("identity", serde_json::Value::Null),
                "invalid" => invalid("identity", "x".into()),
                _ => DispatchFault::Error {
                    path: "/apps".into(),
                    code: ErrorCode::StaleTimestamp,
                    current: serde_json::Value::Null,
                },
            });
        };
        ended_then_taken(&world, fault, stop).await;
    }
}

#[tokio::test]
async fn test_key_recovery_pending_keeps_an_earlier_distrust_time() {
    // A copy this signer verified removes X from an earlier time than the service's copy,
    // which the backup matches, removes it from: on a store of its own the published copy,
    // in place the store's own version, with no published copy. The backup taken in the
    // place of the pending recovery keeps the earlier time, as the recovery does.
    for in_place in [false, true] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (x, _) = joined(&world, &mut signer, 3).await;
        let x = x.keys.app_id_bytes();
        let own = signer.revoke(x, None, confirmed()).await.unwrap();
        let earlier = *own.body().removed.iter().find(|r| r.app_id == x).unwrap();
        let mut body = own.body().clone();
        body.version += 1;
        body.signer = [7; 16];
        for removed in &mut body.removed {
            if removed.app_id == x {
                removed.distrust_from += 3_600_000;
            }
        }
        let later = IdentityDoc::sign(&world.key, body).unwrap();
        world.dispatch.deliver_identity(&later).unwrap();
        let created = world.backup().account_created();
        if in_place {
            world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
        } else {
            world
                .homeserver
                .set(IDENTITY_PATH, serde_json::to_vec(own.signed()).unwrap());
        }
        world.dispatch.fail_next(DispatchFault::LoseAnswer {
            path: "/enroll".into(),
        });
        let store = Arc::new(MemoryStore::new());
        if in_place {
            let shown = signer.survey_key_recovery().await.unwrap();
            signer
                .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
                .await
                .unwrap_err();
            assert!(signer.pending_key_recovery().is_some());
        } else {
            let shown = survey(&world, &store).await.unwrap();
            Signer::restore_new(
                world.env(store.clone()),
                world.keyring(),
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            )
            .await
            .unwrap_err();
        }
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            sealed_backup(&world, &later, created, &[]),
        );
        let signer = if in_place {
            let shown = signer.survey_key_recovery().await.unwrap();
            assert_eq!(shown.backup, BackupFound::Matches, "in place: {in_place}");
            signer
                .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
                .await
                .unwrap();
            signer
        } else {
            drop(signer);
            let shown = survey(&world, &store).await.unwrap();
            assert_eq!(shown.backup, BackupFound::Matches, "in place: {in_place}");
            Signer::restore_new(
                world.env(store),
                world.keyring(),
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            )
            .await
            .unwrap()
        };
        assert_eq!(signer.pending_key_recovery(), None, "in place: {in_place}");
        let doc = signer.identity_doc().unwrap().unwrap();
        assert!(doc.version() > later.version(), "in place: {in_place}");
        assert_eq!(
            doc.body().removed.iter().find(|r| r.app_id == x),
            Some(&earlier),
            "in place: {in_place}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_in_place_takes_a_backup_over_an_unfinished_revocation() {
    // The install lists X and Y, and its revocation of Y hasn't reached the service yet. A
    // recovery is left pending in place, the backup is back, and the user confirms dropping
    // X. The backup is taken: X stays, and Y's revocation goes on.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (x, _) = joined(&world, &mut signer, 3).await;
    let (y, _) = joined(&world, &mut signer, 4).await;
    let (x, y) = (x.keys.app_id_bytes(), y.keys.app_id_bytes());
    let backup = world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(y, None, confirmed()).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    let shown = signer.survey_key_recovery().await.unwrap();
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    assert!(signer.pending_key_recovery().is_some());
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let shown = signer.survey_key_recovery().await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[x]))
        .await
        .unwrap();
    assert_eq!(signer.pending_key_recovery(), None);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&x).is_some());
    assert!(doc.listed_cert(&y).is_none());
    assert!(!world.dispatch.app(&x).departed);
    assert!(world.dispatch.app(&y).departed);
}

#[tokio::test]
async fn test_key_recovery_pending_refuses_a_backup_changed_since_the_survey() {
    // The survey showed a backup matching the service's copy, one that revokes X. Before the
    // restore, the Homeserver holds another backup of that copy, one that doesn't. The
    // recovery's survey, read again, isn't the one confirmed: the call answers that it
    // changed, as it does with no backup, takes neither backup, and signs nothing.
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    let (x, cert) = joined(&world, &mut first, 3).await;
    let x = x.keys.app_id_bytes();
    let doc = first.identity_doc().unwrap().unwrap();
    drop(first);
    let created = world.backup().account_created();
    let holding = |revoked: &[[u8; 16]]| {
        let records = pubky_dispatch_core::records::SignerRecords::new(
            pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
            doc.clone(),
            created,
            revoked,
            std::slice::from_ref(&cert),
            pubky_dispatch_core::records::Limits::default(),
            &[],
            None,
        )
        .unwrap();
        let backup =
            pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
        serde_json::to_vec(&backup).unwrap()
    };
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/enroll".into(),
    });
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    world.homeserver.set(SIGNER_BACKUP_PATH, holding(&[x]));
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    assert!(
        shown
            .apps
            .iter()
            .any(|(app, fate)| *app == x && matches!(fate, AppFate::RevocationPending { .. }))
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, holding(&[]));
    let error = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(error, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), doc.hash());
}

#[tokio::test]
async fn test_key_recovery_pending_refuses_another_copy_at_the_same_version() {
    // The survey showed the service's copy, which the backup matches, with no published copy.
    // At the restore, the service answers with another copy at the same version: the
    // survey's digest binds the copy's hash, so the call answers that the survey changed,
    // and nothing is taken or signed.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let mut body = before.body().clone();
    body.signer = [7; 16];
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    assert_eq!(other.version(), before.version());
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(other.signed()).unwrap(),
    });
    let error = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap_err();
    assert_eq!(error, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
}

#[tokio::test]
async fn test_key_recovery_pending_answers_one_older_reply_then_takes_the_backup() {
    // The survey and the backup both hold the service's copy. The restore's one `GET /apps`
    // answers with the version before: the recovery's survey refuses it as behind the
    // published copy, as it does when it goes on alone, and nothing is signed or revoked.
    // The next call takes the backup, X still listed.
    let world = World::new();
    let (store, _, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let confirmation = dropping_x(&world, &store, None, x, true).await;
    let mut body = before.body().clone();
    body.version -= 1;
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(older.signed()).unwrap(),
    });
    let error = Signer::restore_new(
        world.env(store.clone()),
        world.keyring(),
        confirmation.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::ServiceBehind { .. }))
        ),
        "{error:?}"
    );
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
    let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    restored_from_the_backup(&world, &mut signer, x, &before).await;
}

/// A backup of the account created at `created`, holding `doc`, which follows the copy whose
/// hash is `prev`, with the certificates of the apps `doc` lists.
fn backup_after(
    world: &World,
    doc: &IdentityDoc,
    created: u64,
    prev: Option<[u8; 32]>,
    revoked: &[[u8; 16]],
) -> Vec<u8> {
    let issued: Vec<AppCert> = doc
        .body()
        .apps
        .iter()
        .map(|app| world.dispatch.app(&app.app_id).cert.unwrap())
        .collect();
    backup_issuing(world, doc, created, prev, revoked, &issued)
}

/// [`backup_after`] with `issued` its certificates.
fn backup_issuing(
    world: &World,
    doc: &IdentityDoc,
    created: u64,
    prev: Option<[u8; 32]>,
    revoked: &[[u8; 16]],
    issued: &[AppCert],
) -> Vec<u8> {
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        doc.clone(),
        created,
        revoked,
        issued,
        pubky_dispatch_core::records::Limits::default(),
        &[],
        prev,
    )
    .unwrap();
    let backup = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    serde_json::to_vec(&backup).unwrap()
}

/// The survey on the store a recovery is pending on, in place when `signer` is.
async fn pending_survey(
    world: &World,
    store: &Arc<MemoryStore>,
    signer: Option<&mut Signer>,
) -> Result<KeyRecoverySurvey, SignerError> {
    match signer {
        Some(signer) => signer.survey_key_recovery().await,
        None => survey(world, store).await,
    }
}

/// The restore under `confirmation` on the store a recovery is pending on, in place when
/// `signer` is; the install after it.
async fn pending_restore(
    world: &World,
    store: Arc<MemoryStore>,
    signer: Option<Signer>,
    confirmation: KeyRecoveryConfirmed,
) -> Result<Signer, SignerError> {
    match signer {
        Some(mut signer) => signer.restore(confirmation).await.map(|_| signer),
        None => Signer::restore_new(world.env(store), world.keyring(), confirmation).await,
    }
}

#[tokio::test]
async fn test_key_recovery_pending_takes_an_earlier_time_over_a_successor_backup() {
    // Over a recovery pending on a store of its own or in place, the backup holds the version
    // after the service's copy, which removes X from T2, and an older copy the identity key
    // signed removes X from T1, earlier. The survey shows X revoked from T1; the backup is
    // taken, and the version signed next removes X from T1.
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        let (t1, t2) = (START_MS - 7_200_000, START_MS - 3_600_000);
        let removing = |version: u64, distrust_from: u64| {
            let mut body = before.body().clone();
            body.version = version;
            body.apps.retain(|app| app.app_id != x);
            body.removed.push(RemovedApp {
                app_id: x,
                distrust_from,
            });
            IdentityDoc::sign(&world.key, body).unwrap()
        };
        let older = removing(before.version() - 1, t1);
        let successor = removing(before.version() + 1, t2);
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(&world, &successor, created, Some(before.hash()), &[x]),
        );
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        assert!(shown.apps.contains(&(
            x,
            AppFate::RevocationPending {
                distrust_from: Some(t1)
            }
        )));
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let restored = pending_restore(&world, store, signer, confirmation)
            .await
            .unwrap();
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.version() > successor.version());
        assert_eq!(
            doc.body().removed.iter().find(|r| r.app_id == x),
            Some(&RemovedApp {
                app_id: x,
                distrust_from: t1
            }),
            "pending in place: {}",
            at == Pending::InPlace
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_takes_an_earlier_time_from_the_services_copy() {
    // As above, but the earlier time is only in the service's copy: it removes X from T1,
    // and the backup holds the version after it, removing X from T2. The Homeserver has no
    // copy. The backup is taken, and the service's copy, which the identity key signed,
    // counts: the version signed next removes X from T1.
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        let (t1, t2) = (START_MS - 7_200_000, START_MS - 3_600_000);
        let removing = |version: u64, distrust_from: u64| {
            let mut body = before.body().clone();
            body.version = version;
            body.apps.retain(|app| app.app_id != x);
            body.removed.push(RemovedApp {
                app_id: x,
                distrust_from,
            });
            IdentityDoc::sign(&world.key, body).unwrap()
        };
        let served = removing(before.version() + 1, t1);
        let successor = removing(before.version() + 2, t2);
        world.dispatch.deliver_identity(&served).unwrap();
        drop(world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH));
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(&world, &successor, created, Some(served.hash()), &[x]),
        );
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let restored = pending_restore(&world, store, signer, confirmation)
            .await
            .unwrap();
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.version() > successor.version());
        assert_eq!(
            doc.body().removed.iter().find(|r| r.app_id == x),
            Some(&RemovedApp {
                app_id: x,
                distrust_from: t1
            }),
            "pending in place: {}",
            at == Pending::InPlace
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_takes_an_earlier_time_for_an_app_only_the_backup_lists() {
    // The service's copy neither lists nor removes X; the backup holds the version after it,
    // which lists X; an older copy the identity key signed, the Homeserver's, removes X from
    // T1. The backup is taken, and X is removed again from T1, judged against the backup's
    // version, which lists it.
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        let t1 = START_MS - 7_200_000;
        let mut body = before.body().clone();
        body.version -= 1;
        body.apps.retain(|app| app.app_id != x);
        body.removed.push(RemovedApp {
            app_id: x,
            distrust_from: t1,
        });
        let older = IdentityDoc::sign(&world.key, body).unwrap();
        let mut body = before.body().clone();
        body.version += 1;
        body.apps.retain(|app| app.app_id != x);
        let purged = IdentityDoc::sign(&world.key, body).unwrap();
        let mut body = before.body().clone();
        body.version += 2;
        let listing = IdentityDoc::sign(&world.key, body).unwrap();
        world.dispatch.deliver_identity(&purged).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(&world, &listing, created, Some(purged.hash()), &[x]),
        );
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let restored = pending_restore(&world, store, signer, confirmation)
            .await
            .unwrap();
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.version() > listing.version());
        assert!(doc.listed_cert(&x).is_none());
        assert_eq!(
            doc.body().removed.iter().find(|r| r.app_id == x),
            Some(&RemovedApp {
                app_id: x,
                distrust_from: t1
            }),
            "pending in place: {}",
            at == Pending::InPlace
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_goes_on_past_a_backup_of_another_account() {
    // Over a recovery pending on a store of its own or in place, the backup holds the
    // service's copy, but of an account created at another time: it isn't this account's
    // backup. The survey shows it stale, and the recovery completes as with no backup.
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(&world, &before, created - 1, None, &[]),
        );
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        assert_eq!(
            shown.backup,
            BackupFound::Stale {
                version: before.version()
            }
        );
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let mut restored = pending_restore(&world, store, signer, confirmation)
            .await
            .unwrap();
        assert_eq!(restored.pending_key_recovery(), None);
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.version() > before.version());
        assert!(doc.listed_cert(&x).is_some());
        signs_on(&world, &mut restored).await;
    }
}

#[tokio::test]
async fn test_key_recovery_pending_stops_at_a_backup_of_a_later_generation_or_service() {
    // The backup holds a version after the service's copy, at the next generation or at
    // another service: it isn't this account's backup there, so the survey doesn't show it
    // matching. It is newer than the copy, so the service is behind, as for any such backup.
    for later_generation in [true, false] {
        let world = World::new();
        let (store, _, _, before) = pending_with_x(&world, Pending::NewStore, false).await;
        let created = world.backup().account_created();
        let mut body = before.body().clone();
        body.version += 1;
        if later_generation {
            body.generation += 1;
        } else {
            body.inbox.url = "https://other.example".into();
        }
        let next = IdentityDoc::sign(&world.key, body).unwrap();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(&world, &next, created, Some(before.hash()), &[]),
        );
        assert_eq!(
            survey(&world, &store).await.unwrap_err(),
            refused(KeyRecoveryStop::ServiceBehind {
                dispatch_version: before.version(),
                seen_version: next.version(),
            }),
            "later generation: {later_generation}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_first_enrollment_goes_on_past_a_backup_of_another_account() {
    // The first creation's answer was lost, and the account exists at the service. The backup
    // holds the service's copy, but of an account created at another time: the survey shows
    // it stale, and the restore recovers with the key alone instead of refusing it.
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut first = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/v1/enroll".into(),
        after: 0,
    });
    first.resume().await.unwrap_err();
    let (serving, _) = world.enrolled().await;
    let doc = serving.identity_doc().unwrap().unwrap();
    drop(serving);
    let created = world.backup().account_created();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_after(&world, &doc, created - 1, None, &[]),
    );
    let shown = first
        .survey_first_enrollment_restore(DISPATCH_ORIGIN)
        .await
        .unwrap();
    assert_eq!(
        shown.recovery.backup,
        BackupFound::Stale {
            version: doc.version()
        }
    );
    first
        .restore_first_enrollment(&shown, &[], confirmed())
        .await
        .unwrap();
    assert_eq!(first.pending_key_recovery(), None);
    assert!(first.identity_doc().unwrap().unwrap().version() > doc.version());
    signs_on(&world, &mut first).await;
}

/// The stored flow's confirmation digest on `store`, if a recovery is pending there.
fn pending_digest(world: &World, store: &dyn StateStore) -> Option<serde_json::Value> {
    let ns = signer_namespace(&world.key.public());
    let flow = store.get(&ns, b"flow").ok()??;
    let flow: serde_json::Value = serde_json::from_slice(&flow).ok()?;
    Some(flow["KeyRecover"]["digest"].clone()).filter(|digest| !digest.is_null())
}

#[tokio::test]
async fn test_key_recovery_pending_before_the_first_version_ends_once_refused() {
    // A first creation's answer was lost and the account exists: its restore starts a
    // recovery in place, before this install's first version, and that recovery's answer is
    // lost too. The backup is then back, and the user confirms a survey showing it matching,
    // with X dropped. The restore's read then fails or reads otherwise once: the service
    // answers `429`, or its copy one version back (`ServiceBehind`), or the backup is gone
    // for that one read (`SurveyChanged`). The call is refused and the recovery ends, as it
    // does after the first version, with nothing of that confirmation kept: a later
    // `resume()`, in this process or after reopening, doesn't drop X over the matching backup,
    // and the install is where its first setup found the account. A restore then takes the
    // backup.
    for case in ["rate limit", "older reply", "backup missing once"] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let mut first = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/v1/enroll".into(),
            after: 0,
        });
        first.resume().await.unwrap_err();
        let (mut serving, _) = world.enrolled().await;
        let (x, _) = joined(&world, &mut serving, 3).await;
        let x = x.keys.app_id_bytes();
        drop(serving);
        let backup = world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH)
            .unwrap();
        let shown = first
            .survey_first_enrollment_restore(DISPATCH_ORIGIN)
            .await
            .unwrap();
        assert_eq!(shown.recovery.backup, BackupFound::Missing);
        world.dispatch.fail_next(DispatchFault::LoseAnswerAfter {
            path: "/enroll".into(),
            after: 1,
        });
        first
            .restore_first_enrollment(&shown, &[], confirmed())
            .await
            .unwrap_err();
        assert!(first.pending_key_recovery().is_some());
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
        let shown = first.survey_key_recovery().await.unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        match case {
            "rate limit" => world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::RateLimited,
                current: serde_json::Value::Null,
            }),
            "older reply" => {
                let mut body = world.dispatch.identity_doc().unwrap().body().clone();
                body.version -= 1;
                let older = IdentityDoc::sign(&world.key, body).unwrap();
                world.dispatch.fail_next(DispatchFault::Replace {
                    path: "/apps".into(),
                    member: "identity".into(),
                    value: serde_json::to_value(older.signed()).unwrap(),
                });
            }
            _ => {
                let backup = world
                    .homeserver
                    .files
                    .lock()
                    .unwrap()
                    .remove(SIGNER_BACKUP_PATH)
                    .unwrap();
                let homeserver = Arc::clone(&world.homeserver);
                *world.homeserver.after_get.lock().unwrap() = Some((
                    SIGNER_BACKUP_PATH.to_owned(),
                    1,
                    Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, backup)),
                ));
            }
        }
        first
            .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[x]))
            .await
            .unwrap_err();
        let ended = |signer: &Signer| {
            assert_eq!(signer.pending_key_recovery(), None, "{case}");
            assert_eq!(signer.status(), SignerStatus::FirstAccountPresent, "{case}");
        };
        ended(&first);
        let present: SignerError = Refusal::FirstAccountPresent.into();
        assert_eq!(first.resume().await.unwrap_err(), present, "{case}");
        drop(first);
        let mut reopened = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        ended(&reopened);
        assert_eq!(reopened.resume().await.unwrap_err(), present, "{case}");
        reopened.restore(confirmed()).await.unwrap();
        signs_on(&world, &mut reopened).await;
        assert!(!world.dispatch.app(&x).departed);
        assert!(
            world
                .dispatch
                .identity_doc()
                .unwrap()
                .listed_cert(&x)
                .is_some()
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_keeps_no_refused_confirmation_over_a_stopped_store() {
    // A refusal on a store of its own, the service answering `429` or the backup gone for
    // the restore's one read and back right after, whose process stops right after the
    // call's second commit: what it committed holds no confirmation the call refused, and
    // nothing reopened from it drops X.
    use pubky_dispatch_client::store::{Fault, FaultStore};

    for case in ["rate limit", "backup missing once"] {
        let world = World::new();
        let (store, _, x, _) = pending_with_x(&world, Pending::NewStore, false).await;
        let confirmation = dropping_x(&world, &store, None, x, true).await;
        let before = pending_digest(&world, store.as_ref()).unwrap();
        let faulty = Arc::new(FaultStore::new(store.clone(), Fault::StopAfter(2)));
        if case == "rate limit" {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/apps".into(),
                code: ErrorCode::RateLimited,
                current: serde_json::Value::Null,
            });
        } else {
            let backup = world
                .homeserver
                .files
                .lock()
                .unwrap()
                .remove(SIGNER_BACKUP_PATH)
                .unwrap();
            let homeserver = Arc::clone(&world.homeserver);
            *world.homeserver.after_get.lock().unwrap() = Some((
                SIGNER_BACKUP_PATH.to_owned(),
                1,
                Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, backup)),
            ));
        }
        Signer::restore_new(world.env(faulty), world.keyring(), confirmation)
            .await
            .unwrap_err();
        let kept = pending_digest(&world, store.as_ref());
        assert!(kept.is_none() || kept == Some(before), "{case}: {kept:?}");
        if let Ok(mut reopened) = Signer::open(world.env(store.clone()), world.keyring()).await {
            let _ = reopened.resume().await;
        }
        assert!(!world.dispatch.app(&x).departed, "{case}");
        assert!(
            world
                .dispatch
                .identity_doc()
                .unwrap()
                .listed_cert(&x)
                .is_some(),
            "{case}"
        );
    }
}

/// An app N approved in another world of the same identity: its listing and certificate.
async fn approved_elsewhere(
    seed: u8,
) -> ([u8; 16], pubky_dispatch_core::records::ListedApp, AppCert) {
    let other = World::new();
    let (mut signer, _) = other.enrolled().await;
    let (app, cert) = joined(&other, &mut signer, seed).await;
    let id = app.keys.app_id_bytes();
    let listed = *signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .body()
        .apps
        .iter()
        .find(|listed| listed.app_id == id)
        .unwrap();
    (id, listed, cert)
}

#[tokio::test]
async fn test_key_recovery_pending_takes_no_removal_on_the_services_word_alone() {
    // The backup holds the version after the service's copy, which approves a new app N.
    // The service names N as not current, with no record. That is the service's word alone:
    // the backup is taken, and N stays approved, with nothing queued to revoke it. Control:
    // an older copy the identity key signed that removes N still revokes it.
    for signed_removal in [false, true] {
        let world = World::new();
        let (store, signer, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
        drop(signer);
        let created = world.backup().account_created();
        let (n, listed, cert) = approved_elsewhere(11).await;
        let mut body = before.body().clone();
        body.version += 1;
        body.apps.push(listed);
        let successor = IdentityDoc::sign(&world.key, body).unwrap();
        let x_cert = world.dispatch.app(&x).cert.unwrap();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_issuing(
                &world,
                &successor,
                created,
                Some(before.hash()),
                &[],
                &[x_cert, cert],
            ),
        );
        world.dispatch.forget_removal(n);
        let removed_from = START_MS - 3_600_000;
        if signed_removal {
            let mut body = before.body().clone();
            body.version -= 1;
            body.removed.push(RemovedApp {
                app_id: n,
                distrust_from: removed_from,
            });
            let older = IdentityDoc::sign(&world.key, body).unwrap();
            world
                .homeserver
                .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
        }
        let shown = survey(&world, &store).await.unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        let restored = Signer::restore_new(
            world.env(store),
            world.keyring(),
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        )
        .await
        .unwrap();
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&x).is_some());
        if signed_removal {
            assert!(doc.listed_cert(&n).is_none());
            assert_eq!(
                doc.body().removed.iter().find(|r| r.app_id == n),
                Some(&RemovedApp {
                    app_id: n,
                    distrust_from: removed_from
                })
            );
        } else {
            assert!(doc.listed_cert(&n).is_some());
            assert!(!restored.alerts().iter().any(|alert| matches!(
                alert,
                Alert::RevocationPending { app_id, .. } if *app_id == n
            )));
        }
    }
}

#[tokio::test]
async fn test_key_recovery_pending_takeover_reads_no_copy_again() {
    // The confirmed survey reads the Homeserver's older copy, which the identity key signed,
    // removing X from T1; the backup holds the version after the service's copy, removing X
    // from T2. Right after the survey's read in the restore, the Homeserver's copy is gone.
    // The takeover runs on the copy the survey read: the version signed next removes X from
    // T1.
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        let (t1, t2) = (START_MS - 7_200_000, START_MS - 3_600_000);
        let removing = |version: u64, distrust_from: u64| {
            let mut body = before.body().clone();
            body.version = version;
            body.apps.retain(|app| app.app_id != x);
            body.removed.push(RemovedApp {
                app_id: x,
                distrust_from,
            });
            IdentityDoc::sign(&world.key, body).unwrap()
        };
        let older = removing(before.version() - 1, t1);
        let successor = removing(before.version() + 1, t2);
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(&world, &successor, created, Some(before.hash()), &[x]),
        );
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let homeserver = Arc::clone(&world.homeserver);
        *world.homeserver.after_get.lock().unwrap() = Some((
            IDENTITY_PATH.to_owned(),
            1,
            Box::new(move || drop(homeserver.files.lock().unwrap().remove(IDENTITY_PATH))),
        ));
        let restored = pending_restore(&world, store, signer, confirmation)
            .await
            .unwrap();
        let doc = restored.identity_doc().unwrap().unwrap();
        assert_eq!(
            doc.body().removed.iter().find(|r| r.app_id == x),
            Some(&RemovedApp {
                app_id: x,
                distrust_from: t1
            }),
            "pending in place: {}",
            at == Pending::InPlace
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_unsent_reads_its_survey_after_the_enrollment() {
    // A recovery stopped before its enrollment was sent, the backup missing. The user
    // confirms a survey showing it missing; while the enrollment is sent, the backup is back.
    // The recovery reads its survey after the enrollment's answer, as one never pending
    // would: it no longer matches the confirmation.
    use pubky_dispatch_client::store::{Fault, FaultStore};
    let world = World::new();
    let (mut first, _) = world.enrolled().await;
    joined(&world, &mut first, 3).await;
    drop(first);
    let backup = world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    let store = Arc::new(MemoryStore::new());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Missing);
    let faulty = Arc::new(FaultStore::new(store.clone(), Fault::StopAfter(1)));
    Signer::restore_new(
        world.env(faulty),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .err()
    .unwrap();
    let ns = signer_namespace(&world.key.public());
    let flow: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"flow").unwrap().unwrap()).unwrap();
    assert_eq!(flow["KeyRecover"]["step"], "Unsent");
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Missing);
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, backup)),
    ));
    let error = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(error, refused(KeyRecoveryStop::SurveyChanged));
}

#[tokio::test]
async fn test_key_recovery_pending_confirmation_binds_the_matching_backup() {
    // The service's copy doesn't list X; the matching backup, the version after it, lists X
    // revoked and pending from T1. Its survey shows the backup matching. Another backup of
    // the same version, pending from T2, then replaces it: the confirmation no longer
    // matches, and nothing is taken from it.
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        let (t1, t2) = (START_MS - 7_200_000, START_MS - 3_600_000);
        let mut body = before.body().clone();
        body.version = before.version() + 1;
        body.apps.retain(|app| app.app_id != x);
        let served = IdentityDoc::sign(&world.key, body).unwrap();
        world.dispatch.deliver_identity(&served).unwrap();
        drop(world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH));
        let mut body = before.body().clone();
        body.version = before.version() + 2;
        let successor = IdentityDoc::sign(&world.key, body).unwrap();
        let backup = |at: u64| {
            let issued: Vec<AppCert> = successor
                .body()
                .apps
                .iter()
                .map(|app| world.dispatch.app(&app.app_id).cert.unwrap())
                .collect();
            let records = pubky_dispatch_core::records::SignerRecords::new(
                pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
                successor.clone(),
                created,
                &[x],
                &issued,
                pubky_dispatch_core::records::Limits::default(),
                &[],
                Some(served.hash()),
            )
            .unwrap()
            .with_pending_distrust(&[RemovedApp {
                app_id: x,
                distrust_from: at,
            }]);
            serde_json::to_vec(
                &pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap(),
            )
            .unwrap()
        };
        world.homeserver.set(SIGNER_BACKUP_PATH, backup(t1));
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        world.homeserver.set(SIGNER_BACKUP_PATH, backup(t2));
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let error = pending_restore(&world, store, signer, confirmation)
            .await
            .err()
            .unwrap();
        assert_eq!(
            error,
            refused(KeyRecoveryStop::SurveyChanged),
            "pending in place: {}",
            at == Pending::InPlace
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_takes_no_backup_naming_a_later_version_as_prev() {
    // An authenticated backup one version below the service's copy names that copy as the
    // version it builds on: a successor is a higher version, so it doesn't match, the survey
    // shows it stale, and the recovery goes on on the service's copy.
    let world = World::new();
    let (store, _, _, before) = pending_with_x(&world, Pending::NewStore, false).await;
    let created = world.backup().account_created();
    let mut body = before.body().clone();
    body.version = before.version() - 1;
    let lower = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_after(&world, &lower, created, Some(before.hash()), &[]),
    );
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(
        shown.backup,
        BackupFound::Stale {
            version: lower.version()
        }
    );
    let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    let signer = Signer::restore_new(world.env(store), world.keyring(), confirmation)
        .await
        .unwrap();
    assert!(signer.identity_doc().unwrap().unwrap().version() > before.version());
}

#[tokio::test]
async fn test_key_recovery_in_place_refused_for_good_owes_nothing_more() {
    // The install recovers in place with the key alone, its backup missing, building on its
    // own copy V. The Dispatch refuses the recovery's version for good. V already names this
    // install: nothing more is owed. The next `resume` signs no further version, writes the
    // owed backup of V, and the routine calls go on (Dispatch spec 4.3, 12.8).
    for code in [
        ErrorCode::BadRequest,
        ErrorCode::TooLarge,
        ErrorCode::StaleIdentity,
    ] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        joined(&world, &mut signer, 3).await;
        let held = signer.identity_doc().unwrap().unwrap();
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH)
            .unwrap();
        let shown = signer.survey_key_recovery().await.unwrap();
        // A `409 stale_identity` carries the copy the Dispatch holds: V.
        let current = match code {
            ErrorCode::StaleIdentity => serde_json::json!({
                "version": held.version(),
                "generation": held.generation(),
                "identity": held.signed(),
            }),
            _ => serde_json::Value::Null,
        };
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/identity".into(),
            code,
            current,
        });
        signer
            .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
            .await
            .unwrap_err();
        let sent = world.sent_docs().len();
        assert_eq!(signer.status(), SignerStatus::Signing, "{code:?}");
        assert_eq!(
            world.dispatch.identity_doc().unwrap().hash(),
            held.hash(),
            "{code:?}"
        );
        signer.resume().await.unwrap();
        signer.resume().await.unwrap();
        assert_eq!(
            world.sent_docs().len(),
            sent,
            "{code:?}: a version signed again"
        );
        assert_eq!(
            world.backup().identity_doc().hash(),
            held.hash(),
            "{code:?}"
        );
        assert_eq!(world.published().unwrap().hash(), held.hash(), "{code:?}");
        let next = signer.set_record_max_age(Some(60)).await.unwrap();
        assert_eq!(next.body().signer, signer.install_id(), "{code:?}");
        assert_eq!(
            world.dispatch.identity_doc().unwrap().hash(),
            next.hash(),
            "{code:?}"
        );
        assert_ne!(
            signer
                .declare_provider_loss("https://gone.example", confirmed())
                .await
                .err(),
            Some(Refusal::FlowInProgress.into()),
            "{code:?}"
        );
    }
}

#[tokio::test]
async fn test_key_recovery_pending_refuses_a_takeover_whose_signed_removal_went() {
    // The backup holds the version after the service's copy, approving a new app N, which
    // the service names as not current; an older copy the identity key signed, on the
    // Homeserver, removes N. The user confirms the survey showing the backup matching. The
    // older copy is then gone: the takeover would deliver N approved. The confirmation binds
    // what the takeover applies, so the survey read again doesn't match it, and nothing is
    // taken (Dispatch spec 12.8).
    let world = World::new();
    let (store, signer, x, before) = pending_with_x(&world, Pending::NewStore, false).await;
    drop(signer);
    let created = world.backup().account_created();
    let (n, listed, cert) = approved_elsewhere(11).await;
    let mut body = before.body().clone();
    body.version += 1;
    body.apps.push(listed);
    let successor = IdentityDoc::sign(&world.key, body).unwrap();
    let x_cert = world.dispatch.app(&x).cert.unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_issuing(
            &world,
            &successor,
            created,
            Some(before.hash()),
            &[],
            &[x_cert, cert],
        ),
    );
    world.dispatch.forget_removal(n);
    let mut body = before.body().clone();
    body.version -= 1;
    body.removed.push(RemovedApp {
        app_id: n,
        distrust_from: START_MS - 3_600_000,
    });
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let shown = survey(&world, &store).await.unwrap();
    assert_eq!(shown.backup, BackupFound::Matches);
    assert!(shown.revoked.contains(&n));
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(IDENTITY_PATH)
        .unwrap();
    let error = Signer::restore_new(
        world.env(store),
        world.keyring(),
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(error, refused(KeyRecoveryStop::SurveyChanged));
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
}

#[tokio::test]
async fn test_key_recovery_pending_refuses_a_takeover_whose_earlier_time_moved() {
    // The backup holds the version after the service's copy, approving a new app N, which
    // the service names as not current; an older copy the identity key signed, on the
    // Homeserver, removes N from T1. The user confirms the survey showing the backup
    // matching. That copy is then replaced by one removing N from T2, later: the takeover
    // would remove N from T2. The survey read again doesn't match the confirmation, and
    // nothing is taken (Dispatch spec 12.8).
    for at in [Pending::NewStore, Pending::InPlace] {
        let world = World::new();
        let (store, mut signer, x, before) = pending_with_x(&world, at, false).await;
        let created = world.backup().account_created();
        let (n, listed, cert) = approved_elsewhere(11).await;
        let mut body = before.body().clone();
        body.version += 1;
        body.apps.push(listed);
        let successor = IdentityDoc::sign(&world.key, body).unwrap();
        let x_cert = world.dispatch.app(&x).cert.unwrap();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_issuing(
                &world,
                &successor,
                created,
                Some(before.hash()),
                &[],
                &[x_cert, cert],
            ),
        );
        world.dispatch.forget_removal(n);
        let removing = |distrust_from: u64| {
            let mut body = before.body().clone();
            body.version -= 1;
            body.removed.push(RemovedApp {
                app_id: n,
                distrust_from,
            });
            IdentityDoc::sign(&world.key, body).unwrap()
        };
        let (t1, t2) = (START_MS - 7_200_000, START_MS - 3_600_000);
        world.homeserver.set(
            IDENTITY_PATH,
            serde_json::to_vec(removing(t1).signed()).unwrap(),
        );
        let shown = pending_survey(&world, &store, signer.as_mut())
            .await
            .unwrap();
        assert_eq!(shown.backup, BackupFound::Matches);
        world.homeserver.set(
            IDENTITY_PATH,
            serde_json::to_vec(removing(t2).signed()).unwrap(),
        );
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        let error = pending_restore(&world, store, signer, confirmation)
            .await
            .err()
            .unwrap();
        assert_eq!(error, refused(KeyRecoveryStop::SurveyChanged));
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
    }
}

/// The saved recovery's confirmation on `store`: its digest and the apps it drops.
fn saved_confirmation(
    world: &World,
    store: &MemoryStore,
) -> (serde_json::Value, serde_json::Value) {
    let ns = signer_namespace(&world.key.public());
    let flow: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"flow").unwrap().unwrap()).unwrap();
    (
        flow["KeyRecover"]["digest"].clone(),
        flow["KeyRecover"]["dropped"].clone(),
    )
}

#[tokio::test]
async fn test_key_recovery_pending_unsent_keeps_no_new_confirmation_it_refuses() {
    // A recovery with the key alone, its backup missing, stopped before its enrollment was
    // sent, on a store of its own or in place. The user confirms a new survey dropping X.
    // The enrollment then fails for now, the survey read after it fails for now or no longer
    // matches, or the store stops: the saved recovery keeps its own confirmation, and resumed
    // later it doesn't revoke X (Dispatch spec 12.8).
    use pubky_dispatch_client::store::{Fault, FaultStore};
    for at in [Pending::NewStore, Pending::InPlace] {
        for case in ["enrollment", "survey", "changed", "stopped"] {
            let world = World::new();
            let (mut first, memory) = world.enrolled().await;
            let (app, _) = joined(&world, &mut first, 3).await;
            let x = app.keys.app_id_bytes();
            let backup = world
                .homeserver
                .files
                .lock()
                .unwrap()
                .remove(SIGNER_BACKUP_PATH)
                .unwrap();
            let store = match at {
                Pending::NewStore => {
                    drop(first);
                    let store = Arc::new(MemoryStore::new());
                    let shown = survey(&world, &store).await.unwrap();
                    let faulty = Arc::new(FaultStore::new(store.clone(), Fault::StopAfter(1)));
                    Signer::restore_new(
                        world.env(faulty),
                        world.keyring(),
                        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
                    )
                    .await
                    .err()
                    .unwrap();
                    store
                }
                Pending::InPlace => {
                    drop(first);
                    let faulty = Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
                    let mut stopping = Signer::open(world.env(faulty), world.keyring())
                        .await
                        .unwrap();
                    let shown = stopping.survey_key_recovery().await.unwrap();
                    stopping
                        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
                        .await
                        .unwrap_err();
                    memory
                }
            };
            let ns = signer_namespace(&world.key.public());
            let flow: serde_json::Value =
                serde_json::from_slice(&store.get(&ns, b"flow").unwrap().unwrap()).unwrap();
            assert_eq!(flow["KeyRecover"]["step"], "Unsent", "{case}");
            let before = saved_confirmation(&world, &store);
            let shown = match at {
                Pending::NewStore => pending_survey(&world, &store, None).await.unwrap(),
                Pending::InPlace => Signer::open(world.env(store.clone()), world.keyring())
                    .await
                    .unwrap()
                    .survey_key_recovery()
                    .await
                    .unwrap(),
            };
            let dropping = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[x]);
            let mut target: Arc<dyn StateStore> = store.clone();
            match case {
                "enrollment" => world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/enroll".into(),
                    after: 0,
                }),
                // The survey before the enrollment reads `GET /apps` once; the one after it
                // fails.
                "survey" => world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/apps".into(),
                    after: 1,
                }),
                "changed" => {
                    let homeserver = Arc::clone(&world.homeserver);
                    let backup = backup.clone();
                    *world.homeserver.after_get.lock().unwrap() = Some((
                        SIGNER_BACKUP_PATH.to_owned(),
                        1,
                        Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, backup)),
                    ));
                }
                _ => target = Arc::new(FaultStore::new(store.clone(), Fault::StopAfter(1))),
            }
            let attempt = match at {
                Pending::NewStore => {
                    Signer::restore_new(world.env(target), world.keyring(), dropping)
                        .await
                        .map(drop)
                }
                Pending::InPlace => {
                    let mut signer = Signer::open(world.env(target), world.keyring())
                        .await
                        .unwrap();
                    signer.restore(dropping).await.map(drop)
                }
            };
            assert!(attempt.is_err(), "{case}");
            if store.get(&ns, b"flow").unwrap().is_some() {
                assert_eq!(saved_confirmation(&world, &store), before, "{case}");
            }
            world
                .homeserver
                .files
                .lock()
                .unwrap()
                .remove(SIGNER_BACKUP_PATH);
            if let Ok(mut reopened) = Signer::open(world.env(store.clone()), world.keyring()).await
            {
                let _ = reopened.resume().await;
                let _ = reopened.run_due().await;
            }
            assert!(!world.dispatch.app(&x).departed, "{case}");
            assert!(world.dispatch.app(&x).revoked_at.is_none(), "{case}");
            assert!(
                world
                    .dispatch
                    .identity_doc()
                    .unwrap()
                    .listed_cert(&x)
                    .is_some(),
                "{case}"
            );
        }
    }
}

#[tokio::test]
async fn test_key_recovery_pending_unsent_sends_nothing_for_a_survey_it_refuses() {
    // A recovery with the key alone, its backup missing, stopped before its enrollment was
    // sent, on a store of its own or in place. The user confirms a new survey. The survey the
    // restore reads first then refuses: the backup is back, so it
    // isn't the one confirmed; the service limits its rate; or it answers with a copy older
    // than the published one. Nothing is sent: the recovery ends as it would, its records
    // deleted on its own store, and in place the recovery's flow gone with the install's
    // records as they were (Dispatch spec 12.8).
    use pubky_dispatch_client::store::{Fault, FaultStore};
    for at in [Pending::NewStore, Pending::InPlace] {
        for case in ["changed", "rate", "behind"] {
            let world = World::new();
            let (mut first, memory) = world.enrolled().await;
            joined(&world, &mut first, 3).await;
            let backup = world
                .homeserver
                .files
                .lock()
                .unwrap()
                .remove(SIGNER_BACKUP_PATH)
                .unwrap();
            let held = first.identity_doc().unwrap().unwrap();
            drop(first);
            let store = match at {
                Pending::NewStore => {
                    let store = Arc::new(MemoryStore::new());
                    let shown = survey(&world, &store).await.unwrap();
                    let faulty = Arc::new(FaultStore::new(store.clone(), Fault::StopAfter(1)));
                    Signer::restore_new(
                        world.env(faulty),
                        world.keyring(),
                        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
                    )
                    .await
                    .err()
                    .unwrap();
                    store
                }
                Pending::InPlace => {
                    let faulty = Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
                    let mut stopping = Signer::open(world.env(faulty), world.keyring())
                        .await
                        .unwrap();
                    let shown = stopping.survey_key_recovery().await.unwrap();
                    stopping
                        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
                        .await
                        .unwrap_err();
                    memory
                }
            };
            let ns = signer_namespace(&world.key.public());
            let step = |store: &MemoryStore| {
                store.get(&ns, b"flow").unwrap().map(|flow| {
                    let flow: serde_json::Value = serde_json::from_slice(&flow).unwrap();
                    flow["KeyRecover"]["step"].clone()
                })
            };
            assert_eq!(step(&store), Some("Unsent".into()), "{case}");
            let mut signer = match at {
                Pending::NewStore => None,
                Pending::InPlace => Some(
                    Signer::open(world.env(store.clone()), world.keyring())
                        .await
                        .unwrap(),
                ),
            };
            let shown = pending_survey(&world, &store, signer.as_mut())
                .await
                .unwrap();
            assert_eq!(shown.backup, BackupFound::Missing);
            match case {
                "changed" => world.homeserver.set(SIGNER_BACKUP_PATH, backup),
                "rate" => world.dispatch.fail_next(DispatchFault::Error {
                    path: "/apps".into(),
                    code: ErrorCode::RateLimited,
                    current: serde_json::Value::Null,
                }),
                _ => {
                    let held = world.dispatch.identity_doc().unwrap();
                    let mut body = held.body().clone();
                    body.version -= 1;
                    let older = IdentityDoc::sign(&world.key, body).unwrap();
                    world.dispatch.fail_next(DispatchFault::Replace {
                        path: "/apps".into(),
                        member: "identity".into(),
                        value: serde_json::to_value(older.signed()).unwrap(),
                    });
                }
            }
            let requests = world.transport.requests().len();
            let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
            let error = pending_restore(&world, store.clone(), signer, confirmation)
                .await
                .err()
                .unwrap();
            assert!(
                matches!(
                    error,
                    SignerError::Refused(Refusal::KeyRecovery(
                        KeyRecoveryStop::SurveyChanged
                            | KeyRecoveryStop::NotServing
                            | KeyRecoveryStop::ServiceBehind { .. }
                    ))
                ),
                "{case}: {error:?}"
            );
            world.assert_request_attempts(requests, "POST", "/enroll", 0);
            match at {
                Pending::NewStore => assert!(records(&world, &store).is_empty(), "{case}"),
                Pending::InPlace => {
                    assert_eq!(step(&store), None, "{case}");
                    let signer = Signer::open(world.env(store.clone()), world.keyring())
                        .await
                        .unwrap();
                    assert_eq!(
                        signer.identity_doc().unwrap().unwrap().hash(),
                        held.hash(),
                        "{case}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn test_key_recovery_in_place_keeps_its_version_while_the_answer_doesnt_verify() {
    // The install recovers in place with the key alone, its backup missing, building on its
    // own copy. Each delivery of the recovery's version meets a `409 stale_identity` whose
    // copy doesn't verify, which shows nothing of the outcome. The delivery stays in flight:
    // every `resume` sends that same version again and signs no other. Once the Dispatch
    // answers, it is delivered (Dispatch spec 12.8; Dispatch wire 7.4.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    joined(&world, &mut signer, 3).await;
    let held = signer.identity_doc().unwrap().unwrap();
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH)
        .unwrap();
    let shown = signer.survey_key_recovery().await.unwrap();
    let distinct = |world: &World| {
        world
            .sent_docs()
            .iter()
            .map(IdentityDoc::hash)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = distinct(&world);
    let unverified = || {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::StaleIdentity,
            current: serde_json::json!({ "identity": {} }),
        });
    };
    unverified();
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    for _ in 0..3 {
        unverified();
        signer.resume().await.unwrap_err();
    }
    let sent: Vec<_> = distinct(&world).difference(&before).copied().collect();
    assert_eq!(sent.len(), 1, "a version signed again");
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), held.hash());
    signer.resume().await.unwrap();
    let own = world.dispatch.identity_doc().unwrap();
    assert_eq!(own.hash(), sent[0]);
    assert_eq!(own.body().signer, signer.install_id());
    signer.resume().await.unwrap();
    assert_eq!(distinct(&world).len(), before.len() + 1);
    let next = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), next.hash());
}

/// An enrolled install whose records hold apart the App ID returned, as a recovery that
/// couldn't refuse it leaves them, over a backup that doesn't revoke it.
async fn holding_apart(world: &World) -> (Arc<MemoryStore>, [u8; 16]) {
    let (signer, store) = world.enrolled().await;
    drop(signer);
    let held_apart = [0x0d; 16];
    edit_state(world, &store, |state| {
        state["withheld_removals"] = serde_json::json!([held_apart]);
    });
    assert!(!world.backup().revoked_apps().contains(&held_apart));
    (store, held_apart)
}

/// The tombstones in the stored records of `store`.
fn stored_tombstones(world: &World, store: &MemoryStore) -> Vec<[u8; 16]> {
    let ns = signer_namespace(&world.key.public());
    let state: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    serde_json::from_value(state["tombstones"].clone()).unwrap()
}

#[tokio::test]
async fn test_key_recovery_restore_in_place_keeps_an_app_id_held_apart() {
    // A restore in place takes the App ID the records hold apart as revoked for good, as it
    // takes the records' tombstones (Dispatch spec 12.2, 12.8; wire 3.13).
    let world = World::new();
    let (store, held_apart) = holding_apart(&world).await;
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    signer.restore(confirmed()).await.unwrap();
    assert!(stored_tombstones(&world, &store).contains(&held_apart));
}

#[tokio::test]
async fn test_key_recovery_in_place_keeps_an_app_id_held_apart() {
    // A recovery with the key alone in place shows, and keeps, the App ID the records hold
    // apart among those revoked (Dispatch spec 12.2, 12.8).
    let world = World::new();
    let (store, held_apart) = holding_apart(&world).await;
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    let shown = signer.survey_key_recovery().await.unwrap();
    assert!(shown.revoked.contains(&held_apart));
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap();
    assert!(stored_tombstones(&world, &store).contains(&held_apart));
}

#[tokio::test]
async fn test_key_recovery_over_unusable_records_keeps_an_app_id_held_apart() {
    // Over records that no longer read and no backup, a recovery with the key alone still
    // keeps the App ID they hold apart (Dispatch spec 12.2, 12.8).
    let world = World::new();
    let (store, held_apart) = holding_apart(&world).await;
    edit_state(&world, &store, |state| {
        state["newest"]["account"] = serde_json::Value::Null;
    });
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let shown = survey(&world, &store).await.unwrap();
    assert!(shown.revoked.contains(&held_apart));
    Box::pin(Signer::restore_over_unusable(
        world.env(store.clone()),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])),
    ))
    .await
    .unwrap();
    assert!(stored_tombstones(&world, &store).contains(&held_apart));
}
