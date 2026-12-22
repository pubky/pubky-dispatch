//! Restoring the signer from its backup against the scripted Dispatch (Dispatch spec 12.8; Dispatch
//! wire 3.13): in place, when the records are behind, and on a new install; the version the
//! backup holds delivered first when the Dispatch is at the one before; stale, missing and
//! unreadable backups refused; and what the backup doesn't carry rebuilt: the epoch floor, and
//! a removed app's record deletion with its grant reminder.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::Fault as DispatchFault;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::records::AppRequestStep;
use pubky_dispatch_core::records::{
    IDENTITY_PATH, IdentityDoc, Limits, RemovedApp, SIGNER_BACKUP_PATH, SignerBackup,
    SignerRecords, app_record_path,
};
use pubky_dispatch_signer::{
    Alert, AppStanding, BackupFound, CertChange, KeyRecoveryConfirmed, Refusal, Signer,
    SignerError, SignerStatus, UserConfirmed,
};

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

/// A version `version` of this install's own above `doc`, at data epoch 2, and its backup.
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

/// Two apps holding `notes` (and `a` also `notes_sync`), approved and joined.
async fn two_joined(world: &World, signer: &mut Signer) -> (App, App) {
    let a = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes", "notes_sync"],
        None,
        [9; 32],
    );
    let b = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes", "notes_sync"],
        None,
        [10; 32],
    );
    world.approve(signer, &a).await;
    world.approve(signer, &b).await;
    (a, b)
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

#[tokio::test]
async fn test_restore_in_place_clears_records_behind() {
    // The Dispatch and the backup hold this install's own version 9, at data epoch 2, and the
    // records are at version 1. The restore takes the backup's records and signs version 10
    // under a new signer ID, so signing goes on here and nowhere else.
    let world = World::new();
    let (signer, memory) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let install = signer.install_id();
    drop(signer);
    let (nine, backup) = own_newer(&world, &first, 9);
    world.dispatch.deliver_identity(&nine).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::RecordsBehind { version: 9 });
    let ten = signer.restore(confirmed()).await.unwrap();
    assert_eq!(ten.version(), 10);
    assert_eq!(ten.data_epoch(), 2);
    assert_eq!(ten.body().signer, signer.install_id());
    assert_ne!(signer.install_id(), install);
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RecordsBehind { .. }))
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        ten.signed()
    );
    assert_eq!(world.published().unwrap().signed(), ten.signed());
    assert_eq!(world.backup().identity_doc().signed(), ten.signed());
    signer.set_record_max_age(Some(60)).await.unwrap();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_restore_on_a_new_install_takes_over() {
    // A new device restores from the backup: it delivers the next version as its own install,
    // and the old install, opened again, finds another install signing.
    let world = World::new();
    let (mut old, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    let before = old.identity_doc().unwrap().unwrap();
    let old_install = old.install_id();
    drop(old);
    let mut signer = restored(&world).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), before.version() + 1);
    assert_ne!(doc.body().signer, old_install);
    assert_eq!(doc.body().signer, signer.install_id());
    assert_eq!(doc.body().apps, before.body().apps);
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
    // The restored install holds the certificates: it renews a listed app.
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * 86_400_000),
    };
    signer.renew(a.keys.app_id_bytes(), change).await.unwrap();
    let mut old = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed {
            install: signer.install_id()
        }
    );
}

#[tokio::test]
async fn test_restore_waits_for_a_service_unavailable() {
    // The service answers `503 unavailable` for a while, as it does without trusted time: the
    // restore is that error, not a stale backup or an account that isn't served, and the
    // same restore goes through once the service answers (Dispatch wire 7.3).
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let before = old.identity_doc().unwrap().unwrap();
    drop(old);
    for _ in 0..3 {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/apps".into(),
            code: ErrorCode::Unavailable,
            current: serde_json::Value::Null,
        });
        let error = restored(&world).await.unwrap_err();
        assert!(
            matches!(&error, SignerError::Dispatch(e) if e.code() == Some(ErrorCode::Unavailable)),
            "{error:?}"
        );
        assert_eq!(world.published().unwrap(), before);
    }
    let signer = restored(&world).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(signer.alerts().is_empty(), "{:?}", signer.alerts());
}

#[tokio::test]
async fn test_restore_delivers_the_backups_version_first_when_the_dispatch_is_before_it() {
    // The signer wrote the backup of version 2 and stopped before delivering it: the Dispatch
    // is at version 1, the one version 2 builds on. The restore delivers version 2 first, then
    // version 3 as its own.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.set_record_max_age(Some(86_400)).await.unwrap_err();
    drop(old);
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 1);
    assert_eq!(world.backup().identity_doc().version(), 2);
    let signer = restored(&world).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), 3);
    assert_eq!(doc.body().record_max_age, Some(86_400));
    assert!(world.sent_docs().iter().any(|d| d.version() == 2));
}

#[tokio::test]
async fn test_restore_refuses_a_stale_backup() {
    // Another install delivered a newer version since the backup: the Dispatch is past it.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    drop(old);
    let mut body = first.body().clone();
    body.version = 2;
    body.signer = [7; 16];
    world
        .dispatch
        .deliver_identity(&IdentityDoc::sign(&world.key, body).unwrap())
        .unwrap();
    assert_eq!(
        restored(&world).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
}

#[tokio::test]
async fn test_restore_refuses_when_the_homeserver_holds_another_body() {
    let world = World::new();
    let (old, _) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    drop(old);
    let mut body = first.body().clone();
    body.record_max_age = Some(7);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    assert_eq!(
        restored(&world).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
}

#[tokio::test]
async fn test_restore_refuses_a_missing_or_unreadable_backup() {
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, b"not a backup".to_vec());
    assert_eq!(
        restored(&world).await.unwrap_err(),
        SignerError::Refused(Refusal::UnreadableBackup)
    );
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    assert_eq!(
        restored(&world).await.unwrap_err(),
        SignerError::Refused(Refusal::NoBackup)
    );
}

#[tokio::test]
async fn test_restore_rebuilds_an_owed_record_deletion_and_its_reminder() {
    // `a` was revoked and its record's deletion failed, so it is owed. The backup doesn't
    // carry that: the restored install finds the record of an app no version lists, deletes
    // it, and raises the grant reminder once more.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    world
        .homeserver
        .set(&app_record_path(&id), b"a's record".to_vec());
    *world.homeserver.failing_path.lock().unwrap() = Some(app_record_path(&id));
    old.revoke(id, None, confirmed()).await.unwrap();
    drop(old);
    *world.homeserver.failing_path.lock().unwrap() = None;
    let signer = restored(&world).await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    assert!(
        signer
            .alerts()
            .contains(&Alert::GrantRevocationOwed { app_id: id })
    );
}

#[tokio::test]
async fn test_restore_keeps_the_epoch_floor_the_dispatch_shows() {
    // A rotation in two batches stored epoch 2's keys in its first, and its second was
    // refused, before any backup of it was written. The backup doesn't show epoch 2, but the
    // Dispatch does: the restored install's next rotation completes epoch 2 first, and goes to 3.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    for n in 0..6u8 {
        let more = App::with_keys(
            AppKeys::from_secrets([20 + 2 * n; 32], [21 + 2 * n; 32]),
            &["notes"],
            None,
            [40 + n; 32],
        );
        world.approve(&mut old, &more).await;
    }
    let reduce = || CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 1,
    });
    old.renew(a.keys.app_id_bytes(), reduce())
        .await
        .unwrap_err();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    old.resume().await.unwrap_err();
    drop(old);
    assert_eq!(world.backup().identity_doc().data_epoch(), 1);
    let mut signer = restored(&world).await.unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().data_epoch(), 1);
    let renewing = signer.renew(b.keys.app_id_bytes(), reduce()).await.unwrap();
    assert_eq!(renewing.data_epoch(), 3);
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_only_the_dispatch_shows() {
    // The Dispatch revoked `a`, which the backup's records don't show: the restored install
    // keeps its App ID for good all the same.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    drop(old);
    world.dispatch.revoke(a.keys.app_id_bytes()).unwrap();
    let signer = restored(&world).await.unwrap();
    assert!(matches!(
        signer.review(&a.request, &a.auth),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }))
    ));
}

/// A backup of `doc`, the Dispatch's copy, written as a signer would, with these records.
fn backup_of(
    world: &World,
    doc: &IdentityDoc,
    revoked: &[[u8; 16]],
    apps: &[&App],
    parts: &[pubky_dispatch_core::records::StoredPart],
) -> Vec<u8> {
    let certs: Vec<_> = apps
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        world.backup().account_created(),
        revoked,
        &certs,
        Limits::default(),
        parts,
        None,
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

/// The Dispatch, its backup and the Homeserver's `identity.json` as they are now, to put back.
fn snapshot(world: &World) -> (IdentityDoc, Vec<u8>, Vec<u8>) {
    (
        world.dispatch.identity_doc().unwrap(),
        world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(),
        world.homeserver.file(IDENTITY_PATH).unwrap(),
    )
}

fn put_back(world: &World, (doc, backup, published): &(IdentityDoc, Vec<u8>, Vec<u8>)) {
    world.dispatch.deliver_identity(doc).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup.clone());
    world.homeserver.set(IDENTITY_PATH, published.clone());
}

#[tokio::test]
async fn test_restore_in_place_refuses_a_backup_below_the_mark() {
    // The install revoked `a` at version 4. The Dispatch, the backup and the Homeserver all go
    // back to version 3: restoring over that would list `a` again, so it is refused.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let before = snapshot(&world);
    signer
        .revoke(a.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    put_back(&world, &before);
    let sent = world.sent_docs().len();
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_restore_in_place_never_clears_an_alarm() {
    // The same rollback, seen first by a signing call: the alarm stands, and the restore is
    // refused while it does.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let before = snapshot(&world);
    signer
        .revoke(a.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    put_back(&world, &before);
    let SignerError::Alarm(alarm) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Alarm(alarm.clone())
    );
    assert!(signer.alerts().contains(&alarm));
    assert_eq!(signer.status(), SignerStatus::Alarm);
}

#[tokio::test]
async fn test_restore_keeps_a_removal_time_from_before_it() {
    // The Dispatch revoked `a` on day 1, and a new install restores on day 5: the removal is
    // distrusted from day 1, with no bound applied.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    drop(old);
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(86_400_000);
    world.dispatch.revoke(id).unwrap();
    world.clock.advance_ms(4 * 86_400_000);
    let mut signer = restored(&world).await.unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + 86_400_000);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RemovalTimeBounded { .. }))
    );
}

#[tokio::test]
async fn test_restore_in_place_keeps_a_revocation_asked_for() {
    // `a`'s revocation is kept but hasn't reached the Dispatch. Restored in place, the install
    // still refuses `a`'s App ID, and the next run sends the revocation and removes it.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    signer.restore(confirmed()).await.unwrap();
    assert!(matches!(
        signer.review(&a.request, &a.auth),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }))
    ));
    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
}

#[tokio::test]
async fn test_restore_writes_its_backup_once_its_delivery_won() {
    // The publication fails during the restore: the backup is written all the same, holding
    // the version the Dispatch took.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    restored(&world).await.unwrap_err();
    assert_eq!(
        world.backup().identity_doc().signed(),
        world.dispatch.identity_doc().unwrap().signed()
    );
}

#[tokio::test]
async fn test_restore_backup_that_cant_be_written_stays_owed() {
    // The backup write fails after the restore's delivery: `BackupNotWritten` stays while it
    // is owed, and the next run writes it.
    let world = World::new();
    let (old, _) = world.enrolled().await;
    drop(old);
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    let mut signer = restored(&world).await.unwrap();
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    assert_ne!(
        world.backup().identity_doc().signed(),
        world.dispatch.identity_doc().unwrap().signed()
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
    assert_eq!(
        world.backup().identity_doc().signed(),
        world.dispatch.identity_doc().unwrap().signed()
    );
}

#[tokio::test]
async fn test_restore_keeps_the_epoch_floor_the_backup_shows() {
    // The backup's parts show epoch 2's keys sent to `b`, which the Dispatch doesn't show: the
    // restored install's next rotation completes epoch 2 first, and goes to 3.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let b_id = b.keys.app_id_bytes();
    let part = pubky_dispatch_core::records::StoredPart {
        app_id: b_id,
        first_epoch: 2,
        last_epoch: 2,
        cert: doc.listed_cert(&b_id).unwrap(),
    };
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(&world, &doc, &[], &[&a, &b], &[part]),
    );
    let mut signer = restored(&world).await.unwrap();
    let reduce = CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    let renewing = signer.renew(a.keys.app_id_bytes(), reduce).await.unwrap();
    assert_eq!(renewing.data_epoch(), 3);
}

#[tokio::test]
async fn test_restore_bounds_an_epoch_floor_past_the_next_epoch() {
    // The backup claims epoch 41's keys sent at data epoch 1: epochs never skip, so the floor
    // is kept at 2, with an alert, and the next rotation goes to 3, not 42.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let b_id = b.keys.app_id_bytes();
    let part = pubky_dispatch_core::records::StoredPart {
        app_id: b_id,
        first_epoch: 2,
        last_epoch: 41,
        cert: doc.listed_cert(&b_id).unwrap(),
    };
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(&world, &doc, &[], &[&a, &b], &[part]),
    );
    let mut signer = restored(&world).await.unwrap();
    assert!(signer.alerts().contains(&Alert::EpochFloorBounded {
        claimed: 41,
        kept: 2,
    }));
    let reduce = CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    let renewing = signer.renew(a.keys.app_id_bytes(), reduce).await.unwrap();
    assert_eq!(renewing.data_epoch(), 3);
}

#[tokio::test]
async fn test_restore_keeps_the_versions_this_install_spent() {
    // A renewal's version was signed and its batch refused, so that version is spent though
    // nothing holds it. Restored in place, the next version goes above it.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let newest = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * 86_400_000),
    };
    signer
        .renew(a.keys.app_id_bytes(), change)
        .await
        .unwrap_err();
    let restored = signer.restore(confirmed()).await.unwrap();
    assert_eq!(restored.version(), newest.version() + 2);
}

#[tokio::test]
async fn test_restore_keeps_the_backups_revoked_apps() {
    // The backup names an App ID as revoked that nothing else shows: the restored install
    // refuses it for good.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let gone = App::with_keys(
        AppKeys::from_secrets([30; 32], [31; 32]),
        &["notes"],
        None,
        [32; 32],
    );
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(&world, &doc, &[gone.keys.app_id_bytes()], &[&a, &b], &[]),
    );
    let signer = restored(&world).await.unwrap();
    assert!(matches!(
        signer.review(&gone.request, &gone.auth),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }))
    ));
}

#[tokio::test]
async fn test_restore_whose_take_over_answer_is_lost_writes_its_backup_on_reopen() {
    // The take-over delivery reaches the Dispatch and its answer is lost. Reopened, the install
    // finishes the take-over at the next run, and writes the backup it owes: the backup holds
    // the Dispatch's version, so a later restore isn't stale.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    old.set_record_max_age(Some(60)).await.unwrap();
    let predecessor = world.dispatch.identity_doc().unwrap();
    let original = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    drop(old);
    let store = Arc::new(MemoryStore::new());
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    Signer::restore_new(world.env(store.clone()), world.keyring(), confirmed())
        .await
        .unwrap_err();
    let accepted = world.dispatch.identity_doc().unwrap();
    assert_eq!(accepted.version(), predecessor.version() + 1);
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), original);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    let active = world.dispatch.identity_doc().unwrap();
    assert_eq!(active.signed(), accepted.signed());
    assert_eq!(world.backup().prev(), Some(predecessor.hash()));
    assert_eq!(world.backup().identity_doc().signed(), active.signed());
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
    restored(&world).await.unwrap();
}

#[tokio::test]
async fn test_restore_keeps_a_departure_time_from_before_it() {
    // `a` leaves on day 1, and a new install restores on day 2: the removal keeps the
    // departure's own time.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    drop(old);
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(86_400_000);
    world.dispatch.leave(id).unwrap();
    world.clock.advance_ms(86_400_000);
    let mut signer = restored(&world).await.unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + 86_400_000);
}

/// Another install's records holding `doc`, as its backup.
fn others_backup(world: &World, doc: &IdentityDoc) -> Vec<u8> {
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        world.backup().account_created(),
        &[],
        &[],
        Limits::default(),
        &[],
        None,
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

/// `doc` as the Dispatch's copy, the published copy and the backup's, all at once.
fn everywhere(world: &World, doc: &IdentityDoc, backup: Vec<u8>) {
    world.dispatch.deliver_identity(doc).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(doc.signed()).unwrap());
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
}

#[tokio::test]
async fn test_restore_in_place_never_goes_below_its_own_version_it_saw() {
    // The records are at version 1, and the install saw its own version 9 at the Dispatch.
    // Then everything goes back to its own version 6: restoring that would roll versions 7 to
    // 9 back, so it is refused.
    let world = World::new();
    let (signer, memory) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let (nine, backup) = own_newer(&world, &first, 9);
    everywhere(&world, &nine, backup);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::RecordsBehind { version: 9 });
    let (six, backup) = own_newer(&world, &first, 6);
    everywhere(&world, &six, backup);
    let sent = world.sent_docs().len();
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_restore_in_place_after_an_alarm_and_a_take_over() {
    // The Dispatch went back and the install raised the alarm; then another install took over
    // at version 3. Once the user has cleared the alert, the install restores in place from
    // that install's backup and signs again.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&first).unwrap();
    let SignerError::Alarm(alarm) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    let theirs = world.other_install_version(&two, [7; 16]);
    everywhere(&world, &theirs, others_backup(&world, &theirs));
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Alarm(alarm.clone())
    );
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap_err();
    let restored = signer.restore(confirmed()).await.unwrap();
    assert_eq!(restored.version(), 4);
    assert_eq!(restored.body().signer, signer.install_id());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_restore_in_place_refuses_a_backup_at_a_lower_generation() {
    // The install adopted another install's version 5 at generation 2. A backup, Dispatch and
    // Homeserver at version 6 but generation 1 are below that mark by generation.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let mut body = first.body().clone();
    body.version = 5;
    body.generation = 2;
    body.signer = [7; 16];
    let five = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&five).unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert_eq!(signer.high_water().unwrap().unwrap().generation, 2);
    let mut body = first.body().clone();
    body.version = 6;
    body.signer = [7; 16];
    let six = IdentityDoc::sign(&world.key, body).unwrap();
    everywhere(&world, &six, others_backup(&world, &six));
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
}

#[tokio::test]
async fn test_restore_in_place_refuses_another_body_at_the_mark() {
    // The mark is this install's version 2; the backup, the Dispatch and the Homeserver all
    // hold another body at version 2.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let two = signer.set_record_max_age(Some(86_400)).await.unwrap();
    let mut body = two.body().clone();
    body.record_max_age = Some(7);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    everywhere(&world, &other, others_backup(&world, &other));
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
}

#[tokio::test]
async fn test_restore_in_place_keeps_an_owed_record_deletion() {
    // `a`'s record couldn't be deleted after its removal. Restored in place, the install
    // still deletes it once the Homeserver takes it.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world
        .homeserver
        .set(&app_record_path(&id), b"a's record".to_vec());
    *world.homeserver.failing_path.lock().unwrap() = Some(app_record_path(&id));
    signer.revoke(id, None, confirmed()).await.unwrap();
    signer.restore(confirmed()).await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_some());
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
}

#[tokio::test]
async fn test_restore_in_place_keeps_an_owed_deletion_whose_record_is_gone() {
    // `a`'s removal is delivered and published, and the process stops at the cleanup's
    // commit: the deletion is owed and no reminder raised, while `a` has no record on the
    // Homeserver. Restored in place, the install still raises the grant reminder.
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let setup = || async {
        let world = World::new();
        let (mut signer, memory) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        drop(signer);
        (world, memory, a)
    };
    // The revocation's commits, counted on a run that doesn't stop: the cleanup's two are the
    // last, its reminders' and then its deletion's.
    let (world, memory, a) = setup().await;
    let counting = Arc::new(FaultStore::new(memory, Fault::None));
    let store: Arc<dyn StateStore> = counting.clone();
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer
        .revoke(a.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let last = counting.commits();
    // The same, stopping before the reminders' commit.
    let (world, memory, a) = setup().await;
    let id = a.keys.app_id_bytes();
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopBefore(last - 1)));
    let mut signer = Signer::open(world.env(faulty), world.keyring())
        .await
        .unwrap();
    // The removal is done, so `revoke` answers `Ok`; only the cleanup's commit stopped.
    let _ = signer.revoke(id, None, confirmed()).await;
    drop(signer);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let reminder = Alert::GrantRevocationOwed { app_id: id };
    assert!(!signer.alerts().contains(&reminder));
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    signer.restore(confirmed()).await.unwrap();
    signer.run_due().await.unwrap();
    signer.run_due().await.unwrap();
    assert!(signer.alerts().contains(&reminder));
}

#[tokio::test]
async fn test_restore_owed_backup_never_overwrites_a_newer_signers() {
    // A restore's backup write applies and its answer is lost, so it stays owed. Another
    // install then restores from that backup, takes over and writes its own. The first
    // install's retry finds it and writes nothing: it stops, another install signing.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    two_joined(&world, &mut old).await;
    drop(old);
    *world.homeserver.losing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut first = restored(&world).await.unwrap();
    *world.homeserver.losing_path.lock().unwrap() = None;
    assert!(first.alerts().contains(&Alert::BackupNotWritten));
    let first_doc = first.identity_doc().unwrap().unwrap();
    assert_eq!(world.backup().identity_doc().signed(), first_doc.signed());
    let second = restored(&world).await.unwrap();
    let second_doc = second.identity_doc().unwrap().unwrap();
    assert_eq!(second_doc.version(), first_doc.version() + 1);
    assert_eq!(world.backup().identity_doc().signed(), second_doc.signed());
    let writes = world.homeserver.distinct_writes(SIGNER_BACKUP_PATH);
    assert_eq!(
        first.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: second.install_id()
        }
    );
    assert_eq!(world.homeserver.distinct_writes(SIGNER_BACKUP_PATH), writes);
    assert_eq!(world.backup().identity_doc().signed(), second_doc.signed());
    assert_eq!(
        first.status(),
        SignerStatus::ManagedBy {
            install: second.install_id()
        }
    );
    // Nothing is owed any more: a later run writes nothing either.
    let _ = first.resume().await;
    assert_eq!(world.homeserver.distinct_writes(SIGNER_BACKUP_PATH), writes);
}

#[tokio::test]
async fn test_restore_owed_backup_retry_writes_when_nothing_newer_is_there() {
    // The answer of the restore's backup write is lost; the retry finds its own backup there,
    // nothing newer, and writes it again.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    two_joined(&world, &mut old).await;
    drop(old);
    *world.homeserver.losing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut signer = restored(&world).await.unwrap();
    *world.homeserver.losing_path.lock().unwrap() = None;
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    let writes = world.homeserver.distinct_writes(SIGNER_BACKUP_PATH);
    signer.resume().await.unwrap();
    assert_eq!(
        world.homeserver.distinct_writes(SIGNER_BACKUP_PATH),
        writes + 1
    );
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_owed_closing_checks_the_copies_before_signing() {
    // A reduction's renewing delivery lost its answer, so its closing is owed when the signer
    // resumes. Meanwhile the Homeserver shows a newer version of this install's own: the
    // records are behind, and no closing is signed or sent over them.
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
    let renewing = world.dispatch.identity_doc().unwrap();
    let newer = {
        let mut body = renewing.body().clone();
        body.version += 5;
        IdentityDoc::sign(&world.key, body).unwrap()
    };
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(newer.signed()).unwrap());
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::RecordsBehind {
            version: newer.version()
        })
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        renewing.signed(),
        "no closing delivered"
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_owed_record_deletion_left_to_the_install_that_took_over() {
    // `a`'s record deletion is owed when another install takes over: this install no longer
    // writes the identity's Homeserver, and the one that took over owes it from its own
    // records.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    world
        .homeserver
        .set(&app_record_path(&id), b"a's record".to_vec());
    *world.homeserver.failing_path.lock().unwrap() = Some(app_record_path(&id));
    old.revoke(id, None, confirmed()).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let newest = old.identity_doc().unwrap().unwrap();
    let next = world.other_install_version(&newest, [7; 16]);
    world.dispatch.deliver_identity(&next).unwrap();
    assert_eq!(
        old.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    let _ = old.resume().await;
    assert!(world.homeserver.file(&app_record_path(&id)).is_some());
}

#[tokio::test]
async fn test_restore_winner_writes_over_a_losing_deliverys_backup() {
    // Two deliveries build on version 1, so both carry version 2. The old install's backup
    // write fails, so its delivery waits; a new install restores, wins with its version 2,
    // and its owed backup write fails too. The old install resumes: it writes its losing
    // version 2's backup, delivers, and adopts the winner's copy from the Dispatch. The
    // winner's retry finds that backup at its own mark's version with another document: a
    // losing delivery's, not a take-over. It writes over it and goes on signing.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    old.set_record_max_age(Some(60)).await.unwrap_err();
    let mut winner = restored(&world).await.unwrap();
    let won = winner.identity_doc().unwrap().unwrap();
    assert_eq!(won.version(), 2);
    assert!(winner.alerts().contains(&Alert::BackupNotWritten));
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: winner.install_id()
        }
    );
    let losing = world.backup().identity_doc().clone();
    assert_eq!(losing.version(), 2);
    assert_eq!(losing.body().signer, old.install_id());
    winner.resume().await.unwrap();
    assert_eq!(winner.status(), SignerStatus::Signing);
    assert_eq!(world.backup().identity_doc().signed(), won.signed());
    assert!(!winner.alerts().contains(&Alert::BackupNotWritten));
    winner.set_record_max_age(Some(120)).await.unwrap();
    assert_eq!(
        old.status(),
        SignerStatus::ManagedBy {
            install: winner.install_id()
        }
    );
}

/// A new install restored from the backup whose own backup write failed, so it is owed, and
/// the version it delivered.
async fn restored_owing_its_backup(world: &World) -> (Signer, IdentityDoc) {
    let (old, _) = world.enrolled().await;
    drop(old);
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let signer = restored(world).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    let doc = signer.identity_doc().unwrap().unwrap();
    (signer, doc)
}

#[tokio::test]
async fn test_restore_owed_backup_stays_owed_when_its_check_cant_read() {
    // The user cleared `BackupNotWritten`; the retry's read of the backup fails, so it raises
    // the alert again, keeps the backup owed, and the rest of the run goes on.
    let world = World::new();
    let (mut signer, doc) = restored_owing_its_backup(&world).await;
    signer
        .clear_alert(&occurrence(&signer, &Alert::BackupNotWritten))
        .await
        .unwrap();
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
    *world.homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let writes = world.homeserver.distinct_writes(SIGNER_BACKUP_PATH);
    signer.resume().await.unwrap();
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    assert_eq!(world.homeserver.distinct_writes(SIGNER_BACKUP_PATH), writes);
    assert_eq!(world.published().unwrap().signed(), doc.signed());
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
}

#[tokio::test]
async fn test_restore_owed_backup_stays_owed_while_the_homeserver_is_down() {
    let world = World::new();
    let (mut signer, doc) = restored_owing_its_backup(&world).await;
    *world.homeserver.down.lock().unwrap() = true;
    // Published already, so nothing else in the run needs the Homeserver.
    signer.resume().await.unwrap();
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    *world.homeserver.down.lock().unwrap() = false;
    signer.resume().await.unwrap();
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
}

#[tokio::test]
async fn test_restore_owed_backup_stops_at_a_newer_backup_of_its_own() {
    // The backup there holds a newer version of this install's own: its records are behind,
    // and that backup is never written over.
    let world = World::new();
    let (mut signer, doc) = restored_owing_its_backup(&world).await;
    let mut body = doc.body().clone();
    body.version += 3;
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
    let backup = serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, backup.clone());
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::Refused(Refusal::RecordsBehind {
            version: newer.version()
        })
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
}

#[tokio::test]
async fn test_restore_owed_backup_writes_over_an_unreadable_one_while_the_dispatch_is_at_its_mark()
{
    let world = World::new();
    let (mut signer, doc) = restored_owing_its_backup(&world).await;
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, b"not a backup".to_vec());
    signer.resume().await.unwrap();
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
    assert!(signer.alerts().contains(&Alert::BackupUnreadable));
    assert!(!signer.alerts().contains(&Alert::BackupNotWritten));
}

#[tokio::test]
async fn test_restore_owed_backup_stops_at_an_unreadable_one_once_another_install_signs() {
    let world = World::new();
    let (mut signer, doc) = restored_owing_its_backup(&world).await;
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, b"not a backup".to_vec());
    let next = world.other_install_version(&doc, [7; 16]);
    world.dispatch.deliver_identity(&next).unwrap();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    assert_eq!(
        world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(),
        b"not a backup".to_vec()
    );
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy { install: [7; 16] }
    );
}

#[tokio::test]
async fn test_restore_winner_writes_over_a_losing_backup_past_its_mark() {
    // The old install spent a version: its renewal was refused at the batch, so it signs its
    // next one two versions past its mark, on that mark, and that version's backup write
    // fails. A new install restores, wins at the version after the mark, and owes its backup.
    // The old install's losing backup is past the winner's mark but built on what the
    // winner's mark built on: a losing delivery's. The winner writes over it and signs on.
    let world = World::new();
    let (mut old, old_store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut old, &app).await;
    let mark = old.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    old.renew(app.keys.app_id_bytes(), CertChange::default())
        .await
        .unwrap_err();
    assert_eq!(old.identity_doc().unwrap().unwrap().signed(), mark.signed());
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    old.set_record_max_age(Some(60)).await.unwrap_err();
    let winner_store = Arc::new(MemoryStore::new());
    let mut winner = Signer::restore_new(
        world.env(winner_store.clone()),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    let won = winner.identity_doc().unwrap().unwrap();
    assert_eq!(won.version(), mark.version() + 1);
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: winner.install_id()
        }
    );
    let losing = world.backup().identity_doc().clone();
    assert_eq!(losing.body().signer, old.install_id());
    assert!(losing.version() > won.version());
    winner.resume().await.unwrap();
    assert_eq!(winner.status(), SignerStatus::Signing);
    assert_eq!(world.backup().identity_doc().signed(), won.signed());
    // The winner signs on. Its next version reuses the number the loser spent, which the
    // Dispatch never took, and the Dispatch takes the winner's.
    let next = winner.set_record_max_age(Some(120)).await.unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        next.signed()
    );
    drop(old);
    drop(winner);

    let mut old = Signer::open(world.env(old_store), world.keyring())
        .await
        .unwrap();
    let mut winner = Signer::open(world.env(winner_store), world.keyring())
        .await
        .unwrap();
    let install = winner.install_id();
    assert_eq!(next.body().signer, install);
    assert_eq!(old.status(), SignerStatus::ManagedBy { install });
    assert_eq!(winner.status(), SignerStatus::Signing);
    assert_eq!(
        winner.identity_doc().unwrap().unwrap().signed(),
        next.signed()
    );
    let survey = old.survey_key_recovery().await.unwrap();
    assert_eq!(survey.signer, install);
    assert_eq!(survey.version, next.version());
    assert_eq!(survey.backup, BackupFound::Matches);
    assert_eq!(
        old.set_record_max_age(Some(180)).await.unwrap_err(),
        SignerError::NotNamed { install }
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        next.signed()
    );
    let current = winner.set_record_max_age(Some(180)).await.unwrap();
    assert!(current.version() > next.version());
    assert_eq!(current.body().signer, install);
    assert_eq!(current.body().record_max_age, Some(180));
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        current.signed()
    );

    // The old install still holds the identity key and can restore from the matching backup.
    let survey = old.survey_key_recovery().await.unwrap();
    assert_eq!(survey.signer, install);
    assert_eq!(survey.version, current.version());
    assert_eq!(survey.backup, BackupFound::Matches);
    let restored = old
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]))
        .await
        .unwrap();
    assert_eq!(restored.body().signer, old.install_id());
    assert_eq!(restored.version(), current.version() + 1);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        restored.signed()
    );
    let signed = old.set_record_max_age(Some(240)).await.unwrap();
    assert!(signed.version() > restored.version());
    assert_eq!(signed.body().signer, old.install_id());
    assert_eq!(signed.body().record_max_age, Some(240));
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        signed.signed()
    );
}

#[tokio::test]
async fn test_restore_refused_next_version_leaves_the_source_signing() {
    // A new install restores, and the Dispatch refuses its next version for good: its mark is
    // still the source install's document, which the source's backup holds. That backup is
    // the mark itself, not a losing delivery's, so the restoring install stops as an install
    // that isn't named, and never writes over the source's backup. It ends so from the
    // refusal itself: with that backup gone later, it still signs nothing and writes no
    // backup of the source's document (Dispatch spec 4.3, wire 3.13).
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    // Past the first version, so the source's backup builds on one.
    old.set_record_max_age(Some(30)).await.unwrap();
    assert!(world.backup().prev().is_some());
    let source = old.install_id();
    drop(old);
    let held = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let store = Arc::new(MemoryStore::new());
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    Signer::restore_new(world.env(store.clone()), world.keyring(), confirmed())
        .await
        .unwrap_err();
    let mut restoring = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        restoring.identity_doc().unwrap().unwrap().body().signer,
        source
    );
    assert_eq!(
        restoring.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed { install: source }
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), held);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    assert_eq!(
        restoring.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::NotNamed { install: source }
    );
    let _ = restoring.resume().await;
    assert!(world.homeserver.file(SIGNER_BACKUP_PATH).is_none());
    assert_eq!(
        restoring.status(),
        SignerStatus::ManagedBy { install: source }
    );
}

#[tokio::test]
async fn test_restore_in_place_starts_the_untaken_renewals_again() {
    // An app stopped after two untaken automatic renewals. An in-place restore takes the
    // backup's records, which don't carry the count: it starts again from none, and the
    // stopped alert goes with it, the warning of the open attempts it would orphan too, so
    // the app is renewed again and no stale alert stays (Dispatch spec 3.1, 3.2, 12.8).
    const DAY_MS: u64 = 86_400_000;
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    world.approve(&mut signer, &app).await;
    world
        .dispatch
        .open_attempt([1; 32], [1; 16], app.keys.app_id_bytes())
        .unwrap();
    let stopped = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RenewalsStopped { .. }))
    };
    let lapsing = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::LapsingWithOpenAttempts { .. }))
    };
    for _ in 1..=3 {
        world.clock.advance_ms(365 * DAY_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    assert!(stopped(&signer));
    assert!(lapsing(&signer));
    signer.restore(confirmed()).await.unwrap();
    assert!(!stopped(&signer));
    assert!(!lapsing(&signer));
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(365 * DAY_MS / 2 + DAY_MS);
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
}

#[tokio::test]
async fn test_restore_brings_back_no_refused_renewal() {
    // A reduction refused for good raised `RenewalRefused`. A restore, in place or on a new
    // install, doesn't bring it back: the restored version's certificate shows what the app
    // holds, both its scopes here (Dispatch spec 3.2, 12.8).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes", "notes_sync"],
        None,
        [9; 32],
    );
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    let reduce = CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    signer.renew(id, reduce).await.unwrap_err();
    let refused = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RenewalRefused { .. }))
    };
    assert!(refused(&signer));
    let listed = signer.identity_doc().unwrap().unwrap().listed_cert(&id);
    signer.restore(confirmed()).await.unwrap();
    assert!(!refused(&signer), "in place");
    let restored = restored(&world).await.unwrap();
    assert!(!refused(&restored), "on a new install");
    assert_eq!(
        restored.identity_doc().unwrap().unwrap().listed_cert(&id),
        listed
    );
}

#[tokio::test]
async fn test_restore_first_commit_keeps_the_take_over_owed() {
    use pubky_dispatch_client::StoreError;
    use pubky_dispatch_client::store::{Fault, FaultStore};

    for deliver_backup_first in [false, true] {
        let world = World::new();
        let (mut old, _) = world.enrolled().await;
        if deliver_backup_first {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/identity".into(),
                after: 0,
            });
            old.set_record_max_age(Some(60)).await.unwrap_err();
        }
        let backup = world.backup().identity_doc().clone();
        drop(old);
        let store = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(store.clone(), Fault::FailAfter(1)));
        assert_eq!(
            Signer::restore_new(world.env(fault), world.keyring(), confirmed())
                .await
                .unwrap_err(),
            SignerError::Store(StoreError::Unknown)
        );
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        let restored = signer.identity_doc().unwrap().unwrap();
        assert_eq!(restored.version(), backup.version() + 1);
        assert_eq!(restored.body().signer, signer.install_id());
        assert_eq!(
            world.dispatch.identity_doc().unwrap().signed(),
            restored.signed()
        );
        assert_eq!(world.backup().identity_doc().signed(), restored.signed());
    }
}

#[tokio::test]
async fn test_restore_in_place_keeps_the_local_epoch_floor() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let reduce = || CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    signer
        .renew(a.keys.app_id_bytes(), reduce())
        .await
        .unwrap_err();
    assert_eq!(world.backup().identity_doc().data_epoch(), 1);
    signer.restore(confirmed()).await.unwrap();
    let renewed = signer.renew(b.keys.app_id_bytes(), reduce()).await.unwrap();
    assert_eq!(renewed.data_epoch(), 3);
}

#[tokio::test]
async fn test_restore_refuses_a_backup_below_the_readable_epoch_floor() {
    use pubky_dispatch_client::store::StateStore;
    use pubky_dispatch_signer::state::signer_namespace;

    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let reduce = || CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    signer.renew(a.keys.app_id_bytes(), reduce()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    signer
        .renew(b.keys.app_id_bytes(), reduce())
        .await
        .unwrap_err();
    let current = snapshot(&world);
    assert_eq!(current.0.data_epoch(), 2);
    let ns = signer_namespace(&world.key.public());
    let kept = store.scan(&ns, b"", None, 10).unwrap();

    // Another real install has signed more versions without rotating its keys. Its
    // otherwise current backup cannot erase the epoch this install already spent.
    let other = World::new();
    let (mut other_signer, _) = other.enrolled().await;
    while other_signer.high_water().unwrap().unwrap().version <= current.0.version() + 2 {
        let version = other_signer.high_water().unwrap().unwrap().version;
        other_signer
            .set_record_max_age(Some(60 + version))
            .await
            .unwrap();
    }
    let lower_epoch = snapshot(&other);
    assert_eq!(lower_epoch.0.data_epoch(), 1);
    put_back(&world, &lower_epoch);
    let requests = world.transport.requests().len();
    assert_eq!(
        signer.restore(confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::StaleBackup)
    );
    assert_eq!(store.scan(&ns, b"", None, 10).unwrap(), kept);
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        current.0.signed()
    );
    assert!(
        world.transport.requests()[requests..]
            .iter()
            .all(|request| request.method == "GET")
    );

    put_back(&world, &current);
    signer.restore(confirmed()).await.unwrap();
    let renewed = signer.renew(b.keys.app_id_bytes(), reduce()).await.unwrap();
    assert_eq!(renewed.data_epoch(), 4);
}

#[tokio::test]
async fn test_restore_backup_keeps_the_original_account() {
    use pubky_dispatch_client::ClientError;
    use pubky_dispatch_core::http::{ErrorCode, header};
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let created = world.dispatch.created();
    let backup = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    drop(signer);
    let replacement = world.create_after_erasure().await;
    let start = world.transport.requests().len();
    let error = restored(&world).await.unwrap_err();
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
    assert_eq!(requests[start].method, "GET");
    assert!(requests[start].path_and_query.ends_with("/apps"));
    assert_eq!(
        requests[start].header(header::CREATED),
        Some(pubky_dispatch_core::time::rfc3339(created).as_str())
    );
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), backup);
    assert_eq!(world.dispatch.created(), replacement);
    assert!(world.dispatch.identity_doc().is_none());
}

#[tokio::test]
async fn test_restore_in_place_at_the_same_service_doesnt_send_a_taken_revocation_again() {
    // The Dispatch takes a revocation, then refuses the version removing the app for good,
    // and the backup on the Homeserver is the one from before. A restore in place lands on
    // the account and generation that took the revocation, so it isn't sent again; the
    // removal follows, dated by its time (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let before = snapshot(&world);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let revoked_at = world.dispatch.app(&id).revoked_at.unwrap();
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    world.homeserver.set(SIGNER_BACKUP_PATH, before.1.clone());

    let requests = world.transport.requests().len();
    signer.restore(confirmed()).await.unwrap();
    signer.run_due().await.unwrap();
    world.assert_request_attempts(requests, "POST", "/revoke", 0);
    let removal = world.dispatch.identity_doc().unwrap();
    let removed = removal
        .body()
        .removed
        .iter()
        .find(|r| r.app_id == id)
        .unwrap();
    assert_eq!(removed.distrust_from, revoked_at);
}

/// This install, `a` approved, asks for `a`'s revocation while the Dispatch can't take it;
/// another install then restores from the backup and reduces `a`, its closing never
/// delivered. With `reduction_taken`, the Dispatch took the reduction and the backup holds
/// it; otherwise the backup holds the reduction and the Dispatch the version before it.
/// Returns this install, reopened, and `a`'s App ID.
async fn revoking_beside_anothers_open_reduction(
    world: &World,
    reduction_taken: bool,
) -> (Signer, [u8; 16]) {
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    drop(signer);
    let mut other = restored(world).await.unwrap();
    let before = world.dispatch.identity_doc().unwrap();
    let reduce = CertChange {
        scopes: Some(vec!["notes".to_owned()]),
        expires_at: None,
    };
    if reduction_taken {
        let hs = Arc::clone(&world.homeserver);
        *world.homeserver.after_put.lock().unwrap() = Some((
            SIGNER_BACKUP_PATH.to_owned(),
            Box::new(move || {
                *hs.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
            }),
        ));
    } else {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
    }
    other.renew(id, reduce).await.unwrap_err();
    drop(other);
    *world.homeserver.failing_path.lock().unwrap() = None;
    let backed_up = world.backup().identity_doc().clone();
    let at_dispatch = world.dispatch.identity_doc().unwrap();
    assert_eq!(backed_up.version(), before.version() + 1);
    if reduction_taken {
        assert_eq!(at_dispatch.signed(), backed_up.signed());
    } else {
        assert_eq!(at_dispatch.signed(), before.signed());
    }
    let signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    (signer, id)
}

#[tokio::test]
async fn test_restore_over_anothers_open_reduction_beside_a_revocation_finishes() {
    // The restore signs its own version on the other install's reduction, which closes it.
    // Before it has won and written its backup, the other install's backup is no take-over:
    // the restore finishes, and the revocation goes out after it.
    let world = World::new();
    let (mut signer, id) = revoking_beside_anothers_open_reduction(&world, true).await;
    let own = signer.restore(confirmed()).await.unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(
        world.backup().identity_doc().body().signer,
        signer.install_id()
    );
    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::Rollback { .. } | Alert::Equivocation { .. })),
        "{:?}",
        signer.alerts()
    );
}

#[tokio::test]
async fn test_restore_delivering_anothers_open_reduction_first_beside_a_revocation_finishes() {
    // The backup's reduction goes first, the Dispatch at the version before it. That delivery
    // is no closing: the Dispatch holding its predecessor is no rollback, and the restore
    // finishes before the revocation goes out.
    let world = World::new();
    let (mut signer, id) = revoking_beside_anothers_open_reduction(&world, false).await;
    let own = signer.restore(confirmed()).await.unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(
        world.backup().identity_doc().body().signer,
        signer.install_id()
    );
    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::Rollback { .. } | Alert::Equivocation { .. })),
        "{:?}",
        signer.alerts()
    );
}

/// A copy of the signer's records in `store`, as a device restored from an older copy holds.
fn records_copy(world: &World, store: &MemoryStore) -> Arc<MemoryStore> {
    use pubky_dispatch_client::store::{StateStore, WriteBatch};
    let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
    let copy = Arc::new(MemoryStore::new());
    let mut batch = WriteBatch::new();
    for (key, value) in store.scan(&ns, b"", None, u32::MAX).unwrap() {
        batch.put(&ns, key, value).unwrap();
    }
    copy.commit(batch).unwrap();
    copy
}

/// `a`'s revocation is asked for while the Dispatch can't be reached, and these records are
/// kept. Later the revocation is taken, and the version removing `a` backed up but not
/// delivered. Restored in place over the kept records, that version goes first, and the fault
/// `fault` makes from the version listing `a` meets its delivery. Returns whether the alert
/// about `a` is still shown, after checking that the Dispatch still holds the version listing
/// `a`.
async fn restore_an_undelivered_removal(fault: impl FnOnce(&IdentityDoc) -> DispatchFault) -> bool {
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let listing = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    drop(signer);
    let kept = records_copy(&world, &memory);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.run_due().await.unwrap_err();
    drop(signer);
    assert!(world.dispatch.app(&id).departed);
    assert!(world.backup().identity_doc().listed_cert(&id).is_none());
    let mut signer = Signer::open(world.env(kept.clone()), world.keyring())
        .await
        .unwrap();
    let pending = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { app_id, .. } if *app_id == id))
    };
    assert!(pending(&signer));
    world.dispatch.fail_next(fault(&listing));
    signer.restore(confirmed()).await.unwrap_err();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        listing.signed()
    );
    let shown = pending(&signer);
    drop(signer);
    // The records say the same when opened again.
    let signer = Signer::open(world.env(kept), world.keyring())
        .await
        .unwrap();
    assert_eq!(pending(&signer), shown, "{:?}", signer.alerts());
    shown
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_alert_while_its_removal_is_delivered_first() {
    // The delivery fails before reaching the Dispatch: the removal isn't taken, so the alert
    // about `a` stays (Dispatch spec 12.2).
    assert!(
        restore_an_undelivered_removal(|_| DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        })
        .await
    );
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_alert_when_its_removal_is_refused() {
    // The Dispatch refuses the removal for good: it still serves `a`, so the alert stays
    // (Dispatch spec 12.2).
    assert!(
        restore_an_undelivered_removal(|_| DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        })
        .await
    );
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_alert_when_the_dispatch_copy_is_unreadable() {
    // The Dispatch answers `stale_identity` with a copy that doesn't verify: nothing shows
    // that it took the removal, so the alert stays (Dispatch spec 12.2; Dispatch wire 7.4.2).
    assert!(
        restore_an_undelivered_removal(|_| DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::StaleIdentity,
            current: serde_json::json!({ "identity": {} }),
        })
        .await
    );
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_alert_when_its_removal_is_too_large() {
    // `413 too_large` refuses the removal for good, as `400` does: the alert stays (Dispatch
    // spec 12.2; Dispatch wire 7.1).
    assert!(
        restore_an_undelivered_removal(|_| DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::TooLarge,
            current: serde_json::Value::Null,
        })
        .await
    );
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_alert_when_its_removal_meets_a_rollback() {
    // `stale_identity` with the version listing `a`, below the restored mark, is a rollback:
    // the alarm ends the delivery, and the alert stays (Dispatch spec 4.3, 12.2).
    assert!(
        restore_an_undelivered_removal(|listing| DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::StaleIdentity,
            current: serde_json::json!({ "identity": listing.signed() }),
        })
        .await
    );
}

/// `a`'s revocation is asked for while the Dispatch can't be reached, and these records are
/// kept. Later the version removing `a` is delivered and backed up. Returns the kept records,
/// the records that delivered the removal, and `a`'s App ID; opened, the kept records still
/// show the alert.
async fn kept_over_a_delivered_removal(
    world: &World,
) -> (Arc<MemoryStore>, Arc<MemoryStore>, [u8; 16]) {
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    drop(signer);
    let kept = records_copy(world, &memory);
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    drop(signer);
    let removal = world.dispatch.identity_doc().unwrap();
    assert!(removal.listed_cert(&id).is_none());
    assert_eq!(world.backup().identity_doc().signed(), removal.signed());
    let signer = Signer::open(world.env(kept.clone()), world.keyring())
        .await
        .unwrap();
    assert!(revocation_alert(&signer, &id));
    (kept, memory, id)
}

/// Whether `signer` holds an alert that `id`'s revocation is pending or unconfirmed.
fn revocation_alert(signer: &Signer, id: &[u8; 16]) -> bool {
    signer.alerts().iter().any(|a| {
        matches!(a, Alert::RevocationPending { app_id, .. }
            | Alert::RevocationUnconfirmed { app_id } if app_id == id)
    })
}

/// `signer` shows `id` removed and no alert about its revocation, and so do its records
/// `store` when opened again.
async fn assert_removed_without_an_alert(
    world: &World,
    signer: Signer,
    store: &Arc<MemoryStore>,
    id: &[u8; 16],
) {
    let check = |signer: &Signer| {
        let apps = signer.apps().unwrap();
        let app = apps.iter().find(|app| app.app_id == *id).unwrap();
        assert_eq!(app.standing, AppStanding::Removed);
        assert!(!revocation_alert(signer, id), "{:?}", signer.alerts());
    };
    check(&signer);
    drop(signer);
    let signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    check(&signer);
}

#[tokio::test]
async fn test_restore_settles_a_revocation_alert_the_dispatch_completed() {
    // As above, but the version removing `a` was delivered before the kept records are
    // restored: the Dispatch's verified copy carries the removal, so the revocation is done,
    // and its alert goes and stays gone (Dispatch spec 12.2).
    let world = World::new();
    let (kept, _, id) = kept_over_a_delivered_removal(&world).await;
    let mut signer = Signer::open(world.env(kept.clone()), world.keyring())
        .await
        .unwrap();
    signer.restore(confirmed()).await.unwrap();
    assert!(!revocation_alert(&signer, &id), "{:?}", signer.alerts());
    signer.run_due().await.unwrap();
    assert!(!revocation_alert(&signer, &id), "{:?}", signer.alerts());
    drop(signer);
    let signer = Signer::open(world.env(kept), world.keyring())
        .await
        .unwrap();
    assert!(!revocation_alert(&signer, &id), "{:?}", signer.alerts());
}

#[tokio::test]
async fn test_restore_settles_a_revocation_alert_when_its_own_version_isnt_delivered() {
    // The same, but the restore's own version can't reach the Dispatch: the copy the restore
    // verified already carries the removal, so the alert goes with the restored records, not
    // with a later delivery (Dispatch spec 12.2).
    let world = World::new();
    let (kept, _, id) = kept_over_a_delivered_removal(&world).await;
    let removal = world.dispatch.identity_doc().unwrap();
    let mut signer = Signer::open(world.env(kept.clone()), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.restore(confirmed()).await.unwrap_err();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        removal.signed()
    );
    assert_removed_without_an_alert(&world, signer, &kept, &id).await;
}

#[tokio::test]
async fn test_restore_with_the_key_alone_settles_a_revocation_alert_the_dispatch_completed() {
    // The backup is gone, and the kept records are recovered in place with the key alone at
    // the same service. The copy the recovery builds on, the Dispatch's, carries the removal:
    // the alert goes with the recovered records, though the recovery's version can't reach
    // the Dispatch (Dispatch spec 12.2, 12.8).
    let world = World::new();
    let (kept, _, id) = kept_over_a_delivered_removal(&world).await;
    let removal = world.dispatch.identity_doc().unwrap();
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    let mut signer = Signer::open(world.env(kept.clone()), world.keyring())
        .await
        .unwrap();
    let shown = signer.survey_key_recovery().await.unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
        .await
        .unwrap_err();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        removal.signed()
    );
    assert_removed_without_an_alert(&world, signer, &kept, &id).await;
}

#[tokio::test]
async fn test_restore_settles_a_revocation_alert_when_the_dispatch_holds_the_backups_predecessor() {
    // After the removal, a change of settings is backed up but not delivered: the backup is
    // one version ahead, and the Dispatch holds the removal it builds on. Neither lists `a`,
    // so the revocation is done, though the backup's version can't reach the Dispatch
    // (Dispatch spec 12.2; Dispatch wire 3.13).
    let world = World::new();
    let (kept, memory, id) = kept_over_a_delivered_removal(&world).await;
    let removal = world.dispatch.identity_doc().unwrap();
    let mut other = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    other.set_record_max_age(Some(60)).await.unwrap_err();
    drop(other);
    assert_eq!(world.backup().prev(), Some(removal.hash()));
    let mut signer = Signer::open(world.env(kept.clone()), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.restore(confirmed()).await.unwrap_err();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        removal.signed()
    );
    assert_removed_without_an_alert(&world, signer, &kept, &id).await;
}

#[tokio::test]
async fn test_restore_settles_a_revocation_alert_another_install_completed_at_a_later_generation() {
    // `a`'s revocation is pending in the kept records. Another install signs the next
    // generation without `a`, and the Dispatch, the Homeserver and the backup hold it. The
    // kept records restore from it, and their own version can't reach the Dispatch: the
    // Dispatch's verified copy removes `a`, so the alert goes (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(revocation_alert(&signer, &id));
    let listing = signer.identity_doc().unwrap().unwrap();
    assert!(listing.listed_cert(&id).is_some());
    drop(signer);
    let mut body = listing.body().clone();
    body.version += 1;
    body.recovery_from = Some(body.generation);
    body.generation += 1;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(RemovedApp {
        app_id: id,
        distrust_from: START_MS,
    });
    let theirs = IdentityDoc::sign(&world.key, body).unwrap();
    let held = world.backup();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        theirs.clone(),
        held.account_created(),
        &[],
        held.certs(),
        Limits::default(),
        &[],
        None,
    )
    .unwrap();
    let backup = serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap();
    everywhere(&world, &theirs, backup);
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.restore(confirmed()).await.unwrap_err();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        theirs.signed()
    );
    assert_removed_without_an_alert(&world, signer, &memory, &id).await;
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_alert_when_the_dispatch_shows_no_copy() {
    // `stale_identity` with no copy under a mark is a rollback too: the alert stays (Dispatch
    // spec 4.3, 12.2).
    assert!(
        restore_an_undelivered_removal(|_| DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::StaleIdentity,
            current: serde_json::Value::Null,
        })
        .await
    );
}

// A removal only a verified copy shows (Dispatch spec 12.2, 12.8).

/// An install with `a` and `b` listed revoked `a`. Another install then signed a newer
/// version listing `a` again, at a service that no longer shows the revocation unless
/// `shown`, as one set back to an earlier copy of its database; the Homeserver holds that
/// version's backup and published copy. Returns the install, `a`, `b`, `a`'s removal and
/// the version that removed it.
async fn relisted(world: &World, shown: bool) -> (Signer, App, App, RemovedApp, IdentityDoc) {
    relisted_with(world, shown, false).await
}

/// [`relisted`], where, if `stuck`, the Homeserver failed to delete `a`'s record when it was
/// removed, so the install still holds that revocation, taken, with no alert.
async fn relisted_with(
    world: &World,
    shown: bool,
    stuck: bool,
) -> (Signer, App, App, RemovedApp, IdentityDoc) {
    let (signer, a, b, removal, removing, _) = relisted_on(world, shown, stuck).await;
    (signer, a, b, removal, removing)
}

/// [`relisted_with`], with the install's store.
async fn relisted_on(
    world: &World,
    shown: bool,
    stuck: bool,
) -> (Signer, App, App, RemovedApp, IdentityDoc, Arc<MemoryStore>) {
    let (mut signer, store) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let listing = signer.identity_doc().unwrap().unwrap();
    if stuck {
        *world.homeserver.failing_path.lock().unwrap() = Some(app_record_path(&id));
    }
    let removing = signer.revoke(id, None, confirmed()).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    if stuck {
        assert!(!signer.alerts().iter().any(|alert| matches!(
            alert,
            Alert::RevocationPending { app_id, .. } if *app_id == id
        )));
    }
    let removal = *removing
        .body()
        .removed
        .iter()
        .find(|r| r.app_id == id)
        .unwrap();
    let mut body = listing.body().clone();
    body.version = removing.version() + 1;
    body.data_epoch = removing.data_epoch();
    body.signer = [7; 16];
    let again = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&again).unwrap();
    if !shown {
        world.dispatch.forget_removal(id);
    }
    // A removal signed from now on would distrust `a` later.
    world.clock.advance_ms(60_000);
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(world, &again, &[], &[&a, &b], &[]),
    );
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(again.signed()).unwrap());
    (signer, a, b, removal, removing, store)
}

/// Once its removals are done, `signer`'s newest version removes `a` as `removal` did,
/// distrusted from the same time, and still lists `b`; the service no longer serves `a`.
async fn removed_again(world: &World, signer: &mut Signer, removal: RemovedApp, b: &App) {
    signer.complete_removals().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&removal.app_id).is_none());
    assert_eq!(
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == removal.app_id),
        Some(&removal)
    );
    assert!(doc.listed_cert(&b.keys.app_id_bytes()).is_some());
    assert!(world.dispatch.app(&removal.app_id).departed);
}

#[tokio::test]
async fn test_restore_in_place_keeps_an_app_it_revoked() {
    // In place, the install's own records revoked `a` for good: the backup listing it again
    // is restored, and the revocation with it, whether the service still shows it or not.
    for shown in [true, false] {
        let world = World::new();
        let (mut signer, _, b, removal, _) = relisted(&world, shown).await;
        signer.restore(confirmed()).await.unwrap();
        assert!(
            signer.alerts().contains(&Alert::RevocationPending {
                app_id: removal.app_id,
                at_dispatch: false,
            }),
            "shown: {shown}"
        );
        removed_again(&world, &mut signer, removal, &b).await;
    }
}

#[tokio::test]
async fn test_restore_new_keeps_an_app_only_the_published_copy_removes() {
    // On a store of its own, only the published copy, the version that removed `a`, records
    // the revocation, and the service no longer shows it: the revocation is kept.
    let world = World::new();
    let (signer, _, b, removal, removing) = relisted(&world, false).await;
    drop(signer);
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(removing.signed()).unwrap(),
    );
    let mut signer = restored(&world).await.unwrap();
    removed_again(&world, &mut signer, removal, &b).await;
}

#[tokio::test]
async fn test_restore_keeps_the_earliest_distrust_time() {
    // `a` was revoked from a picked time. A newer version, signed by another install, removes
    // it from a later one, and its backup is restored: the version signed takes the earlier
    // time, whether only the published copy holds it (a store of its own) or only the
    // install's own records (in place).
    for in_place in [false, true] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, b) = two_joined(&world, &mut signer).await;
        let id = a.keys.app_id_bytes();
        let picked = START_MS - 3_600_000;
        let removing = signer.revoke(id, Some(picked), confirmed()).await.unwrap();
        let earlier = *removing
            .body()
            .removed
            .iter()
            .find(|r| r.app_id == id)
            .unwrap();
        assert_eq!(earlier.distrust_from, picked);
        let mut body = removing.body().clone();
        body.version += 1;
        body.signer = [7; 16];
        for removed in &mut body.removed {
            removed.distrust_from += 3_600_000;
        }
        let later = IdentityDoc::sign(&world.key, body).unwrap();
        world.dispatch.deliver_identity(&later).unwrap();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_of(&world, &later, &[], &[&b], &[]),
        );
        let published = if in_place { &later } else { &removing };
        world.homeserver.set(
            IDENTITY_PATH,
            serde_json::to_vec(published.signed()).unwrap(),
        );
        let restored = if in_place {
            signer.restore(confirmed()).await.unwrap();
            signer
        } else {
            drop(signer);
            restored(&world).await.unwrap()
        };
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.version() > later.version(), "in place: {in_place}");
        assert_eq!(
            doc.body().removed.iter().find(|r| r.app_id == id),
            Some(&earlier),
            "in place: {in_place}"
        );
    }
}

#[tokio::test]
async fn test_restore_lists_an_app_no_verified_copy_removes() {
    // The Homeserver's `identity.json` removes `b`, but another key signed it: it is no copy
    // of this identity, so it removes nothing, and `b` stays listed.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (_, b) = two_joined(&world, &mut old).await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let id = b.keys.app_id_bytes();
    let mut body = doc.body().clone();
    body.version += 1;
    body.apps.retain(|listed| listed.app_id != id);
    body.removed.push(RemovedApp {
        app_id: id,
        distrust_from: START_MS,
    });
    let other = IdentityKey::from_secret([0x42; 32]);
    body.identity = other.public();
    let forged = IdentityDoc::sign(&other, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(forged.signed()).unwrap());
    let mut signer = restored(&world).await.unwrap();
    signer.complete_removals().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_some());
    assert!(!world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_restore_takes_no_removal_from_the_dispatch_for_apps_no_copy_lists() {
    // The Dispatch shows many App IDs revoked or departed that no copy lists or removes. The
    // restore takes the service's word only for apps the backup's version lists, as before:
    // nothing new is revoked, the listed apps stay, and the restore isn't refused.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    drop(old);
    let unknown: Vec<[u8; 16]> = (0..200u8).map(|i| [i; 16]).collect();
    for (i, id) in unknown.iter().enumerate() {
        if i % 2 == 0 {
            world.dispatch.revoke(*id).unwrap();
        } else {
            world.dispatch.leave(*id).unwrap();
        }
    }
    let mut signer = restored(&world).await.unwrap();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RevocationPending { .. }))
    );
    signer.complete_removals().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&a.keys.app_id_bytes()).is_some());
    assert!(doc.listed_cert(&b.keys.app_id_bytes()).is_some());
    assert!(doc.body().removed.is_empty());
    let kept = world.backup();
    assert_eq!(kept.identity_doc().hash(), doc.hash());
    assert!(!unknown.iter().any(|id| kept.revoked_apps().contains(id)));
}

/// A backup of `doc`, written as a signer would, that follows the copy whose hash is `prev`,
/// with `apps` its listed apps.
fn backup_after(world: &World, doc: &IdentityDoc, prev: [u8; 32], apps: &[&App]) -> Vec<u8> {
    let certs: Vec<_> = apps
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        world.backup().account_created(),
        &[],
        &certs,
        Limits::default(),
        &[],
        Some(prev),
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

#[tokio::test]
async fn test_restore_new_keeps_a_removal_the_backup_no_longer_carries() {
    // An older copy the identity key signed, the Homeserver's, removes `a`. The backup's
    // newer version, signed by another install, carries `a` neither listed nor removed. The
    // restore keeps `a`'s App ID for good all the same: it is never approved again.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    let removing = old.revoke(id, None, confirmed()).await.unwrap();
    drop(old);
    let mut body = removing.body().clone();
    body.version += 1;
    body.signer = [7; 16];
    body.removed.retain(|removed| removed.app_id != id);
    let purged = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&purged).unwrap();
    world.dispatch.forget_removal(id);
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(&world, &purged, &[], &[&b], &[]),
    );
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(removing.signed()).unwrap(),
    );
    let signer = restored(&world).await.unwrap();
    assert!(matches!(
        signer.review(&a.request, &a.auth),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }))
    ));
    assert!(!signer.alerts().iter().any(|alert| matches!(
        alert,
        Alert::RevocationPending { app_id, .. } if *app_id == id
    )));
    // The backup the restore wrote keeps it too.
    assert!(world.backup().revoked_apps().contains(&id));
}

#[tokio::test]
async fn test_restore_new_keeps_an_earlier_time_from_the_services_copy() {
    // The service holds the version that removes `a` from T1, and the backup holds the
    // version after it, which removes `a` from T2, later. The Homeserver has no copy. The
    // service's copy is a copy the identity key signed: the version signed next removes `a`
    // from T1.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    let t1 = START_MS - 3_600_000;
    let removing = old.revoke(id, Some(t1), confirmed()).await.unwrap();
    drop(old);
    let mut body = removing.body().clone();
    body.version += 1;
    body.signer = [7; 16];
    for removed in &mut body.removed {
        removed.distrust_from += 1_800_000;
    }
    let next = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_after(&world, &next, removing.hash(), &[&b]),
    );
    drop(world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH));
    let signer = restored(&world).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.version() > next.version());
    assert_eq!(
        doc.body().removed.iter().find(|r| r.app_id == id),
        Some(&RemovedApp {
            app_id: id,
            distrust_from: t1
        })
    );
}

#[tokio::test]
async fn test_restore_in_place_keeps_an_earlier_time_its_records_hold() {
    // `a` is removed from T2, and the install's records hold an earlier time picked, T1,
    // that no version carries yet. No copy shows T1. An in-place restore keeps it: the
    // version signed next removes `a` from T1.
    let world = World::new();
    use pubky_dispatch_client::store::StateStore;
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    signer.revoke(id, None, confirmed()).await.unwrap();
    let removed = signer.identity_doc().unwrap().unwrap();
    let t2 = removed.body().removed[0].distrust_from;
    let t1 = t2 - 3_600_000;
    drop(signer);
    let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
    let mut state: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    state["earlier_distrust"] = serde_json::to_value([RemovedApp {
        app_id: id,
        distrust_from: t1,
    }])
    .unwrap();
    let mut batch = pubky_dispatch_client::store::WriteBatch::new();
    batch
        .put(&ns, b"state".to_vec(), serde_json::to_vec(&state).unwrap())
        .unwrap();
    store.commit(batch).unwrap();
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer.restore(confirmed()).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.version() > removed.version());
    assert_eq!(
        doc.body().removed.iter().find(|r| r.app_id == id),
        Some(&RemovedApp {
            app_id: id,
            distrust_from: t1
        })
    );
}

#[tokio::test]
async fn test_restore_in_place_revokes_again_an_app_whose_record_deletion_is_owed() {
    // The install removed `a`, but the Homeserver failed to delete its record, so the
    // revocation stays in its records, taken, with no alert. A newer backup lists `a` again
    // at a service that forgot the removal and serves it. The in-place restore raises the
    // pending revocation again, and the next removal takes `a` out.
    let world = World::new();
    let (mut signer, _, b, removal, _) = relisted_with(&world, false, true).await;
    signer.restore(confirmed()).await.unwrap();
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: removal.app_id,
        at_dispatch: false,
    }));
    removed_again(&world, &mut signer, removal, &b).await;
}

/// A restore on a new store, stopped right after its commit: the Homeserver's older copy,
/// the version removing `a` from T1, is the one source of T1, and the backup holds the
/// version after it, which removes `a` from T2, later. Once stopped, the service takes the
/// backup's version and the Homeserver's copy is gone: only the records still hold T1.
/// Returns the store, `a`'s App ID and T1.
async fn interrupted_restore(world: &World) -> (Arc<MemoryStore>, [u8; 16], u64) {
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut old).await;
    let id = a.keys.app_id_bytes();
    let t1 = START_MS - 3_600_000;
    let removing = old.revoke(id, Some(t1), confirmed()).await.unwrap();
    drop(old);
    let mut body = removing.body().clone();
    body.version += 1;
    body.signer = [7; 16];
    for removed in &mut body.removed {
        removed.distrust_from += 1_800_000;
    }
    let next = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_after(world, &next, removing.hash(), &[&b]),
    );
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(removing.signed()).unwrap(),
    );
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
    Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
        .await
        .unwrap_err();
    world.dispatch.deliver_identity(&next).unwrap();
    drop(world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH));
    (memory, id, t1)
}

#[tokio::test]
async fn test_restore_stopped_after_its_commit_keeps_the_earlier_time_when_repeated() {
    // Resumed and restored again in place, with the service's copy and the backup both at
    // T2, the records' T1 is taken: the version signed next removes `a` from T1.
    let world = World::new();
    let (memory, id, t1) = interrupted_restore(&world).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    // The delivery the restore committed goes first; the service has its version already.
    signer.resume().await.unwrap();
    let before = signer.identity_doc().unwrap().unwrap().version();
    signer.restore(confirmed()).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.version() > before);
    assert_eq!(
        doc.body().removed.iter().find(|r| r.app_id == id),
        Some(&RemovedApp {
            app_id: id,
            distrust_from: t1
        })
    );
}

#[tokio::test]
async fn test_restore_stopped_after_its_commit_keeps_the_earlier_time_over_unusable_records() {
    // The stopped restore's flow no longer reads and the backup is gone: the recovery with
    // the key alone starts from the records that still read, T1 included, and the version it
    // signs removes `a` from T1.
    use pubky_dispatch_client::store::{StateStore, WriteBatch};
    use pubky_dispatch_signer::RecordsDiscarded;
    let world = World::new();
    let (memory, id, t1) = interrupted_restore(&world).await;
    let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
    let mut batch = WriteBatch::new();
    batch.put(&ns, b"flow".to_vec(), b"{".to_vec()).unwrap();
    memory.commit(batch).unwrap();
    drop(
        world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH),
    );
    let shown = Signer::survey_key_recovery_new(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    let signer = Signer::restore_over_unusable(
        world.env(memory),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed()
            .and_key_recovery(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[])),
    )
    .await
    .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        doc.body().removed.iter().find(|r| r.app_id == id),
        Some(&RemovedApp {
            app_id: id,
            distrust_from: t1
        })
    );
}

#[tokio::test]
async fn test_restore_mid_recovery_after_a_key_change_keeps_a_removal_the_services_copy_holds() {
    // The backup holds a provider loss declared in place, whose version names the service's
    // new key; the service still answers under the key it served the lost generation with.
    // Its copy of that generation removes `a`, and the Homeserver's older copy still lists
    // it, as does the recovery's version. The service's copy, which the identity key signed,
    // is read under the earlier key and counts: `a` is kept revoked, and its removal is
    // pending again.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let lost = signer.identity_doc().unwrap().unwrap();
    let removing = signer.revoke(id, None, confirmed()).await.unwrap();
    drop(signer);
    // Only the service's copy shows the removal: its app list no longer does.
    world.dispatch.forget_removal(id);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(lost.signed()).unwrap());
    let new_key = pubky_dispatch_client::testing::ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
    )
    .service_key();
    let mut body = lost.body().clone();
    body.version = removing.version() + 1;
    body.generation = removing.generation() + 1;
    body.recovery_from = Some(removing.generation());
    body.inbox.service_key = new_key;
    body.signer = [7; 16];
    let recovering = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(&world, &recovering, &[], &[&a, &b], &[]),
    );
    let signer = restored(&world).await.unwrap();
    assert!(matches!(
        signer.review(&a.request, &a.auth),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }))
    ));
    assert!(signer.alerts().iter().any(|alert| matches!(
        alert,
        Alert::RevocationPending { app_id, .. } if *app_id == id
    )));
}

#[tokio::test]
async fn test_restore_in_place_owes_a_removal_again_until_the_service_takes_it() {
    // As in the owed record deletion case, `a`'s removal is taken again in place: the
    // service serves `a`, so nothing kept says it revoked `a`, its records' alert showing it
    // pending at the service included. The revocation sent again fails once: `a` stays
    // listed and pending, not at the service. Once it succeeds, `a` is removed from the time
    // the service first answered.
    use pubky_dispatch_client::store::{StateStore, WriteBatch};
    for stale_alert in [false, true] {
        let world = World::new();
        let (signer, _, b, removal, _, store) = relisted_on(&world, false, true).await;
        let id = removal.app_id;
        drop(signer);
        if stale_alert {
            let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
            let mut state: serde_json::Value =
                serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
            let number = state["next_alert_number"].as_u64().unwrap();
            state["alerts"].as_array_mut().unwrap().push(
                serde_json::to_value(Alert::RevocationPending {
                    app_id: id,
                    at_dispatch: true,
                })
                .unwrap(),
            );
            state["alert_numbers"]
                .as_array_mut()
                .unwrap()
                .push(number.into());
            state["next_alert_number"] = (number + 1).into();
            let mut batch = WriteBatch::new();
            batch
                .put(&ns, b"state".to_vec(), serde_json::to_vec(&state).unwrap())
                .unwrap();
            store.commit(batch).unwrap();
        }
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        signer.restore(confirmed()).await.unwrap();
        let pending = |signer: &Signer, at_dispatch: bool| {
            signer.alerts().contains(&Alert::RevocationPending {
                app_id: id,
                at_dispatch,
            })
        };
        assert!(pending(&signer, false), "stale alert: {stale_alert}");
        assert!(!pending(&signer, true), "stale alert: {stale_alert}");
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        let _ = signer.complete_removals().await;
        let doc = signer.identity_doc().unwrap().unwrap();
        assert!(doc.listed_cert(&id).is_some(), "stale alert: {stale_alert}");
        assert!(pending(&signer, false), "stale alert: {stale_alert}");
        assert!(!world.dispatch.app(&id).departed);
        removed_again(&world, &mut signer, removal, &b).await;
    }
}

#[tokio::test]
async fn test_restore_stopped_after_its_commit_keeps_a_removal_found_on_resume() {
    // A restore on a new store stops right after its commit, before it signs the version
    // naming this install. The Homeserver then shows an older copy, another install's,
    // removing `a`. Resumed, the install keeps that removal before it signs: `a` is pending
    // again, kept in the backup it writes, and removed from the time that copy shows.
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
    Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
        .await
        .unwrap_err();
    let at = START_MS - 3_600_000;
    let mut body = doc.body().clone();
    body.version -= 1;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(RemovedApp {
        app_id: id,
        distrust_from: at,
    });
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert!(signer.identity_doc().unwrap().unwrap().version() > doc.version());
    assert!(world.backup().revoked_apps().contains(&id));
    let removal = RemovedApp {
        app_id: id,
        distrust_from: at,
    };
    removed_again(&world, &mut signer, removal, &b).await;
    assert!(world.backup().revoked_apps().contains(&id));
}

/// A version before `doc`, signed by another install, that removes `id` from `at`.
fn older_removal_of(world: &World, doc: &IdentityDoc, id: [u8; 16], at: u64) -> IdentityDoc {
    let mut body = doc.body().clone();
    body.version -= 1;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(RemovedApp {
        app_id: id,
        distrust_from: at,
    });
    IdentityDoc::sign(&world.key, body).unwrap()
}

/// A restore on a new store from a backup listing `a` and `b`, stopped right after its
/// commit, before it signs the version naming this install. With `revoked_at_service`, the
/// service shows `a` revoked though no verified copy does: the restore keeps its App ID, a
/// tombstone, and nothing else. Returns the store, the apps and the backup's version.
async fn restore_stopped_before_its_own_version(
    world: &World,
    revoked_at_service: bool,
) -> (Arc<MemoryStore>, App, App, IdentityDoc) {
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut old).await;
    let doc = old.identity_doc().unwrap().unwrap();
    if revoked_at_service {
        // The revocation reaches the service; the backup of the version removing `a` is
        // never written, so that version never goes out.
        *world.homeserver.failing_puts.lock().unwrap() = true;
        old.revoke(a.keys.app_id_bytes(), None, confirmed())
            .await
            .unwrap_err();
        *world.homeserver.failing_puts.lock().unwrap() = false;
        assert!(
            world
                .dispatch
                .app(&a.keys.app_id_bytes())
                .revoked_at
                .is_some()
        );
        assert_eq!(world.backup().identity_doc().hash(), doc.hash());
    }
    drop(old);
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
    Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
        .await
        .unwrap_err();
    (memory, a, b, doc)
}

#[tokio::test]
async fn test_restore_resumed_revokes_a_tombstoned_app_a_signed_copy_removes() {
    // The stopped restore kept `a` only as a tombstone, from the service's word. The service
    // then forgets the revocation, and the Homeserver shows an older copy, another install's,
    // removing `a` from T1. Resumed, the install queues `a`'s revocation from T1 though its
    // App ID was a tombstone already: `a` is removed from T1.
    let world = World::new();
    let (memory, a, b, doc) = restore_stopped_before_its_own_version(&world, true).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.forget_removal(id);
    let at = START_MS - 3_600_000;
    let older = older_removal_of(&world, &doc, id, at);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let removal = RemovedApp {
        app_id: id,
        distrust_from: at,
    };
    removed_again(&world, &mut signer, removal, &b).await;
}

#[tokio::test]
async fn test_restore_resumed_keeps_a_revocation_only_the_backup_holds() {
    // The stopped restore took a backup listing `a`. The backup at the same version is then
    // written again, with `a` revoked from T1, as the earlier signer writes it after a
    // revocation. Resumed, the install keeps that revocation before it signs and writes its
    // own backup over it: `a` is removed from T1.
    let world = World::new();
    let (memory, b, removal) = stopped_with_a_revocation_in_the_backup(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert!(world.backup().revoked_apps().contains(&removal.app_id));
    removed_again(&world, &mut signer, removal, &b).await;
}

/// The stopped restore of [`restore_stopped_before_its_own_version`], `revoked_at_service`
/// as there, with the backup at its version written again with `a` revoked from T1, as the
/// earlier signer writes it after a revocation. Returns the store, `b`, and `a`'s removal.
async fn stopped_with_a_revocation_in_the_backup(
    world: &World,
    revoked_at_service: bool,
) -> (Arc<MemoryStore>, App, RemovedApp) {
    let (memory, a, b, doc) =
        restore_stopped_before_its_own_version(world, revoked_at_service).await;
    let removal = RemovedApp {
        app_id: a.keys.app_id_bytes(),
        distrust_from: START_MS - 3_600_000,
    };
    let certs: Vec<_> = [&a, &b]
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc,
        world.backup().account_created(),
        &[removal.app_id],
        &certs,
        Limits::default(),
        &[],
        world.backup().prev(),
    )
    .unwrap()
    .with_pending_distrust(std::slice::from_ref(&removal));
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap(),
    );
    (memory, b, removal)
}

/// What a restored install that still owes the version naming it leaves as it found, until
/// it signs that version: the signer backup, the published copy, the Dispatch's copy and its
/// own newest version.
#[derive(Debug, PartialEq)]
struct BeforeOwnVersion {
    backup: Option<Vec<u8>>,
    published: Option<Vec<u8>>,
    held: Option<[u8; 32]>,
    newest: Option<[u8; 32]>,
    status: SignerStatus,
}

fn before_own_version(world: &World, signer: &Signer) -> BeforeOwnVersion {
    BeforeOwnVersion {
        backup: world.homeserver.file(SIGNER_BACKUP_PATH),
        published: world.homeserver.file(IDENTITY_PATH),
        held: world.dispatch.identity_doc().map(|doc| doc.hash()),
        newest: signer.identity_doc().unwrap().map(|doc| doc.hash()),
        status: signer.status(),
    }
}

/// `signer` resumed: it signs the version naming it, which the Dispatch takes, and removes
/// `removal`'s app as the backup it was restored from asks.
async fn signs_its_own_version(world: &World, signer: &mut Signer, removal: RemovedApp, b: &App) {
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), own.hash());
    removed_again(world, signer, removal, b).await;
}

#[tokio::test]
async fn test_restore_stopped_signs_no_setting_before_its_own_version() {
    // A settings change before the stopped restore is resumed is refused as a flow in
    // progress: nothing is signed, and the backup at the restored version, which revokes `a`,
    // is not written over. Resumed, the install signs its own version and removes `a`
    // (Dispatch spec 12.8, wire 3.13).
    let world = World::new();
    let (memory, b, removal) = stopped_with_a_revocation_in_the_backup(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let before = before_own_version(&world, &signer);
    assert_eq!(
        signer
            .set_record_max_age(Some(3_600))
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    assert_eq!(before_own_version(&world, &signer), before);
    signs_its_own_version(&world, &mut signer, removal, &b).await;
}

#[tokio::test]
async fn test_restore_stopped_completes_no_removal_before_its_own_version() {
    // The Dispatch took `a`'s revocation, and the backup at the restored version revokes it
    // too. Completing the removals before the stopped restore is resumed signs no removing
    // version and writes no backup over that one. Resumed, the install signs its own version
    // and removes `a` (Dispatch spec 12.2, 12.8, wire 3.13).
    let world = World::new();
    let (memory, b, removal) = stopped_with_a_revocation_in_the_backup(&world, true).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let before = before_own_version(&world, &signer);
    assert_eq!(
        signer.complete_removals().await,
        Err(Refusal::FlowInProgress.into())
    );
    assert_eq!(before_own_version(&world, &signer), before);
    signs_its_own_version(&world, &mut signer, removal, &b).await;
}

#[tokio::test]
async fn test_restore_stopped_closes_no_account_before_its_own_version() {
    // Closing the account before the stopped restore is resumed is refused as a flow in
    // progress: `identity.json` stays published and the account stays, as do the backup and
    // the records. Resumed, the install signs its own version and removes `a` (Dispatch spec
    // 12.7, 12.8, wire 3.13).
    let world = World::new();
    let (memory, b, removal) = stopped_with_a_revocation_in_the_backup(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let before = before_own_version(&world, &signer);
    assert_eq!(
        signer.close_account(confirmed()).await,
        Err(Refusal::FlowInProgress.into())
    );
    assert_eq!(before_own_version(&world, &signer), before);
    signs_its_own_version(&world, &mut signer, removal, &b).await;
}

#[tokio::test]
async fn test_restore_stopped_runs_nothing_due_after_its_own_version_failed() {
    // The stopped restore owes a removal the Dispatch took. A run whose resume fails at the
    // backup read before the install's own version goes no further: no removing version is
    // signed and no backup written. Resumed, the install signs its own version (Dispatch spec
    // 12.2, 12.8, wire 3.13).
    let world = World::new();
    let (memory, a, _, _) = restore_stopped_before_its_own_version(&world, true).await;
    let id = a.keys.app_id_bytes();
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let before = before_own_version(&world, &signer);
    *world.homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || *homeserver.failing_read_path.lock().unwrap() = None),
    ));
    assert!(matches!(
        signer.run_due().await,
        Err(SignerError::Homeserver(_))
    ));
    assert_eq!(before_own_version(&world, &signer), before);
    signer.resume().await.unwrap();
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), own.hash());
    signer.complete_removals().await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_restore_resumed_keeps_a_removal_when_the_backup_read_fails() {
    // The stopped restore resumes with an older signed copy on the Homeserver removing `a`
    // from T1, and the backup read fails: the removal is kept as soon as that copy is judged.
    // The Homeserver then shows the original listing again; reopened and resumed, the
    // install still removes `a` from T1.
    let world = World::new();
    let (memory, a, b, doc) = restore_stopped_before_its_own_version(&world, false).await;
    let id = a.keys.app_id_bytes();
    let at = START_MS - 3_600_000;
    let older = older_removal_of(&world, &doc, id, at);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    *world.homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap_err();
    drop(signer);
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(doc.signed()).unwrap());
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert!(world.backup().revoked_apps().contains(&id));
    let removal = RemovedApp {
        app_id: id,
        distrust_from: at,
    };
    removed_again(&world, &mut signer, removal, &b).await;
}

#[tokio::test]
async fn test_restore_stopped_keeps_a_removal_read_while_an_alarm_holds_signing() {
    // A restore stops after its first commit, and an alarm is raised before the install
    // signs its own version. While the alarm holds signing back, the publication reads an
    // older signed copy on the Homeserver removing `a`, which is then replaced by the
    // original listing again. Once the alarm is cleared, the removal read during the pause
    // still holds: `a` is removed at the Dispatch, and the backup revokes it (Dispatch spec
    // 12.8).
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    drop(old);
    let id = a.keys.app_id_bytes();
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
    Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
        .await
        .unwrap_err();
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let restored = signer.identity_doc().unwrap().unwrap();
    assert_ne!(restored.body().signer, signer.install_id());
    let listing = world.homeserver.file(IDENTITY_PATH).unwrap();
    let mut body = restored.body().clone();
    body.record_max_age = Some(11);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    signer.resume().await.unwrap_err();
    let alarm = Alert::Equivocation {
        source: pubky_dispatch_signer::Source::Homeserver,
        version: restored.version(),
    };
    assert!(signer.alerts().contains(&alarm), "{:?}", signer.alerts());
    let at = START_MS - 3_600_000;
    let mut body = restored.body().clone();
    body.version -= 1;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(RemovedApp {
        app_id: id,
        distrust_from: at,
    });
    let older = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let _ = signer.resume().await;
    assert_eq!(signer.status(), SignerStatus::Alarm);
    world.homeserver.set(IDENTITY_PATH, listing);
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    signer.resume().await.unwrap();
    signer.complete_removals().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert_eq!(
        held.body().removed.iter().find(|r| r.app_id == id),
        Some(&RemovedApp {
            app_id: id,
            distrust_from: at,
        })
    );
    assert!(held.listed_cert(&b.keys.app_id_bytes()).is_some());
    assert!(
        world
            .backup()
            .identity_doc()
            .body()
            .removed
            .iter()
            .any(|r| r.app_id == id)
    );
}

#[tokio::test]
async fn test_restore_stopped_under_an_alarm_stays_named_with_a_record_deletion_owed() {
    // An older copy the identity key signed, the Homeserver's, removes `a`; the backup's
    // newer version, another install's, carries `a` neither listed nor removed, and `a`'s
    // record is still on the Homeserver. The restore stops after its first commit, owing that
    // record's deletion check, and an alarm is raised before the install signs its own
    // version. Resumed while the alarm is held, it does nothing more: the backup it was
    // restored from doesn't mark it as managed by its source. Once the user clears the
    // alarm, it signs its own version (Dispatch spec 12.8, wire 3.13).
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    let record = app_record_path(&id);
    let removing = old.revoke(id, None, confirmed()).await.unwrap();
    drop(old);
    let mut body = removing.body().clone();
    body.version += 1;
    body.signer = [7; 16];
    body.removed.retain(|removed| removed.app_id != id);
    let purged = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&purged).unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_of(&world, &purged, &[], &[&b], &[]),
    );
    let removing_bytes = serde_json::to_vec(removing.signed()).unwrap();
    world.homeserver.set(IDENTITY_PATH, removing_bytes.clone());
    world.homeserver.set(&record, b"a's record".to_vec());
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
    Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
        .await
        .unwrap_err();
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let mut body = purged.body().clone();
    body.record_max_age = Some(11);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    signer.resume().await.unwrap_err();
    let alarm = Alert::Equivocation {
        source: pubky_dispatch_signer::Source::Homeserver,
        version: purged.version(),
    };
    assert!(signer.alerts().contains(&alarm), "{:?}", signer.alerts());
    world.homeserver.set(IDENTITY_PATH, removing_bytes);
    let _ = signer.resume().await;
    assert_eq!(signer.status(), SignerStatus::Alarm);
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), own.hash());
}

#[tokio::test]
async fn test_restore_stopped_keeps_its_own_version_when_the_answer_is_lost() {
    // The stopped restore resumes from `run_due`, keeps the revocation of `a` the backup at
    // its version gained, and signs its own version, which the Dispatch takes with its
    // answer lost. The revocation tried after the failed resume doesn't take the backup it
    // was restored from for a take-over: the install that won stays named, and the next
    // resume confirms its version and removes `a` (Dispatch spec 12.2, 12.8, wire 3.13).
    let world = World::new();
    let (memory, b, removal) = stopped_with_a_revocation_in_the_backup(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.run_due().await.unwrap_err();
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.body().signer, signer.install_id());
    assert!(
        !matches!(signer.status(), SignerStatus::ManagedBy { .. }),
        "{:?}",
        signer.status()
    );
    signs_its_own_version(&world, &mut signer, removal, &b).await;
    assert_eq!(
        world.dispatch.identity_doc().unwrap().version(),
        held.version() + 1
    );
}

/// An install holding a pending revocation of `a`, which its backup lacks, restored in place
/// from its own backup and stopped after the restore's first commit: with `ahead`, the backup
/// is at a version naming this install that the Dispatch doesn't hold yet, so the restore
/// replays it first. Returns the store, the Dispatch's copy, the two apps and the install.
async fn own_restore_stopped(
    world: &World,
    ahead: bool,
) -> (Arc<MemoryStore>, IdentityDoc, App, App) {
    use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let install = signer.install_id();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let held = world.dispatch.identity_doc().unwrap();
    drop(signer);
    if ahead {
        let mut body = held.body().clone();
        body.version += 1;
        body.signer = install;
        body.record_max_age = Some(77);
        let next = IdentityDoc::sign(&world.key, body).unwrap();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup_after(world, &next, held.hash(), &[&a, &b]),
        );
    }
    assert!(!world.backup().revoked_apps().contains(&id));
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
    let mut stopping = Signer::open(world.env(faulty), world.keyring())
        .await
        .unwrap();
    stopping.restore(confirmed()).await.unwrap_err();
    (memory, held, a, b)
}

#[tokio::test]
async fn test_restore_in_place_of_its_own_backup_signs_its_own_version_after_the_replay() {
    // The install's own backup is at a version the Dispatch doesn't hold yet, and the install
    // holds a pending revocation the backup lacks. The restore in place stops after its first
    // commit. Resumed, the replay of the backup's version, which names this install too,
    // settles nothing: the install signs the next version, and the backup it writes keeps the
    // revocation (Dispatch spec 12.8, wire 3.13).
    let world = World::new();
    let (memory, held, a, _) = own_restore_stopped(&world, true).await;
    let id = a.keys.app_id_bytes();
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let _ = signer.resume().await;
    let _ = signer.resume().await;
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert!(own.version() > held.version() + 1, "{}", own.version());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), own.hash());
    assert_eq!(world.backup().identity_doc().hash(), own.hash());
    assert!(
        world.backup().revoked_apps().contains(&id)
            || own.body().removed.iter().any(|r| r.app_id == id)
    );
}

#[tokio::test]
async fn test_restore_stopped_with_the_dispatch_unconfirmed_resumes_on_its_own() {
    // The install restores its own backup in place and stops after its first commit.
    // Completing the removals reads an answer leaving the Dispatch's copy out, an alarm; the
    // user clears
    // it while the Dispatch read after it fails, so the Dispatch's copy stays unconfirmed with
    // no alarm left. `resume` alone reads the Dispatch at the mark again and signs the version
    // naming this install (Dispatch spec 4.3, wire 3.13).
    let world = World::new();
    let (memory, held, _, _) = own_restore_stopped(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::Value::Null,
    });
    let _ = signer.complete_removals().await;
    let rollback = signer
        .alerts()
        .iter()
        .find(|alert| matches!(alert, Alert::Rollback { .. }))
        .cloned()
        .expect("the copy left out raises an alarm");
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .clear_alert(&occurrence(&signer, &rollback))
        .await
        .unwrap_err();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::Rollback { .. }))
    );
    assert_eq!(
        signer
            .set_record_max_age(Some(60))
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    for _ in 0..3 {
        let _ = signer.resume().await;
    }
    assert_eq!(signer.status(), SignerStatus::Signing);
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert!(own.version() > held.version());
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), own.hash());
}

#[tokio::test]
async fn test_restore_stopped_and_managed_reads_nothing_under_an_alarm() {
    // The install restores its own backup in place, stops after its first commit and holds a
    // Homeserver alarm. Its revocation finds the backup of another install B that took over:
    // it is managed by B. The Homeserver then shows a third install's version, newer than the
    // mark. `resume` reads nothing more: it returns `Ok`, and B stays the install named
    // (Dispatch spec 4.3, wire 3.12).
    let world = World::new();
    let (memory, held, a, b) = own_restore_stopped(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let mut body = held.body().clone();
    body.record_max_age = Some(11);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    signer.resume().await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::Alarm);
    let mut body = held.body().clone();
    body.version += 1;
    body.signer = [9; 16];
    body.apps.retain(|app| app.app_id != a.keys.app_id_bytes());
    let taken = IdentityDoc::sign(&world.key, body).unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_after(&world, &taken, held.hash(), &[&b]),
    );
    let _ = signer.complete_removals().await;
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy { install: [9; 16] }
    );
    let third = world.other_install_version(&held, [8; 16]);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(third.signed()).unwrap());
    assert_eq!(signer.resume().await, Ok(()));
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy { install: [9; 16] }
    );
}

/// The answers that refuse a delivery for good: `400`, `413`, and `409 stale_identity` while
/// the Dispatch holds the version the delivery builds on.
const REFUSED_FOR_GOOD: [ErrorCode; 3] = [
    ErrorCode::BadRequest,
    ErrorCode::TooLarge,
    ErrorCode::StaleIdentity,
];

#[tokio::test]
async fn test_restore_of_its_own_backup_refused_for_good_owes_nothing_more() {
    // The install restores its own backup in place at the Dispatch's version V and stops
    // after its first commit. Resumed, it signs V+1, which the Dispatch refuses for good. V
    // already names this install: nothing more is owed. The next `resume` signs no further
    // version, the backup and the Homeserver hold V, and the routine calls go on (Dispatch
    // spec 4.3, 12.8, wire 3.13).
    for code in REFUSED_FOR_GOOD {
        let world = World::new();
        let (memory, held, _, _) = own_restore_stopped(&world, false).await;
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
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
        let before = world.sent_docs().len();
        signer.resume().await.unwrap_err();
        let sent = world.sent_docs().len();
        assert_eq!(sent, before + 1, "{code:?}");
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
            signer.identity_doc().unwrap().unwrap().hash(),
            held.hash(),
            "{code:?}"
        );
        assert_eq!(
            world.backup().identity_doc().hash(),
            held.hash(),
            "{code:?}"
        );
        assert_eq!(world.published().unwrap().hash(), held.hash(), "{code:?}");
        let next = signer.set_record_max_age(Some(60)).await.unwrap();
        assert_eq!(next.body().signer, signer.install_id(), "{code:?}");
        assert!(next.version() > held.version() + 1, "{code:?}");
        assert_eq!(
            world.dispatch.identity_doc().unwrap().hash(),
            next.hash(),
            "{code:?}"
        );
        assert_eq!(world.published().unwrap().hash(), next.hash(), "{code:?}");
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
async fn test_restore_whose_replay_of_its_own_backup_is_refused_for_good() {
    // The install's own backup is at V+1, which the Dispatch, at V, doesn't hold. The restore
    // in place stops after its first commit. Resumed, the replay of V+1 is refused for good:
    // it is the backup's version, not the install's own next one, so it settles nothing, and
    // the restore stays owed. The next `resume` signs its own version on V+1, which the
    // Dispatch, still at V, refuses as stale: a rollback alarm below V+1. Once the user clears
    // it, the install signs on from the Dispatch's V and the routine calls go on (Dispatch
    // spec 4.3, 12.8, wire 3.13).
    let world = World::new();
    let (memory, held, _, _) = own_restore_stopped(&world, true).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let before = world.sent_docs().len();
    assert!(matches!(
        signer.resume().await.unwrap_err(),
        SignerError::Dispatch(_)
    ));
    assert_eq!(world.sent_docs().len(), before + 1);
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        Refusal::FlowInProgress.into()
    );
    let SignerError::Alarm(alarm) = signer.resume().await.unwrap_err() else {
        panic!("no alarm")
    };
    assert!(matches!(alarm, Alert::Rollback { .. }), "{alarm:?}");
    assert_eq!(world.sent_docs().len(), before + 2);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), held.hash());
    signer.resume().await.unwrap();
    assert_eq!(
        world.sent_docs().len(),
        before + 2,
        "nothing signed under the alarm"
    );
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let own = world.dispatch.identity_doc().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert!(own.version() > held.version());
    let next = signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), next.hash());
}

#[tokio::test]
async fn test_restore_keeps_its_own_version_while_the_answer_doesnt_verify() {
    // The install restores its own backup in place and stops after its first commit. Each
    // delivery of the version it signs next meets a `409 stale_identity` whose copy doesn't
    // verify, which shows nothing of the outcome. The delivery stays in flight: every
    // `resume` sends that same version again and signs no other. Once the Dispatch answers,
    // it is delivered and nothing more is owed (Dispatch wire 3.13, 7.4.2).
    let world = World::new();
    let (memory, held, _, _) = own_restore_stopped(&world, false).await;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let distinct = |world: &World| {
        world
            .sent_docs()
            .iter()
            .map(IdentityDoc::hash)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = distinct(&world);
    for _ in 0..3 {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/identity".into(),
            code: ErrorCode::StaleIdentity,
            current: serde_json::json!({ "identity": {} }),
        });
        signer.resume().await.unwrap_err();
        assert_eq!(
            signer.set_record_max_age(Some(60)).await.err(),
            Some(Refusal::FlowInProgress.into())
        );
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

/// The same backup as the one on the Homeserver, of the same document, with `revoked` and
/// `picked` added: what a backup that gained a removal, or an earlier time, holds.
fn backup_gaining(
    world: &World,
    apps: &[&App],
    revoked: &[[u8; 16]],
    picked: &[RemovedApp],
) -> Vec<u8> {
    let found = world.backup();
    let certs: Vec<_> = apps
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let mut all = found.revoked_apps().to_vec();
    all.extend_from_slice(revoked);
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        found.identity_doc().clone(),
        found.account_created(),
        &all,
        &certs,
        Limits::default(),
        &[],
        found.prev(),
    )
    .unwrap()
    .with_pending_distrust(picked);
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

/// Put `bytes` on the Homeserver as the signer backup until the next read of it, then put
/// back what was there: a backup seen once.
fn backup_seen_once(world: &World, bytes: Vec<u8>) {
    let homeserver = Arc::clone(&world.homeserver);
    let original = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, bytes);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, original)),
    ));
}

#[tokio::test]
async fn test_restore_owing_its_version_keeps_a_removal_a_revocation_reads() {
    // The install restores its own backup in place, with `a`'s revocation pending, and stops
    // after its first commit. A `complete_removals` reads a backup of the same document that
    // also revokes `b`, which is then put back as it was. The removal of `b` is kept, and its
    // revocation sent in that call: once resumed, the version the install signs removes `b`
    // too, and the backup written holds its revocation (Dispatch spec 12.8).
    let world = World::new();
    let (memory, _, a, b) = own_restore_stopped(&world, false).await;
    let b_id = b.keys.app_id_bytes();
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    backup_seen_once(&world, backup_gaining(&world, &[&a, &b], &[b_id], &[]));
    let _ = signer.complete_removals().await;
    assert!(world.homeserver.after_get.lock().unwrap().is_none());
    // The revocation the backup shows goes to the Dispatch in that same call.
    assert!(world.dispatch.app(&b_id).revoked_at.is_some());
    drop(signer);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    for _ in 0..3 {
        let _ = signer.resume().await;
        let _ = signer.complete_removals().await;
    }
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.body().signer, signer.install_id());
    assert!(held.listed_cert(&b_id).is_none(), "`b` still listed");
    assert!(world.published().unwrap().listed_cert(&b_id).is_none());
    assert!(
        world.backup().revoked_apps().contains(&b_id)
            || world
                .backup()
                .identity_doc()
                .body()
                .removed
                .iter()
                .any(|r| r.app_id == b_id)
    );
}

#[tokio::test]
async fn test_restore_owing_its_version_keeps_an_earlier_time_a_revocation_reads() {
    // As above, but the backup read gives `a`'s pending revocation a time one minute before
    // the one the records hold. The version removing `a` removes it from that earlier time.
    let world = World::new();
    let (memory, _, a, b) = own_restore_stopped(&world, false).await;
    let id = a.keys.app_id_bytes();
    let earlier = START_MS - 60_000;
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    backup_seen_once(
        &world,
        backup_gaining(
            &world,
            &[&a, &b],
            &[id],
            &[RemovedApp {
                app_id: id,
                distrust_from: earlier,
            }],
        ),
    );
    let _ = signer.complete_removals().await;
    assert!(world.homeserver.after_get.lock().unwrap().is_none());
    drop(signer);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    for _ in 0..3 {
        let _ = signer.resume().await;
        let _ = signer.complete_removals().await;
    }
    let held = world.dispatch.identity_doc().unwrap();
    let removed = held.body().removed.iter().find(|r| r.app_id == id);
    assert_eq!(
        removed.map(|r| r.distrust_from),
        Some(earlier),
        "{removed:?}"
    );
}

/// The records of an install that removed `b` and then accepted a version `V` whose own
/// delivery fits `PUT /identity`'s cap while the next version, priced as wire 3.3 prices it,
/// leaves no removal room: `V` carries many removed apps, and purging `b` makes room. `V`
/// names this install, or another one when `other`; the Dispatch, the Homeserver and the
/// backup hold it, and the install's own records the version before. Returns the store, `V`
/// and `b`'s App ID.
async fn at_the_size_edge(world: &World, other: bool) -> (Arc<MemoryStore>, IdentityDoc, [u8; 16]) {
    use pubky_dispatch_core::http::{IdentityDelivery, body_cap};
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut signer).await;
    let b_id = b.keys.app_id_bytes();
    signer.revoke(b_id, None, confirmed()).await.unwrap();
    signer.resume().await.unwrap();
    let base = world.dispatch.identity_doc().unwrap();
    assert!(base.body().removed.iter().any(|r| r.app_id == b_id));
    drop(signer);
    let limit = body_cap("PUT", "/v1/id/identity").unwrap();
    let mut body = base.body().clone();
    body.version += 1;
    if other {
        body.signer = [0x0e; 16];
    }
    let delivery = |body: &pubky_dispatch_core::records::IdentityBody| {
        IdentityDelivery {
            identity: IdentityDoc::sign(&world.key, body.clone())
                .unwrap()
                .signed()
                .clone(),
            prev: Some(base.hash()),
        }
        .to_json()
        .len()
    };
    // Removed apps up to the cap, then a record age limit and a connect request limit whose
    // digits take up what is left, so the slack under the cap is smaller than the
    // conservative pricing's.
    let filler = |i: usize| RemovedApp {
        app_id: (0xf0_u128 << 120 | i as u128).to_be_bytes(),
        distrust_from: START_MS,
    };
    // The most removed apps whose delivery fits.
    let filled = |n: usize| {
        let mut fill = body.clone();
        fill.removed.extend((0..n).map(filler));
        fill
    };
    let (mut fits_in, mut over) = (0, limit / 64);
    while over - fits_in > 1 {
        let mid = (fits_in + over) / 2;
        if delivery(&filled(mid)) <= limit {
            fits_in = mid;
        } else {
            over = mid;
        }
    }
    let edge = |(fill, age, pending): (usize, u32, u32)| {
        let mut edge = filled(fill);
        edge.record_max_age = (age > 0).then(|| 10_u64.pow(age) - 1);
        if pending > 0 {
            edge.policy.connect_requests.max_pending = 10_u64.pow(pending) - 1;
        }
        edge
    };
    let priced = |body: &pubky_dispatch_core::records::IdentityBody| {
        let mut priced = body.clone();
        priced.version = pubky_dispatch_core::json::MAX_INT;
        priced.data_epoch = pubky_dispatch_core::json::MAX_INT;
        delivery(&priced) + 16
    };
    let body = [fits_in, fits_in - 1]
        .into_iter()
        .flat_map(|fill| (0..=15_u32).map(move |age| (fill, age)))
        .flat_map(|(fill, age)| (0..=15_u32).map(move |pending| (fill, age, pending)))
        .map(edge)
        .find(|edge| delivery(edge) <= limit && priced(edge) > limit)
        .unwrap();
    let full = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&full).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(full.signed()).unwrap());
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_after(world, &full, base.hash(), &[&a]),
    );
    if !other {
        hold_as_own(world, &memory, &full, Some(base.hash()));
    }
    (memory, full, b_id)
}

#[tokio::test]
async fn test_restore_in_place_whose_own_version_cant_be_signed_lets_room_be_made() {
    // The install's own version `V`, or another install's, sits at the size edge. Restored in
    // place from its backup, the version naming this install can't be signed: it would leave
    // no room for a removal (Dispatch wire 3.3). With its own version in force nothing more
    // is owed, and the restore ends. With another's, the restore and each resume say why,
    // and the purge that makes room goes in its place, delivered as it. Later versions are
    // signed as before. (The many removed apps leave no room for a move's enrollment, so the
    // later version is a purge too.)
    for other in [false, true] {
        let world = World::new();
        let (memory, full, b_id) = at_the_size_edge(&world, other).await;
        let too_large = |error: SignerError| {
            assert!(
                matches!(
                    error,
                    SignerError::Refused(Refusal::IdentityTooLarge { .. })
                ),
                "{other} {error:?}"
            );
        };
        let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
            .await
            .unwrap();
        let restored = signer.restore(confirmed()).await;
        drop(signer);
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        if other {
            too_large(restored.unwrap_err());
            too_large(signer.resume().await.unwrap_err());
        } else {
            assert_eq!(restored.unwrap().hash(), full.hash());
            signer.resume().await.unwrap();
        }
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), full.hash());
        let purged = signer.purge_removed(b_id).await.unwrap_or_else(|e| {
            panic!(
                "{other} {e:?} {:?} {:?}",
                signer.alerts(),
                world.dispatch.identity_doc().map(|d| d.version())
            )
        });
        assert_eq!(purged.body().signer, signer.install_id());
        assert!(!purged.body().removed.iter().any(|r| r.app_id == b_id));
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), purged.hash());
        signer.resume().await.unwrap();
        assert_eq!(world.backup().identity_doc().hash(), purged.hash());
        let next = signer
            .purge_removed((0xf0_u128 << 120).to_be_bytes())
            .await
            .unwrap();
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), next.hash());
        assert_eq!(world.backup().identity_doc().hash(), next.hash());
    }
}

#[tokio::test]
async fn test_restore_of_another_installs_version_that_cant_be_signed_erases_and_answers_nothing() {
    // Another install's version `V` at the size edge, restored in place: the version naming
    // this install can't be signed. Only a step that makes room goes in its place. Closing the
    // account and answering full-bundle requests are refused until this install is named:
    // nothing is unpublished, erased or sent (Dispatch wire 3.13).
    let world = World::new();
    let (memory, full, _) = at_the_size_edge(&world, true).await;
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    signer.restore(confirmed()).await.unwrap_err();
    drop(signer);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let sent = world.sent_docs().len();
    let flow_in_progress = SignerError::Refused(Refusal::FlowInProgress);
    assert_eq!(
        signer.close_account(confirmed()).await.unwrap_err(),
        flow_in_progress
    );
    assert_eq!(
        signer.serve_full_bundles().await.unwrap_err(),
        flow_in_progress
    );
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), full.hash());
    assert_eq!(world.published().unwrap().hash(), full.hash());
    assert_eq!(world.backup().identity_doc().hash(), full.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_restore_of_its_own_version_that_cant_be_signed_owes_nothing_more() {
    // The install's own version `V` at the size edge, restored in place: nothing more is
    // owed, as for a refusal for good while it stands (Dispatch wire 3.13), from the
    // restore's first commit on. A purge, the removals, a declaration and closing the account
    // each pass the gate, as before the restore.
    for call in ["purge", "removals", "declare", "close"] {
        let world = World::new();
        let (memory, _, b_id) = at_the_size_edge(&world, false).await;
        // The restore stops after its first commit, as when the app is closed.
        use pubky_dispatch_client::store::{Fault, FaultStore, StateStore};
        let stopping: Arc<dyn StateStore> =
            Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
        let mut signer = Signer::open(world.env(stopping), world.keyring())
            .await
            .unwrap();
        signer.restore(confirmed()).await.unwrap_err();
        drop(signer);
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        let answer = match call {
            "purge" => signer.purge_removed(b_id).await.map(drop),
            "removals" => signer.complete_removals().await.map(drop),
            "declare" => signer
                .declare_provider_loss("https://other.example", confirmed())
                .await
                .map(drop),
            // The service is unreachable, so the closing stops at its first read: past the
            // gate, which answers before any read.
            _ => {
                world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/apps".into(),
                    after: 0,
                });
                signer.close_account(confirmed()).await.map(drop)
            }
        };
        assert_ne!(
            answer,
            Err(SignerError::Refused(Refusal::FlowInProgress)),
            "{call}"
        );
    }
}

#[tokio::test]
async fn test_restore_of_its_own_version_ahead_that_cant_be_signed_owes_it_until_the_dispatch_takes_it()
 {
    // The Dispatch holds `V`, naming another install, at the size edge. This install restores
    // its own backup at `V+1`, built on `V`, which the Dispatch refuses for good on its replay.
    // Only the Dispatch's copy says which version is in force: `V+1` never was, so the version
    // naming this install stays owed, and no backup is written over the one restored from
    // (Dispatch wire 3.13).
    let world = World::new();
    let (memory, full, _) = at_the_size_edge(&world, true).await;
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    let mut body = full.body().clone();
    body.version += 1;
    body.signer = signer.install_id();
    let ahead = IdentityDoc::sign(&world.key, body).unwrap();
    let certs: Vec<_> = full
        .body()
        .apps
        .iter()
        .map(|app| world.dispatch.app(&app.app_id).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        ahead.clone(),
        world.backup().account_created(),
        &[],
        &certs,
        Limits::default(),
        &[],
        Some(full.hash()),
    )
    .unwrap();
    let sealed = serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap();
    world.homeserver.set(SIGNER_BACKUP_PATH, sealed.clone());
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.restore(confirmed()).await.unwrap_err();
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), full.hash());
    let sent = world.sent_docs().len();
    for _ in 0..2 {
        let _ = signer.resume().await;
    }
    drop(signer);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let _ = signer.resume().await;
    assert!(
        world.homeserver.file(SIGNER_BACKUP_PATH) == Some(sealed),
        "the backup restored from was written over"
    );
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), full.hash());
    assert!(signer.close_account(confirmed()).await.is_err());
    assert_eq!(world.published().unwrap().hash(), full.hash());
}

#[tokio::test]
async fn test_restore_after_a_refused_replay_owes_its_version_while_the_dispatch_shows_another() {
    // The Dispatch holds `V`, naming another install. This install restores its own backup at
    // `V+1`, built on `V`, whose replay the Dispatch refuses for good. The version it signs next
    // is refused for good too. `V+1` was never in force, so that refusal ends nothing: the
    // version naming this install stays owed, and no backup is written over the one restored
    // from (Dispatch wire 3.13).
    for code in [ErrorCode::BadRequest, ErrorCode::TooLarge] {
        let world = World::new();
        let (signer, memory) = world.enrolled().await;
        let install = signer.install_id();
        drop(signer);
        let base = world.dispatch.identity_doc().unwrap();
        let mut body = base.body().clone();
        body.version += 1;
        body.signer = [0x0e; 16];
        let other = IdentityDoc::sign(&world.key, body).unwrap();
        world.dispatch.deliver_identity(&other).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
        let mut body = other.body().clone();
        body.version += 1;
        body.signer = install;
        let ahead = IdentityDoc::sign(&world.key, body).unwrap();
        let records = SignerRecords::new(
            IdentityKey::from_secret(SECRET),
            ahead,
            world.backup().account_created(),
            &[],
            &[],
            Limits::default(),
            &[],
            Some(other.hash()),
        )
        .unwrap();
        let sealed =
            serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap();
        world.homeserver.set(SIGNER_BACKUP_PATH, sealed.clone());
        let refuse = || {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/identity".into(),
                code,
                current: serde_json::Value::Null,
            })
        };
        let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
            .await
            .unwrap();
        refuse();
        signer.restore(confirmed()).await.unwrap_err();
        let replayed = world.sent_docs().len();
        refuse();
        let _ = signer.resume().await;
        let signed_next = world.sent_docs().len() > replayed;
        for _ in 0..2 {
            let _ = signer.resume().await;
        }
        drop(signer);
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        let _ = signer.resume().await;
        assert!(
            world.homeserver.file(SIGNER_BACKUP_PATH) == Some(sealed),
            "{code:?}: the backup restored from was written over (next signed: {signed_next})"
        );
        assert_eq!(
            world.dispatch.identity_doc().unwrap().hash(),
            other.hash(),
            "{code:?}"
        );
        assert_eq!(world.published().unwrap().hash(), other.hash(), "{code:?}");
        assert!(signed_next, "{code:?}: the next version was never sent");
    }
}

#[tokio::test]
async fn test_restore_refusal_of_its_own_version_waits_for_the_dispatch_read_before_ending() {
    // The Dispatch and the backup hold this install's own version 9. The restore signs 10,
    // whose delivery goes unanswered. Resumed, 10 is refused for good, and the read at the mark
    // that would confirm 9 in force fails. Reopened and resumed, the install signs nothing
    // past 10: the delivery is asked again, and only a refusal confirmed at the mark ends what
    // is owed, in the same commit as the flow (Dispatch wire 3.13).
    for code in [ErrorCode::BadRequest, ErrorCode::TooLarge] {
        let world = World::new();
        let (signer, memory) = world.enrolled().await;
        let first = signer.identity_doc().unwrap().unwrap();
        drop(signer);
        let (nine, backup) = own_newer(&world, &first, 9);
        world.dispatch.deliver_identity(&nine).unwrap();
        world.homeserver.set(SIGNER_BACKUP_PATH, backup);
        hold_as_own(&world, &memory, &nine, None);
        let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
            .await
            .unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        signer.restore(confirmed()).await.unwrap_err();
        let refuse = || {
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/identity".into(),
                code,
                current: serde_json::Value::Null,
            })
        };
        refuse();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
        signer.resume().await.unwrap_err();
        drop(signer);
        let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
            .await
            .unwrap();
        refuse();
        let _ = signer.resume().await;
        let _ = signer.run_due().await;
        let _ = signer.resume().await;
        let sent = world.sent_docs();
        let highest = sent.iter().map(|d| d.version()).max();
        assert_eq!(highest, Some(10), "{code:?}");
        // The same version 10 each time, its bytes asked again after the reopen.
        let tens: std::collections::BTreeSet<_> = sent
            .iter()
            .filter(|d| d.version() == 10)
            .map(|d| d.hash())
            .collect();
        assert_eq!(tens.len(), 1, "{code:?}");
        assert!(
            sent.iter().filter(|d| d.version() == 10).count() >= 3,
            "{code:?}"
        );
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), nine.hash());
        assert_eq!(signer.status(), SignerStatus::Signing, "{code:?}");
        // Settled: nothing more goes out, and the next step signs version 11.
        let _ = signer.resume().await;
        let _ = signer.run_due().await;
        assert_eq!(world.sent_docs().len(), sent.len(), "{code:?}");
        let next = signer.set_record_max_age(Some(60)).await.unwrap();
        assert_eq!(next.version(), 11, "{code:?}");
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), next.hash());
    }
}

#[tokio::test]
async fn test_restore_stopped_publishes_nothing_before_its_own_version_once_confirmed() {
    // The stopped restore owes its own version. A `GET /apps` without a copy raises a rollback
    // alarm, which the user clears while the Dispatch can't be reached, so the Dispatch stays
    // unconfirmed and signing waits. The next run confirms the Dispatch at the publication,
    // with an older signed copy removing `a` on the Homeserver: that copy is kept, and the
    // version the install was restored from, which another install signed, isn't published
    // over it. The install then signs its own version, which removes `a` from T1 (Dispatch
    // spec 12.8, wire 3.13).
    let world = World::new();
    let (memory, a, b, doc) = restore_stopped_before_its_own_version(&world, false).await;
    let id = a.keys.app_id_bytes();
    let at = START_MS - 3_600_000;
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::Value::Null,
    });
    let SignerError::Alarm(alert) = signer.resume().await.unwrap_err() else {
        panic!("no alarm")
    };
    assert!(
        matches!(alert, Alert::Rollback { version: None, .. }),
        "{alert:?}"
    );
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let _ = signer.clear_alert(&occurrence(&signer, &alert)).await;
    assert!(!signer.alerts().contains(&alert), "{:?}", signer.alerts());
    let older = older_removal_of(&world, &doc, id, at);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let since = world.homeserver.writes.lock().unwrap().len();
    signer.resume().await.unwrap();
    let install = signer.install_id();
    for (path, bytes) in world.homeserver.writes.lock().unwrap()[since..].iter() {
        if path == IDENTITY_PATH {
            let signed: pubky_dispatch_core::sig::SignedDoc =
                serde_json::from_slice(bytes).unwrap();
            let written = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
            assert_eq!(
                written.body().signer,
                install,
                "a version this install doesn't sign is published"
            );
        }
    }
    signer.complete_removals().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert_eq!(
        held.body().removed.iter().find(|r| r.app_id == id),
        Some(&RemovedApp {
            app_id: id,
            distrust_from: at,
        })
    );
    assert!(held.listed_cert(&b.keys.app_id_bytes()).is_some());
    assert_eq!(world.published().unwrap().hash(), held.hash());
}
