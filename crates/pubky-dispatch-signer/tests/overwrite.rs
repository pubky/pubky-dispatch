//! What the signer writes over (Dispatch spec 12.2, 12.8): a copy of `identity.json` or a
//! signer backup the identity key signed is written over only once the removals it shows are
//! kept in the records; and a version removing an app the service still serves is delivered
//! only once the service took the app's revocation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::{Fault, FaultStore, MemoryStore, StateStore};
use pubky_dispatch_client::testing::Fault as DispatchFault;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::records::{
    IDENTITY_PATH, IdentityDoc, Limits, RemovedApp, SIGNER_BACKUP_PATH, SignerBackup, SignerRecords,
};
use pubky_dispatch_signer::{Alert, Refusal, Signer, SignerError, Source, UserConfirmed};

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

/// Two apps joined to `signer`.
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

#[tokio::test]
async fn test_overwrite_restore_stopped_at_any_commit_keeps_a_removal_found_later() {
    // A restore on a new store stops after each of its commits in turn, before or after it
    // signs the version naming this install. An older signed copy removing `a` from T1 then
    // shows on the Homeserver. Reopened and resumed, and one more version signed, the install
    // never publishes or backs up over that copy without keeping its removal: `a` is removed
    // from T1, at the service and on the Homeserver, and the backup holds it.
    for stop in 1..=5u64 {
        let world = World::new();
        let (mut old, _) = world.enrolled().await;
        let (a, b) = two_joined(&world, &mut old).await;
        let doc = old.identity_doc().unwrap().unwrap();
        drop(old);
        let id = a.keys.app_id_bytes();
        let memory = Arc::new(MemoryStore::new());
        let faulty: Arc<dyn StateStore> =
            Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(stop)));
        Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
            .await
            .unwrap_err();
        let at = START_MS - 3_600_000;
        let older = older_removal_of(&world, &doc, id, at);
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        signer.set_record_max_age(Some(60)).await.unwrap();
        signer.complete_removals().await.unwrap();
        let removal = RemovedApp {
            app_id: id,
            distrust_from: at,
        };
        let own = signer.identity_doc().unwrap().unwrap();
        for (copy, from) in [
            (Some(own), "own"),
            (world.dispatch.identity_doc(), "service"),
            (world.published(), "homeserver"),
        ] {
            let copy = copy.unwrap();
            assert!(copy.listed_cert(&id).is_none(), "stop {stop}: {from}");
            assert_eq!(
                copy.body().removed.iter().find(|r| r.app_id == id),
                Some(&removal),
                "stop {stop}: {from}"
            );
            assert!(
                copy.listed_cert(&b.keys.app_id_bytes()).is_some(),
                "stop {stop}: {from}"
            );
        }
        assert!(
            world
                .backup()
                .identity_doc()
                .body()
                .removed
                .contains(&removal),
            "stop {stop}"
        );
    }
}

#[tokio::test]
async fn test_overwrite_replayed_removal_waits_for_the_services_revocation() {
    // The service took `a`'s revocation, and the backup of the version removing it was
    // written, but that version wasn't delivered. The service then forgets the revocation and
    // serves `a` again. A restore replays that version: it revokes `a` first, and while that
    // fails the version isn't delivered and the restore stops. Resumed, the revocation
    // goes through and the version follows.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(
        world
            .backup()
            .identity_doc()
            .body()
            .removed
            .iter()
            .any(|r| r.app_id == id)
    );
    assert!(world.dispatch.app(&id).revoked_at.is_some());
    drop(old);
    world.dispatch.forget_removal(id);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let first = world.transport.requests().len();
    let memory = Arc::new(MemoryStore::new());
    Signer::restore_new(world.env(memory.clone()), world.keyring(), confirmed())
        .await
        .unwrap_err();
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    assert!(world.dispatch.app(&id).revoked_at.is_none());
    assert!(
        !world
            .transport
            .requests()
            .iter()
            .skip(first)
            .any(|r| r.method == "PUT" && r.path_and_query.ends_with("/identity")),
        "the version waits for the revocation"
    );
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let again = world.transport.requests().len();
    signer.resume().await.unwrap();
    let sent: Vec<String> = world.transport.requests()[again..]
        .iter()
        .map(|r| format!("{} {}", r.method, r.path_and_query))
        .filter(|line| line.contains("/revoke") || line.ends_with("/identity"))
        .collect();
    let revoked = sent.iter().position(|line| line.contains("/revoke"));
    let delivered = sent.iter().position(|line| line.starts_with("PUT"));
    assert!(
        revoked.is_some() && delivered.is_some() && revoked < delivered,
        "{sent:?}"
    );
    assert!(world.dispatch.app(&id).revoked_at.is_some());
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert!(held.listed_cert(&b.keys.app_id_bytes()).is_some());
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RevocationPending { app_id, .. } if *app_id == id))
    );
}

#[tokio::test]
async fn test_overwrite_backup_stopped_after_keeping_writes_what_it_kept() {
    // The backup a delivery writes over, at the same version, revokes `a` from T1, which the
    // records lack. The install stops after each of its commits in turn while it signs and
    // backs up a new version. Reopened and resumed, the backup it writes holds the revocation:
    // the records that keep it and the backup sealed from them are committed together.
    for stop in 1..=6u64 {
        let world = World::new();
        let (mut signer, memory) = world.enrolled().await;
        let (a, b) = two_joined(&world, &mut signer).await;
        let doc = signer.identity_doc().unwrap().unwrap();
        drop(signer);
        let id = a.keys.app_id_bytes();
        let at = START_MS - 3_600_000;
        let certs: Vec<_> = [&a, &b]
            .iter()
            .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
            .collect();
        let records = SignerRecords::new(
            IdentityKey::from_secret(SECRET),
            doc.clone(),
            world.backup().account_created(),
            &[id],
            &certs,
            Limits::default(),
            &[],
            world.backup().prev(),
        )
        .unwrap()
        .with_pending_distrust(&[RemovedApp {
            app_id: id,
            distrust_from: at,
        }]);
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap(),
        );
        let faulty: Arc<dyn StateStore> =
            Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(stop)));
        let mut signer = Signer::open(world.env(faulty), world.keyring())
            .await
            .unwrap();
        let stopped = signer.set_record_max_age(Some(60)).await.is_err();
        drop(signer);
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        assert!(
            world.backup().revoked_apps().contains(&id),
            "stop {stop} (stopped: {stopped})"
        );
        signer.complete_removals().await.unwrap();
        let held = world.dispatch.identity_doc().unwrap();
        assert!(held.listed_cert(&id).is_none(), "stop {stop}");
        assert_eq!(
            held.body().removed.iter().find(|r| r.app_id == id),
            Some(&RemovedApp {
                app_id: id,
                distrust_from: at,
            }),
            "stop {stop}"
        );
    }
}

#[tokio::test]
async fn test_overwrite_revocation_forgotten_keeps_no_time_while_its_retry_fails() {
    // The service took `a`'s revocation, with a time, but refused the version removing it
    // for good. The service then forgets the revocation and serves `a` again. While sending
    // it again fails, no version removes `a` on the time the service answered before: the
    // time it no longer shows doesn't count as the service's. Once the service takes it
    // again, the version removing `a` goes, from the earlier of the two times (Dispatch spec
    // 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let first = world.dispatch.app(&id).revoked_at.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_some());
    let taken = Alert::RevocationPending {
        app_id: id,
        at_dispatch: true,
    };
    assert!(signer.alerts().contains(&taken));
    world.dispatch.forget_removal(id);
    world.clock.advance_ms(60_000);
    for _ in 0..2 {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        let _ = signer.run_due().await;
        assert!(
            world
                .dispatch
                .identity_doc()
                .unwrap()
                .listed_cert(&id)
                .is_some(),
            "a version removed `a` while the service serves it"
        );
        // Its alert says it is pending, not taken at the service.
        assert!(!signer.alerts().contains(&taken), "{:?}", signer.alerts());
        assert!(
            signer.alerts().contains(&Alert::RevocationPending {
                app_id: id,
                at_dispatch: false,
            }),
            "{:?}",
            signer.alerts()
        );
    }
    signer.run_due().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert!(held.listed_cert(&b.keys.app_id_bytes()).is_some());
    let removed = held.body().removed.iter().find(|r| r.app_id == id).unwrap();
    assert!(removed.distrust_from <= first);
}

#[tokio::test]
async fn test_overwrite_revocation_forgotten_found_on_a_later_read_keeps_no_time() {
    // As above, but the first `GET /apps` of each try fails too, so only a later read of the
    // try shows the service serving `a` again. That read is enough: no version removes `a`
    // on the time the service answered before while sending the revocation again fails.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let first = world.dispatch.app(&id).revoked_at.unwrap();
    world.dispatch.forget_removal(id);
    world.clock.advance_ms(60_000);
    for _ in 0..2 {
        for path in ["/apps", "/revoke"] {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: path.into(),
                after: 0,
            });
        }
        let _ = signer.complete_removals().await;
        assert!(
            world
                .dispatch
                .identity_doc()
                .unwrap()
                .listed_cert(&id)
                .is_some(),
            "a version removed `a` while the service serves it"
        );
        assert!(
            signer.alerts().contains(&Alert::RevocationPending {
                app_id: id,
                at_dispatch: false,
            }),
            "{:?}",
            signer.alerts()
        );
    }
    signer.run_due().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert!(held.listed_cert(&b.keys.app_id_bytes()).is_some());
    assert!(world.dispatch.app(&id).revoked_at.is_some());
    let removed = held.body().removed.iter().find(|r| r.app_id == id).unwrap();
    assert!(removed.distrust_from <= first);
}

/// The requests to `/revoke` and the deliveries of `identity.json` since request `from`.
fn revocations_and_deliveries(world: &World, from: usize) -> Vec<String> {
    world.transport.requests()[from..]
        .iter()
        .map(|r| format!("{} {}", r.method, r.path_and_query))
        .filter(|line| line.contains("/revoke") || line.ends_with("/identity"))
        .collect()
}

/// Reopen `memory` after the service forgot `id`'s revocation, resume, and check that the
/// revocation went to the service again before the version removing `id` was delivered.
async fn resumed_removal_revokes_again(world: &World, memory: Arc<MemoryStore>, id: [u8; 16]) {
    assert!(world.dispatch.app(&id).revoked_at.is_some());
    world.dispatch.forget_removal(id);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let again = world.transport.requests().len();
    signer.resume().await.unwrap();
    let sent = revocations_and_deliveries(world, again);
    let revoked = sent.iter().position(|line| line.contains("/revoke"));
    let delivered = sent.iter().position(|line| line.starts_with("PUT"));
    assert!(
        revoked.is_some() && delivered.is_some() && revoked < delivered,
        "{sent:?}"
    );
    assert!(world.dispatch.app(&id).revoked_at.is_some());
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RevocationPending { app_id, .. } if *app_id == id))
    );
}

#[tokio::test]
async fn test_overwrite_resumed_removal_revokes_what_the_service_forgot() {
    // The service took `a`'s revocation, but the version removing `a` wasn't delivered. The
    // service then forgets the revocation. Reopened, the install resumes that delivery: it
    // sends the revocation again before the version (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    drop(signer);
    resumed_removal_revokes_again(&world, memory, id).await;
}

#[tokio::test]
async fn test_overwrite_resumed_replay_revokes_what_the_service_forgot() {
    // A restore replays a version removing `a`, which the service serves again: it revokes
    // `a` there, but the version isn't delivered. The service then forgets the revocation
    // once more. Reopened, the restored install sends it again before the version.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.revoke(id, None, confirmed()).await.unwrap_err();
    drop(old);
    world.dispatch.forget_removal(id);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let memory = Arc::new(MemoryStore::new());
    let from = world.transport.requests().len();
    Signer::restore_new(world.env(memory.clone()), world.keyring(), confirmed())
        .await
        .unwrap_err();
    assert!(
        revocations_and_deliveries(&world, from)
            .iter()
            .any(|line| line.contains("/revoke"))
    );
    resumed_removal_revokes_again(&world, memory, id).await;
}

#[tokio::test]
async fn test_overwrite_publication_stopped_after_keeping_writes_over_nothing_unkept() {
    // A version is delivered but its publication fails. An older signed copy removing `a`
    // from T1, which the records lack, then shows on the Homeserver. The install stops after
    // each of its commits in turn while it publishes, and the next publication's write fails
    // too. Reopened and resumed, it never writes over that copy before the backup holds
    // the removal it kept (Dispatch spec 12.8).
    for stop in 1..=4u64 {
        for write_fails in [false, true] {
            let world = World::new();
            let (mut signer, memory) = world.enrolled().await;
            let (a, _) = two_joined(&world, &mut signer).await;
            let c = App::with_keys(
                AppKeys::from_secrets([11; 32], [12; 32]),
                &["notes", "notes_sync"],
                None,
                [13; 32],
            );
            let review = signer.review(&c.request, &c.auth).unwrap();
            *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
            signer.approve(review).await.unwrap_err();
            *world.homeserver.failing_path.lock().unwrap() = None;
            let doc = signer.identity_doc().unwrap().unwrap();
            drop(signer);
            let id = a.keys.app_id_bytes();
            let at = START_MS - 3_600_000;
            let older = older_removal_of(&world, &doc, id, at);
            world
                .homeserver
                .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
            let faulty: Arc<dyn StateStore> =
                Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(stop)));
            let mut signer = Signer::open(world.env(faulty), world.keyring())
                .await
                .unwrap();
            let stopped = signer.resume().await.is_err();
            drop(signer);
            if write_fails {
                *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
            }
            let mut signer = Signer::open(world.env(memory), world.keyring())
                .await
                .unwrap();
            let _ = signer.resume().await;
            let shown = world
                .published()
                .unwrap()
                .body()
                .removed
                .iter()
                .any(|r| r.app_id == id);
            assert!(
                shown || world.backup().revoked_apps().contains(&id),
                "stop {stop}, backup write fails {write_fails} (stopped: {stopped})"
            );
        }
    }
}

#[tokio::test]
async fn test_overwrite_replay_to_a_service_set_back_raises_its_alarm() {
    // The backup holds a version removing `a` that wasn't delivered. A restore replays it,
    // and stops while the service can't be reached. The service is then set back to its
    // first version, before `a` joined, so it knows no such app. Resumed, the revocation
    // sent first is answered that the service holds no such app, which leaves nothing to
    // cut off there, and the delivery goes on to find the service set back (Dispatch spec
    // 4.3, 12.2).
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let first = old.identity_doc().unwrap().unwrap();
    let (a, _) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.revoke(id, None, confirmed()).await.unwrap_err();
    drop(old);
    world.dispatch.forget_removal(id);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let memory = Arc::new(MemoryStore::new());
    let _ = Signer::restore_new(world.env(memory.clone()), world.keyring(), confirmed()).await;
    world.dispatch.set_back_to(&first);
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let first_run = signer.resume().await;
    let second_run = signer.resume().await;
    assert!(
        signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::Rollback { .. })),
        "{first_run:?} {second_run:?} {:?}",
        signer.alerts()
    );
}

#[tokio::test]
async fn test_overwrite_restore_keeping_a_removal_publishes_once_it_is_backed_up() {
    // An older signed copy on the Homeserver removes `a`, which the backup restored from
    // lacks. The restore keeps the removal; while the backup of its own version can't be
    // written, nothing is written over that copy. Once the write goes through, the backup
    // holds the revocation (Dispatch spec 12.8).
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    let doc = old.identity_doc().unwrap().unwrap();
    drop(old);
    let id = a.keys.app_id_bytes();
    let older = older_removal_of(&world, &doc, id, START_MS - 3_600_000);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    let memory = Arc::new(MemoryStore::new());
    let restored = Signer::restore_new(world.env(memory.clone()), world.keyring(), confirmed())
        .await
        .is_ok();
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    let _ = signer.resume().await;
    assert_eq!(
        world.published().unwrap().hash(),
        older.hash(),
        "written over before the backup holds the removal (restored: {restored})"
    );
    assert!(!world.backup().revoked_apps().contains(&id));
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert!(world.backup().revoked_apps().contains(&id));
    assert_ne!(world.published().unwrap().hash(), older.hash());
}

#[tokio::test]
async fn test_overwrite_backup_retried_after_keeping_writes_the_same_bytes() {
    // The backup a delivery writes over revokes `a`, which the records lack. The write that
    // holds the kept revocation applies, but its answer is lost, twice. Each retry writes
    // the same bytes (Dispatch wire 3.13).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let doc = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let id = a.keys.app_id_bytes();
    let certs: Vec<_> = [&a, &b]
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc,
        world.backup().account_created(),
        &[id],
        &certs,
        Limits::default(),
        &[],
        world.backup().prev(),
    )
    .unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap(),
    );
    let first = world.homeserver.writes.lock().unwrap().len();
    *world.homeserver.losing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    signer.resume().await.unwrap_err();
    signer.resume().await.unwrap_err();
    let writes = world.homeserver.writes.lock().unwrap()[first..]
        .iter()
        .filter(|(path, _)| path == SIGNER_BACKUP_PATH)
        .map(|(_, bytes)| bytes.clone())
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 3);
    assert!(writes.iter().all(|bytes| *bytes == writes[0]));
    *world.homeserver.losing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert!(world.backup().revoked_apps().contains(&id));
}

#[tokio::test]
async fn test_overwrite_alarm_keeps_the_removal_the_copy_raising_it_shows() {
    // Another body at the newest version, signed by the identity key, shows on the Homeserver
    // and removes `a` from T1. It raises an alarm, on a restored install that still owes its
    // own version and on one that signs. The Homeserver then serves the first body again.
    // Once the user has cleared the alert, `a` is removed from T1 all the same (Dispatch spec
    // 12.8).
    for restored in [true, false] {
        let world = World::new();
        let (mut signer, mut memory) = world.enrolled().await;
        let (a, b) = two_joined(&world, &mut signer).await;
        let doc = signer.identity_doc().unwrap().unwrap();
        drop(signer);
        if restored {
            memory = Arc::new(MemoryStore::new());
            let faulty: Arc<dyn StateStore> =
                Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(1)));
            Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
                .await
                .unwrap_err();
        }
        let removal = RemovedApp {
            app_id: a.keys.app_id_bytes(),
            distrust_from: START_MS - 3_600_000,
        };
        let mut body = doc.body().clone();
        body.apps.retain(|app| app.app_id != removal.app_id);
        body.removed.push(removal);
        let other = IdentityDoc::sign(&world.key, body).unwrap();
        let first = world.homeserver.file(IDENTITY_PATH).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
        let mut signer = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        let _ = signer.resume().await;
        let _ = signer.run_due().await;
        let alarm = Alert::Equivocation {
            source: Source::Homeserver,
            version: doc.version(),
        };
        assert!(signer.alerts().contains(&alarm), "restored {restored}");
        world.homeserver.set(IDENTITY_PATH, first);
        signer
            .clear_alert(&occurrence(&signer, &alarm))
            .await
            .unwrap();
        signer.resume().await.unwrap();
        signer.complete_removals().await.unwrap();
        let held = world.dispatch.identity_doc().unwrap();
        assert!(
            held.body().removed.contains(&removal),
            "restored {restored}: {:?}",
            held.body().removed
        );
        assert!(held.listed_cert(&b.keys.app_id_bytes()).is_some());
    }
}

#[tokio::test]
async fn test_overwrite_alarm_keeps_the_removal_a_dispatch_copy_shows() {
    // The Dispatch shows, once, a copy signed by the identity key that removes `a` from T1:
    // another body at the newest version, in `GET /apps` or in its refusal of a delivery, or
    // an older version. It raises an alarm, and the Dispatch then shows its own copy again.
    // Once the user has cleared the alert, `a` is removed from T1 all the same (Dispatch spec
    // 12.8).
    for (refusal, older) in [(false, false), (true, false), (false, true)] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        let doc = signer.identity_doc().unwrap().unwrap();
        let removal = RemovedApp {
            app_id: a.keys.app_id_bytes(),
            distrust_from: START_MS - 3_600_000,
        };
        let shown = if older {
            older_removal_of(&world, &doc, removal.app_id, removal.distrust_from)
        } else {
            let mut body = doc.body().clone();
            body.apps.retain(|app| app.app_id != removal.app_id);
            body.removed.push(removal);
            IdentityDoc::sign(&world.key, body).unwrap()
        };
        let value = serde_json::to_value(shown.signed()).unwrap();
        world.dispatch.fail_next(if refusal {
            DispatchFault::Error {
                path: "/identity".into(),
                code: ErrorCode::StaleIdentity,
                current: serde_json::json!({ "identity": value }),
            }
        } else {
            DispatchFault::Replace {
                path: "/apps".into(),
                member: "identity".into(),
                value,
            }
        });
        let alarm = if older {
            Alert::Rollback {
                source: Source::Dispatch,
                version: Some(shown.version()),
                generation: Some(shown.generation()),
                high_water_version: doc.version(),
            }
        } else {
            Alert::Equivocation {
                source: Source::Dispatch,
                version: doc.version(),
            }
        };
        assert_eq!(
            signer.set_record_max_age(Some(60)).await.unwrap_err(),
            SignerError::Alarm(alarm.clone()),
            "refusal {refusal}, older {older}"
        );
        signer
            .clear_alert(&occurrence(&signer, &alarm))
            .await
            .unwrap();
        signer.complete_removals().await.unwrap();
        let held = world.dispatch.identity_doc().unwrap();
        assert!(
            held.body().removed.contains(&removal),
            "refusal {refusal}, older {older}: {:?}",
            held.body().removed
        );
    }
}

#[tokio::test]
async fn test_overwrite_alarm_removal_is_backed_up_once_the_first_copy_is_back() {
    // Another body at the newest, published version shows on the Homeserver and removes an
    // app this signer never listed. The Homeserver then serves the first body again, so once
    // the user has cleared the alert there is nothing to publish and no version to sign. The
    // backup is written again all the same, and revokes that app (Dispatch spec 12.8).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let doc = signer.identity_doc().unwrap().unwrap();
    let removal = RemovedApp {
        app_id: [0x55; 16],
        distrust_from: START_MS - 3_600_000,
    };
    let mut body = doc.body().clone();
    body.removed.push(removal);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    let first = world.homeserver.file(IDENTITY_PATH).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let alarm = Alert::Equivocation {
        source: Source::Homeserver,
        version: doc.version(),
    };
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        SignerError::Alarm(alarm.clone())
    );
    world.homeserver.set(IDENTITY_PATH, first);
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    let backup = world.backup();
    assert_eq!(backup.identity_doc().hash(), doc.hash());
    assert!(backup.revoked_apps().contains(&removal.app_id));
}

#[tokio::test]
async fn test_overwrite_owed_backup_holds_a_time_its_check_brings_back() {
    // A restored install still owes its backup, and the Dispatch took the revocation of `a`
    // at T1, but no version removes `a` yet. The Dispatch then forgets it and serves `a`
    // again. The check before the owed backup's write reads that, and T1 becomes the time to
    // distrust `a` from: the backup written holds it (Dispatch spec 12.2, 12.8; wire 3.13).
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    let id = a.keys.app_id_bytes();
    drop(old);
    *world.homeserver.losing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    let mut signer = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    *world.homeserver.losing_path.lock().unwrap() = None;
    assert!(signer.alerts().contains(&Alert::BackupNotWritten));
    *world.homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    let revoked_at = world.dispatch.app(&id).revoked_at.unwrap();
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(SIGNER_BACKUP_PATH);
    world.dispatch.forget_removal(id);
    world.clock.advance_ms(60_000);
    signer.resume().await.unwrap();
    let backup = world.backup();
    assert!(backup.revoked_apps().contains(&id));
    assert_eq!(
        backup.pending_distrust(),
        [RemovedApp {
            app_id: id,
            distrust_from: revoked_at,
        }]
    );
}

#[tokio::test]
async fn test_overwrite_earlier_time_of_a_removed_app_is_backed_up() {
    // The version removing `a` from T2 is delivered, its publication failed. An older signed
    // copy on the Homeserver removes `a` from T1, before T2. The publication that writes over
    // that copy comes after a backup holding T1, so an install restored from the backup signs
    // T1 into its next version (Dispatch spec 12.8; wire 3.12, 3.13).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let listing = signer.identity_doc().unwrap().unwrap();
    let id = a.keys.app_id_bytes();
    let removal = RemovedApp {
        app_id: id,
        distrust_from: START_MS - 3_600_000,
    };
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    let _ = signer.revoke(id, None, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    let newest = signer.identity_doc().unwrap().unwrap();
    let from = |doc: &IdentityDoc| {
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == id)
            .map(|r| r.distrust_from)
    };
    assert!(from(&newest).unwrap() > removal.distrust_from);
    let older = older_removal_of(&world, &listing, id, removal.distrust_from);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    signer.resume().await.unwrap();
    assert_eq!(world.published().unwrap().hash(), newest.hash());
    let backup = world.backup();
    assert_eq!(backup.identity_doc().hash(), newest.hash());
    assert_eq!(backup.pending_distrust(), [removal]);
    drop(signer);
    Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    assert_eq!(
        from(&world.dispatch.identity_doc().unwrap()),
        Some(removal.distrust_from)
    );
}

#[tokio::test]
async fn test_overwrite_delivery_backs_up_a_revocation_asked_for_before_its_write() {
    // A version is signed and its backup sealed, but the backup's write fails. The user then
    // revokes `a`, from a time they pick. The backup the delivery writes holds the revocation
    // and its time, though the version after it, which removes `a`, isn't signed yet: an
    // install restored from that backup removes `a` (Dispatch spec 12.8; wire 3.13).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let removal = RemovedApp {
        app_id: a.keys.app_id_bytes(),
        distrust_from: START_MS - 3_600_000,
    };
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let pending = signer
        .revoke(removal.app_id, Some(removal.distrust_from), confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(pending, SignerError::Refused(Refusal::FlowInProgress)),
        "{pending:?}"
    );
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.resume().await.unwrap_err();
    let backup = world.backup();
    assert_eq!(backup.identity_doc().body().record_max_age, Some(60));
    assert!(backup.identity_doc().listed_cert(&removal.app_id).is_some());
    assert!(backup.revoked_apps().contains(&removal.app_id));
    assert_eq!(backup.pending_distrust(), [removal]);
    drop(signer);
    let mut restored = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    restored.complete_removals().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.body().removed.contains(&removal));
}

#[tokio::test]
async fn test_overwrite_revocation_the_dispatch_didnt_take_is_backed_up() {
    // The newest version isn't published yet. The user revokes `a` from T1, but the Dispatch
    // can't be reached: the revocation is in the records alone, and the backup can't be
    // written. An older signed copy on the Homeserver that also removes `a`, from T2, after
    // T1, isn't written over, while one that shows no removal is: the publication loses
    // nothing it shows. Once it can be written, the backup holds the revocation and T1, though
    // the version still lists `a` (Dispatch spec 12.8).
    for removes in [true, false] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        let listing = signer.identity_doc().unwrap().unwrap();
        let removal = RemovedApp {
            app_id: a.keys.app_id_bytes(),
            distrust_from: START_MS - 3_600_000,
        };
        *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
        signer.set_record_max_age(Some(60)).await.unwrap_err();
        *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
        let newest = signer.identity_doc().unwrap().unwrap();
        assert!(newest.version() > listing.version());
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        signer
            .revoke(removal.app_id, Some(removal.distrust_from), confirmed())
            .await
            .unwrap_err();
        assert_eq!(world.dispatch.identity_doc().unwrap().hash(), newest.hash());
        let older = older_removal_of(
            &world,
            &listing,
            removal.app_id,
            removal.distrust_from + 60_000,
        );
        let shown = if removes { &older } else { &listing };
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(shown.signed()).unwrap());
        signer.resume().await.unwrap();
        let left = if removes { &older } else { &newest };
        assert_eq!(world.published().unwrap().hash(), left.hash());
        assert!(!world.backup().revoked_apps().contains(&removal.app_id));
        assert!(signer.alerts().contains(&Alert::BackupNotWritten));
        *world.homeserver.failing_path.lock().unwrap() = None;
        signer.resume().await.unwrap();
        assert_eq!(world.published().unwrap().hash(), newest.hash());
        let backup = world.backup();
        assert_eq!(backup.identity_doc().hash(), newest.hash());
        assert!(backup.revoked_apps().contains(&removal.app_id));
        assert_eq!(backup.pending_distrust(), [removal], "removes {removes}");
    }
}

#[tokio::test]
async fn test_overwrite_time_the_dispatch_forgot_is_backed_up_with_nothing_owed() {
    // The Dispatch took the revocation of `a` at T1, and the backup revokes `a`, but no
    // version removes it yet. The Dispatch then forgets the revocation and serves `a` again,
    // so T1 becomes the time to distrust `a` from, in the records alone. The next run writes
    // the backup again with T1, though no backup was owed (Dispatch spec 12.2, 12.8).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    *world.homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    let revoked_at = world.dispatch.app(&id).revoked_at.unwrap();
    // Another version is delivered, which writes its backup and still lists `a`.
    signer.set_record_max_age(Some(60)).await.unwrap();
    assert!(world.backup().revoked_apps().contains(&id));
    assert!(world.backup().pending_distrust().is_empty());
    world.dispatch.forget_removal(id);
    world.clock.advance_ms(60_000);
    // Any step that reads the Dispatch's list finds it: this one changes nothing else.
    signer.end_staged_admission().await.unwrap();
    signer.resume().await.unwrap();
    let backup = world.backup();
    assert!(backup.identity_doc().listed_cert(&id).is_some());
    assert_eq!(
        backup.pending_distrust(),
        [RemovedApp {
            app_id: id,
            distrust_from: revoked_at,
        }]
    );
}
