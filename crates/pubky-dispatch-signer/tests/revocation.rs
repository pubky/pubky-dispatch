//! Revocations, departures and full-bundle requests against the scripted Dispatch (Dispatch spec
//! 12.2, 12.3; Dispatch wire 3.5, 7.4.11, 7.4.12): the Dispatch revoked first, the rotation's
//! bundles for the apps that stay, the version that removes the app at the Dispatch's time, the
//! record deleted and the App ID kept for good, a revocation or a departure completed at the
//! next run, and the parts a full-bundle request lacks.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::{Fault, FaultStore, MemoryStore, StateStore, WriteBatch};
use pubky_dispatch_client::testing::{
    DISPATCH_ORIGIN, Fault as DispatchFault, Router, ScriptedDispatch,
};
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::AppRequestStep;
use pubky_dispatch_core::records::{
    AppRecord, AppRecordBody, Enrollment, IDENTITY_PATH, IdentityDoc, KeyBundleContents, Limits,
    RemovedApp, RenewedCert, SIGNER_BACKUP_PATH, SignerBackup, SignerRecords, app_record_path,
};
use pubky_dispatch_signer::Alert;
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    ApprovedRequest, CertChange, KeyRecoveryConfirmed, RecordsDiscarded, Refusal, Signer,
    SignerError, SignerStatus, UserConfirmed,
};
use serde_json::Value;

const DAY_MS: u64 = 86_400_000;

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

/// The bundle parts the Dispatch holds for `app`, opened with its bundle secret.
fn opened(world: &World, app: &App) -> Vec<KeyBundleContents> {
    let id = app.keys.app_id_bytes();
    world
        .dispatch
        .bundle_parts_of(&id)
        .iter()
        .map(|part| {
            part.bundle
                .open(&world.key.public(), &id, &app.keys.bundle_secret())
                .unwrap()
        })
        .collect()
}

/// Whether `parts` give the identity's key of `scope` at `epoch`.
fn holds(world: &World, parts: &[KeyBundleContents], epoch: u64, scope: &str) -> bool {
    parts
        .iter()
        .any(|p| p.keys.get(epoch, scope) == Some(world.key.scope_key(epoch, scope)))
}

/// Whether `signer` refuses `app`'s request as a revoked or removed App ID (Dispatch wire 3.9
/// step 4), whether or not it is still listed.
fn refused_for_good(signer: &Signer, app: &App) -> bool {
    matches!(
        signer.review(&app.request, &app.auth),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }))
    )
}

/// Two apps, `a` and `b`, approved and joined.
async fn two_joined(world: &World, signer: &mut Signer) -> (App, App) {
    let a = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes", "notes_sync"],
        None,
        [9; 32],
    );
    let b = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    world.approve(signer, &a).await;
    world.approve(signer, &b).await;
    (a, b)
}

async fn signer_with_two_apps(world: &World) -> (Signer, App, [u8; 16]) {
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    (signer, a, id)
}

fn fail_record_deletion(world: &World, id: [u8; 16]) {
    world
        .homeserver
        .set(&app_record_path(&id), b"a's record".to_vec());
    *world.homeserver.failing_path.lock().unwrap() = Some(app_record_path(&id));
}

/// Change only the certificate lifetime. A shorter expiry closes its renewal at delivery
/// and a later expiry leaves it open until the app updates its record (Dispatch wire 3.8).
async fn renew_for_days(signer: &mut Signer, id: [u8; 16], days: u64) {
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + days * DAY_MS),
            },
        )
        .await
        .unwrap();
}

/// The app has one closed renewal and a subsequent open one (Dispatch wire 3.3).
async fn closed_then_open(signer: &mut Signer, id: [u8; 16]) -> RenewedCert {
    renew_for_days(signer, id, 30).await;
    renew_for_days(signer, id, 40).await;
    let doc = signer.identity_doc().unwrap().unwrap();
    let entries = &doc.body().renewed;
    assert_eq!(entries.len(), 2);
    assert!(entries[0].until.is_some());
    assert!(entries[1].until.is_none());
    entries[0]
}

#[tokio::test]
async fn test_revocation_removes_the_app_at_the_dispatchs_time_and_rotates() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world
        .homeserver
        .set(&app_record_path(&id), b"a's record".to_vec());
    world.clock.advance_ms(DAY_MS);
    let removing = signer.revoke(id, None, confirmed()).await.unwrap();
    // Revoked at the Dispatch first, then removed at that time with the data epoch raised
    // (Dispatch spec 12.2 steps 1 and 3).
    assert!(world.dispatch.app(&id).departed);
    assert!(removing.listed_cert(&id).is_none());
    assert_eq!(
        removing.body().removed,
        [RemovedApp {
            app_id: id,
            distrust_from: START_MS + DAY_MS,
        }]
    );
    assert_eq!(removing.data_epoch(), 2);
    assert_eq!(world.published().unwrap().signed(), removing.signed());
    // The app that stays holds the new epoch's key; the revoked one doesn't (step 2).
    assert!(holds(&world, &opened(&world, &b), 2, "notes"));
    assert!(!holds(&world, &opened(&world, &a), 2, "notes"));
    // Its record is gone, its grant is the user's to revoke, and its App ID stays refused.
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    assert!(
        signer
            .alerts()
            .contains(&Alert::GrantRevocationOwed { app_id: id })
    );
    assert!(refused_for_good(&signer, &a));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_revocation_takes_an_earlier_distrust_from_and_never_a_later_one() {
    for (picked, expected) in [
        (START_MS + DAY_MS - 3_600_000, START_MS + DAY_MS - 3_600_000),
        (START_MS + 2 * DAY_MS, START_MS + DAY_MS),
    ] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        world.clock.advance_ms(DAY_MS);
        let removing = signer
            .revoke(a.keys.app_id_bytes(), Some(picked), confirmed())
            .await
            .unwrap();
        assert_eq!(removing.body().removed[0].distrust_from, expected);
    }
}

#[tokio::test]
async fn test_revocation_retry_keeps_earliest_distrust_from() {
    let t0 = START_MS + DAY_MS / 2;
    let t1 = START_MS + 2 * DAY_MS;
    for (retry, expected) in [(None, t0), (Some(t1), t0), (Some(START_MS), START_MS)] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let app = App::new(&["notes"], None, [9; 32]);
        world.approve(&mut signer, &app).await;
        let id = app.keys.app_id_bytes();
        world.clock.advance_ms(DAY_MS);
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        signer.revoke(id, Some(t0), confirmed()).await.unwrap_err();
        let pending = signer
            .apps()
            .unwrap()
            .into_iter()
            .find(|app| app.app_id == id)
            .unwrap();
        assert_eq!(pending.distrust_from, Some(t0));

        let removing = signer.revoke(id, retry, confirmed()).await.unwrap();
        let local = signer
            .apps()
            .unwrap()
            .into_iter()
            .find(|app| app.app_id == id)
            .unwrap();
        assert_eq!(local.distrust_from, Some(expected));
        assert_eq!(
            removing.body().removed,
            [RemovedApp {
                app_id: id,
                distrust_from: expected,
            }]
        );
        assert_eq!(
            signer.identity_doc().unwrap().unwrap().signed(),
            removing.signed()
        );
        assert_eq!(world.published().unwrap().signed(), removing.signed());
    }
}

#[tokio::test]
async fn test_revocation_earlier_retry_after_signing_goes_into_the_next_version() {
    // The version removing the app is signed with the first time picked, but its delivery
    // fails. The user then picks an earlier time: the version in flow goes out as signed, and
    // the next one distrusts the app from the earlier time (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.clock.advance_ms(DAY_MS);
    let (first, earlier) = (START_MS + DAY_MS - 3_600_000, START_MS + DAY_MS / 2);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .revoke(id, Some(first), confirmed())
        .await
        .unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert_eq!(
        signer
            .revoke(id, Some(earlier), confirmed())
            .await
            .unwrap_err(),
        SignerError::Refused(Refusal::FlowInProgress)
    );
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        doc.body().removed,
        [RemovedApp {
            app_id: id,
            distrust_from: earlier,
        }]
    );
    // One rotation only: the removal's.
    assert_eq!(doc.data_epoch(), 2);
    assert_eq!(world.published().unwrap().signed(), doc.signed());
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    // Nothing more is owed.
    signer.run_due().await.unwrap();
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        doc.signed()
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_revocation_earlier_retry_goes_into_a_settings_version() {
    // As above, but a setting changes before the next run: the version it signs distrusts the
    // app from the earlier time already, and so does its backup (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _, id, _) = owing_an_earlier_time(&world, false).await;
    signer.set_record_max_age(Some(60)).await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        doc.body().removed,
        [RemovedApp {
            app_id: id,
            distrust_from: EARLIER,
        }]
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        doc.signed()
    );
    assert_eq!(world.backup().identity_doc().signed(), doc.signed());
}

#[tokio::test]
async fn test_revocation_correction_interrupted_restores_over_unusable_records() {
    // The version that only moves a removed app's time earlier is signed, and the process
    // stops right after it is stored, before its delivery. Records that lost their account
    // binding are restored over: the restore checks that version against its predecessor
    // and delivers it (Dispatch spec 12.2, 12.8).
    let mut stopped_in_flow = false;
    for n in 1..=8 {
        let world = World::new();
        let (signer, memory, id, _) = owing_an_earlier_time(&world, false).await;
        drop(signer);
        let kept = memory.clone();
        let store = Arc::new(FaultStore::new(memory, Fault::StopAfter(n)));
        let mut signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let _ = signer.run_due().await;
        drop(signer);
        let memory = kept;
        let ns = signer_namespace(&world.key.public());
        let Some(flow) = memory.get(&ns, b"flow").unwrap() else {
            continue;
        };
        let flow: Value = serde_json::from_slice(&flow).unwrap();
        if flow["Renew"]["batches"] != serde_json::json!([]) {
            continue;
        }
        stopped_in_flow = true;
        edit_record(&memory, &ns, b"state", |s| {
            s["newest"]["account"] = Value::Null
        });
        let restored = Box::pin(Signer::restore_over_unusable(
            world.env(memory.clone()),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed(),
        ))
        .await
        .unwrap();
        let doc = restored.identity_doc().unwrap().unwrap();
        assert_eq!(
            doc.body().removed,
            [RemovedApp {
                app_id: id,
                distrust_from: EARLIER,
            }]
        );
        assert_eq!(
            world.dispatch.identity_doc().unwrap().signed(),
            doc.signed()
        );
    }
    assert!(stopped_in_flow, "no stop left the correction's flow stored");
}

/// The removed app `i` that fills a version up to the size edge.
fn filler(i: usize) -> RemovedApp {
    RemovedApp {
        app_id: (0xf0_u128 << 120 | i as u128).to_be_bytes(),
        distrust_from: START_MS,
    }
}

/// A version after `base`, signed for `install` at version 99, whose own delivery takes
/// `PUT /identity`'s cap to the byte: the version after it, one digit longer, fits only
/// without an entry.
fn at_the_byte_edge(world: &World, base: &IdentityDoc, install: [u8; 16]) -> IdentityDoc {
    use pubky_dispatch_core::http::{IdentityDelivery, body_cap};
    let limit = body_cap("PUT", "/v1/id/identity").unwrap();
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
    let mut body = base.body().clone();
    body.version = 99;
    body.signer = install;
    let edge = |(fill, age, pending): (usize, u32, u32)| {
        let mut edge = body.clone();
        edge.removed.extend((0..fill).map(filler));
        edge.record_max_age = (age > 0).then(|| 10_u64.pow(age) - 1);
        if pending > 0 {
            edge.policy.connect_requests.max_pending = 10_u64.pow(pending) - 1;
        }
        edge
    };
    let (mut fits_in, mut over) = (0, limit / 64);
    while over - fits_in > 1 {
        let mid = (fits_in + over) / 2;
        if delivery(&edge((mid, 0, 0))) <= limit {
            fits_in = mid;
        } else {
            over = mid;
        }
    }
    let found = (fits_in - 3..=fits_in)
        .rev()
        .flat_map(|fill| (0..=15_u32).map(move |age| (fill, age)))
        .flat_map(|(fill, age)| (0..=15_u32).map(move |pending| (fill, age, pending)))
        .map(edge)
        .find(|edge| delivery(edge) == limit)
        .unwrap();
    IdentityDoc::sign(&world.key, found).unwrap()
}

#[tokio::test]
async fn test_revocation_correction_that_drops_closed_entries_is_repaired() {
    // `a`, removed with a closed renewal entry kept, then a version at the size edge, restored
    // in place. The records hold an earlier time for `a`, as a repair finds one: the version
    // that only moves it earlier is sized as a removal, and fits by dropping `a`'s closed
    // entry. The process stops once it is stored, before its delivery. Restoring over the
    // records rebuilds that version as it was signed, the entry dropped, and delivers it
    // (Dispatch spec 12.2, wire 3.3).
    let (earlier, first) = (START_MS + DAY_MS / 2, START_MS + DAY_MS - 3_600_000);
    let mut stopped_in_flow = false;
    let mut ran_to_end = false;
    for n in 1..=12 {
        // A run its store never stopped is the run every later stop would repeat.
        if ran_to_end {
            break;
        }
        let world = World::new();
        let (mut signer, memory) = world.enrolled().await;
        let (a, b) = two_joined(&world, &mut signer).await;
        let id = a.keys.app_id_bytes();
        let closed = closed_then_open(&mut signer, id).await;
        world.clock.advance_ms(DAY_MS);
        let removing = signer.revoke(id, Some(first), confirmed()).await.unwrap();
        assert!(removing.body().renewed.contains(&closed));
        let full = at_the_byte_edge(&world, &removing, signer.install_id());
        drop(signer);
        hold_as_own(&world, &memory, &full, Some(removing.hash()));
        let records = world.backup();
        let backup = SignerRecords::new(
            IdentityKey::from_secret(SECRET),
            full.clone(),
            records.account_created(),
            records.revoked_apps(),
            records.certs(),
            *records.limits(),
            records.bundle_parts(),
            Some(removing.hash()),
        )
        .unwrap();
        world.dispatch.deliver_identity(&full).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(full.signed()).unwrap());
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            serde_json::to_vec(&SignerBackup::seal(&world.key, &backup).unwrap()).unwrap(),
        );
        let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
            .await
            .unwrap();
        assert_eq!(
            signer.restore(confirmed()).await.unwrap().hash(),
            full.hash()
        );
        drop(signer);
        let ns = signer_namespace(&world.key.public());
        let picked = RemovedApp {
            app_id: id,
            distrust_from: earlier,
        };
        edit_record(&memory, &ns, b"state", |s| {
            s["earlier_distrust"] = serde_json::json!([picked])
        });
        let kept = memory.clone();
        let store = Arc::new(FaultStore::new(memory, Fault::StopAfter(n)));
        let mut signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let _ = signer.complete_removals().await;
        ran_to_end = !store.stopped();
        drop(signer);
        let memory = kept;
        let Some(flow) = memory.get(&ns, b"flow").unwrap() else {
            continue;
        };
        let flow: Value = serde_json::from_slice(&flow).unwrap();
        if flow["Renew"]["batches"] != serde_json::json!([]) {
            continue;
        }
        stopped_in_flow = true;
        edit_record(&memory, &ns, b"state", |s| {
            s["newest"]["account"] = Value::Null
        });
        let restored = Box::pin(Signer::restore_over_unusable(
            world.env(memory.clone()),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed(),
        ))
        .await
        .unwrap_or_else(|error| panic!("{n} {error:?}"));
        let doc = restored.identity_doc().unwrap().unwrap();
        assert!(doc.body().removed.contains(&picked), "{n}");
        assert!(!doc.body().renewed.contains(&closed), "{n}");
        assert_eq!(doc.version(), 100);
        assert!(doc.listed_cert(&b.keys.app_id_bytes()).is_some());
        assert_eq!(
            world.dispatch.identity_doc().unwrap().signed(),
            doc.signed()
        );
    }
    assert!(stopped_in_flow, "no stop left the correction's flow stored");
}

#[tokio::test]
async fn test_revocation_keeps_the_app_id_before_the_dispatch_answers() {
    // The Dispatch can't be reached: the revocation is kept, so the App ID is refused already,
    // and the next run sends it.
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(!world.dispatch.app(&id).departed);
    assert!(refused_for_good(&signer, &a));
    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
}

#[tokio::test]
async fn test_revocation_reaches_the_dispatch_while_an_alarm_holds_signing_back() {
    // The Dispatch went back: an alarm. The revocation still cuts the app off at the Dispatch,
    // which signs nothing new; the version that removes it waits for the alarm to be cleared.
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    let before = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&before).unwrap();
    let SignerError::Alarm(alarm) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    let current = signer.identity_doc().unwrap().unwrap();
    world.dispatch.deliver_identity(&current).unwrap();
    let sent = world.sent_docs().len();
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        SignerError::Alarm(alarm.clone())
    );
    assert!(world.dispatch.app(&id).departed);
    assert!(refused_for_good(&signer, &a));
    assert_eq!(world.sent_docs().len(), sent);
    // The user is told the app is cut off at the Dispatch and still listed.
    let pending = Alert::RevocationPending {
        app_id: id,
        at_dispatch: true,
    };
    assert!(signer.alerts().contains(&pending));
    // Cleared, the next run removes it, and the alert goes.
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert!(!signer.alerts().contains(&pending));
}

#[tokio::test]
async fn test_revocation_takes_the_dispatchs_time_not_the_signers_clock() {
    // The signer's clock runs ten hours ahead of the Dispatch's: `distrust_from` is the time
    // in the revocation's proof (Dispatch wire 7.4.12), and the backup keeps the App ID.
    // The apps are approved first, while the clocks agree: an approval needs them to.
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    drop(signer);
    let mut env = world.env(memory);
    env.clock = Arc::new(pubky_dispatch_client::clock::TestClock::new(
        START_MS + 10 * 3_600_000,
    ));
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.clock.advance_ms(DAY_MS);
    let removing = signer.revoke(id, None, confirmed()).await.unwrap();
    assert_eq!(removing.body().removed[0].distrust_from, START_MS + DAY_MS);
    assert!(world.backup().revoked_apps().contains(&id));
}

#[tokio::test]
async fn test_revocation_without_a_time_is_an_error_with_an_alert() {
    // A faulty Dispatch: the app is revoked already, so the answer carries no proof, and
    // `GET /apps` shows no time. The revocation isn't reported done, and the user is told.
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    world.dispatch.revoke(id).unwrap();
    world.dispatch.forget_removal_time(id);
    let error = signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(matches!(error, SignerError::InvalidData(_)), "{error:?}");
    assert!(
        signer
            .alerts()
            .contains(&Alert::RevocationUnconfirmed { app_id: id })
    );
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_some());
    assert!(refused_for_good(&signer, &a));
}

#[tokio::test]
async fn test_revocation_without_a_time_is_sent_again_when_the_dispatch_forgets_it() {
    // The Dispatch answered the revocation without a time, then serves the app again, as when
    // its database is set back. The next run revokes again, and removes the app at the new
    // proof's time.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.revoke(id).unwrap();
    world.dispatch.forget_removal_time(id);
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    world.dispatch.forget_removal(id);
    assert!(!world.dispatch.app(&id).departed);
    world.clock.advance_ms(DAY_MS);
    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + DAY_MS);
}

#[tokio::test]
async fn test_revocation_goes_out_when_the_backup_cant_be_read() {
    // The Homeserver is down, and the Dispatch's copy is this install's mark: no other install
    // took over there, so the revocation goes out. The removal waits for the Homeserver.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    *world.homeserver.down.lock().unwrap() = true;
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: true,
    }));
    *world.homeserver.down.lock().unwrap() = false;
    signer.run_due().await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
}

/// Two joined apps, then a Dispatch that goes back a version and still shows it: a rollback
/// alarm is due at the next read of its copy.
async fn rolled_back(world: &World) -> (Signer, App, App) {
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut signer).await;
    let before = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&before).unwrap();
    (signer, a, b)
}

/// A backup holding another install's newer version above `signer`'s newest, for its apps.
fn taken_over_backup(world: &World, signer: &Signer, apps: &[&App]) -> Vec<u8> {
    let newest = signer.identity_doc().unwrap().unwrap();
    let certs: Vec<_> = apps
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        world.other_install_version(&newest, [7; 16]),
        world.backup().account_created(),
        &[],
        &certs,
        Limits::default(),
        &[],
        Some(newest.hash()),
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

#[tokio::test]
async fn test_revocation_under_a_rollback_goes_out_whatever_the_backup_read() {
    // The Dispatch shows a rollback, so its copy confirms nothing, and the backup gives no
    // evidence either way: unreachable, missing, or not opening. The revocation goes out in
    // each case, since a take-over shows at the Dispatch first.
    for case in ["unreachable", "missing", "unopenable"] {
        let world = World::new();
        let (mut signer, a, _) = rolled_back(&world).await;
        let id = a.keys.app_id_bytes();
        match case {
            "unreachable" => *world.homeserver.down.lock().unwrap() = true,
            "missing" => {
                world
                    .homeserver
                    .files
                    .lock()
                    .unwrap()
                    .remove(SIGNER_BACKUP_PATH);
            }
            _ => world
                .homeserver
                .set(SIGNER_BACKUP_PATH, b"not a backup".to_vec()),
        }
        signer.revoke(id, None, confirmed()).await.unwrap_err();
        assert!(world.dispatch.app(&id).departed, "{case}");
    }
}

#[tokio::test]
async fn test_revocation_under_a_rollback_isnt_sent_when_the_backup_shows_a_take_over() {
    let world = World::new();
    let (mut signer, a, b) = rolled_back(&world).await;
    let id = a.keys.app_id_bytes();
    let backup = taken_over_backup(&world, &signer, &[&a, &b]);
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    assert!(!world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_revocation_isnt_sent_for_another_installs_document_at_the_in_flow_version() {
    // A version is in flow, not yet delivered, and the Dispatch holds another install's
    // document at that same version: it isn't the flow's own, so it took over, and no
    // revocation goes out.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    let newest = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&newest, [7; 16]))
        .unwrap();
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    assert!(!world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_revocation_isnt_sent_when_the_backup_shows_a_take_over() {
    // The Dispatch's copy is this install's mark, but the backup holds another install's newer
    // version: it took over, so no revocation goes out.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let newest = signer.identity_doc().unwrap().unwrap();
    let certs = [
        world.dispatch.app(&id).cert.unwrap(),
        world.dispatch.app(&b.keys.app_id_bytes()).cert.unwrap(),
    ];
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        world.other_install_version(&newest, [7; 16]),
        world.backup().account_created(),
        &[],
        &certs,
        Limits::default(),
        &[],
        Some(newest.hash()),
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    assert!(!world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_revocation_while_a_delivery_answer_is_lost_goes_out_and_the_flow_recovers() {
    // A version reached the Dispatch and its answer was lost. The Dispatch's copy is that
    // version, this install's own in its flow: the revocation goes out, the records aren't
    // taken as behind, and the next run finishes the flow and removes the app.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert!(!matches!(
        signer.status(),
        SignerStatus::RecordsBehind { .. }
    ));
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(doc.body().record_max_age, Some(86_400));
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_pending_revocation_on_the_error_path_with_a_lost_answer_goes_out() {
    // A revocation's first send failed, then a version's answer was lost, and the run's
    // re-delivery can't connect: the run's error path still revokes at the Dispatch, the
    // records aren't taken as behind, and the next run recovers.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.run_due().await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert!(!matches!(
        signer.status(),
        SignerStatus::RecordsBehind { .. }
    ));
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(doc.body().record_max_age, Some(86_400));
}

#[tokio::test]
async fn test_revocation_pending_isnt_at_the_dispatch_when_nothing_was_sent() {
    // The Dispatch can't be reached for the revocation, so it doesn't take it: the alert says
    // the Dispatch still serves the app.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(!world.dispatch.app(&id).departed);
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: false,
    }));
}

#[tokio::test]
async fn test_cooperative_closing_skips_a_cut_off_app() {
    // `a` was renewed and took its new certificate, so its renewal is closable; then its
    // revocation is kept but not yet at the Dispatch. Its renewal isn't closed: it goes with
    // the app when the app is removed.
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * DAY_MS),
    };
    signer.renew(id, change).await.unwrap();
    let new = world.dispatch.app(&id).renewed.unwrap();
    world.clock.advance_ms(3_600_000);
    let record = pubky_dispatch_core::records::AppRecord::sign(
        &a.keys,
        pubky_dispatch_core::records::AppRecordBody::new(&new, Vec::new(), START_MS + 3_600_000),
    )
    .unwrap();
    world
        .dispatch
        .app_op(
            &a.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(signer.complete_renewals().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_failing_record_delete_still_raises_the_grant_reminder() {
    // The record's deletion keeps failing: the grant reminder is raised all the same, the
    // run goes on, and the deletion stays owed until it succeeds.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    fail_record_deletion(&world, id);
    signer.revoke(id, None, confirmed()).await.unwrap();
    assert!(
        signer
            .alerts()
            .contains(&Alert::GrantRevocationOwed { app_id: id })
    );
    // Raised once for the owed deletion: cleared, it stays cleared while the deletion
    // keeps failing.
    let reminder = Alert::GrantRevocationOwed { app_id: id };
    signer
        .clear_alert(&occurrence(&signer, &reminder))
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_some());
    assert!(!signer.alerts().contains(&reminder));
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    assert!(!signer.alerts().contains(&reminder));
}

#[tokio::test]
async fn test_revocation_keeps_the_time_of_its_proof() {
    // The Dispatch takes the revocation, and the delivery that removes the app fails. The time
    // was kept from the revocation's proof: it stands even if the Dispatch's list later shows
    // none.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    world.clock.advance_ms(DAY_MS);
    world.dispatch.forget_removal_time(id);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(doc.body().removed[0].distrust_from, START_MS);
}

#[tokio::test]
async fn test_revocation_reaches_a_dispatch_that_still_shows_a_rollback() {
    // The Dispatch went back a version and still shows it when the revocation is asked: the
    // alarm doesn't stop the revocation, which signs nothing new.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    let before = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&before).unwrap();
    let error = signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(matches!(error, SignerError::Alarm(_)), "{error:?}");
    assert!(world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_revocation_isnt_sent_once_another_install_signs() {
    // The Dispatch holds a newer version another install signed: the old signer sends no
    // revocation, and stops as an install that isn't named.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    let newest = signer.identity_doc().unwrap().unwrap();
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&newest, [7; 16]))
        .unwrap();
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    assert!(!world.dispatch.app(&id).departed);
    signer.run_due().await.unwrap_err();
    assert!(!world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_revocation_pending_goes_to_the_dispatch_when_an_alarm_stops_the_run() {
    // A revocation's first send failed. Then the publication of a version finds another body
    // on the Homeserver: an alarm, which stops the run. The pending revocation still goes to
    // the Dispatch, which cuts the app off.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(!world.dispatch.app(&id).departed);
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let delivered = world.dispatch.identity_doc().unwrap();
    let mut body = delivered.body().clone();
    body.record_max_age = Some(7);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let error = signer.run_due().await.unwrap_err();
    assert!(matches!(error, SignerError::Alarm(_)), "{error:?}");
    assert!(world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_purge_doesnt_strand_the_record_cleanup() {
    // The removed app's record couldn't be deleted yet when its `removed` entry is purged: the
    // deletion still happens at a later run, and the grant reminder with it.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    fail_record_deletion(&world, id);
    signer.revoke(id, None, confirmed()).await.unwrap();
    let _ = signer.purge_removed(id).await;
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .body()
            .removed
            .is_empty()
    );
    assert!(world.homeserver.file(&app_record_path(&id)).is_some());
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    assert!(
        signer
            .alerts()
            .contains(&Alert::GrantRevocationOwed { app_id: id })
    );
}

#[tokio::test]
async fn test_revocation_during_a_flow_is_kept_and_completed_after_it() {
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        SignerError::Refused(Refusal::FlowInProgress)
    );
    assert!(refused_for_good(&signer, &a));
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(doc.body().record_max_age, Some(86_400));
}

#[tokio::test]
async fn test_revoked_app_gets_no_keys_even_while_the_dispatch_still_serves_it() {
    // The revocation hasn't reached the Dispatch, which still serves the app and would take
    // its part. A rotation and a full-bundle request give it nothing all the same: the
    // signer's records decide who is cut off (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let b_id = b.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(b_id, None, confirmed()).await.unwrap_err();
    assert!(!world.dispatch.app(&b_id).departed);
    let renewing = signer
        .renew(
            a.keys.app_id_bytes(),
            CertChange {
                scopes: Some(vec!["notes_sync".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(renewing.data_epoch(), 2);
    assert!(!holds(&world, &opened(&world, &b), 2, "notes"));
    world.dispatch.request_full_bundle(b_id);
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
    assert!(world.dispatch.bundle_parts_of(&b_id).is_empty());
}

#[tokio::test]
async fn test_removal_the_dispatch_reports_raises_an_alert_for_a_departure() {
    // The app left: the removal takes its departure time, and the user is told an app went
    // that this signer didn't revoke.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.clock.advance_ms(DAY_MS);
    world.dispatch.leave(id).unwrap();
    world.clock.advance_ms(DAY_MS);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + DAY_MS);
    assert!(signer.alerts().contains(&Alert::RemovedAtDispatch {
        app_id: id,
        left: true,
    }));
}

#[tokio::test]
async fn test_departure_keeps_its_time_after_a_later_delivery() {
    // The app leaves on day 1, and a version that still lists it is delivered on day 2, as the
    // Dispatch allows while the departure awaits its rotation (Dispatch wire 3.3). The removal is
    // distrusted from day 1, with no alert.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.clock.advance_ms(DAY_MS);
    world.dispatch.leave(id).unwrap();
    world.clock.advance_ms(DAY_MS);
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + DAY_MS);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RemovalTimeBounded { .. }))
    );
}

#[tokio::test]
async fn test_removal_time_before_the_app_was_listed_is_raised_to_its_listing() {
    // A faulty Dispatch reports a departure before the version that first listed the app: it
    // can't have left before it was listed, so the removal counts from the listing.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.clock.advance_ms(DAY_MS);
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.clock.set_ms(START_MS);
    world.dispatch.leave(id).unwrap();
    world.clock.set_ms(START_MS + 2 * DAY_MS);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + DAY_MS);
    assert!(signer.alerts().contains(&Alert::RemovalTimeBounded {
        app_id: id,
        reported: START_MS,
        distrust_from: START_MS + DAY_MS,
    }));
}

#[tokio::test]
async fn test_removal_time_in_the_future_is_lowered_to_the_answers_time() {
    // A faulty Dispatch reports a departure later than the answer that reports it: the removal
    // counts from the answer's time, so the app's later messages don't keep counting.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.clock.set_ms(START_MS + 5 * DAY_MS);
    world.dispatch.leave(id).unwrap();
    world.clock.set_ms(START_MS + DAY_MS);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + DAY_MS);
    assert!(signer.alerts().contains(&Alert::RemovalTimeBounded {
        app_id: id,
        reported: START_MS + 5 * DAY_MS,
        distrust_from: START_MS + DAY_MS,
    }));
}

#[tokio::test]
async fn test_renewal_of_a_cut_off_app_is_refused() {
    // The revocation is kept but hasn't reached the Dispatch: the app gets no new certificate
    // or key from a renewal either.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let sent = world.sent_docs().len();
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * DAY_MS),
    };
    assert_eq!(
        signer.renew(id, change).await.unwrap_err(),
        SignerError::Refused(Refusal::CutOff)
    );
    assert_eq!(world.sent_docs().len(), sent);
    assert!(world.dispatch.app(&id).renewed.is_none());
}

#[tokio::test]
async fn test_revocation_the_dispatch_refuses_doesnt_hold_back_the_run() {
    // `/revoke` keeps failing for `b`: it stays pending with its alert, while `a`'s departure
    // is still completed and the run goes on.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let (a_id, b_id) = (a.keys.app_id_bytes(), b.keys.app_id_bytes());
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(b_id, None, confirmed()).await.unwrap_err();
    let pending = Alert::RevocationPending {
        app_id: b_id,
        at_dispatch: false,
    };
    assert!(signer.alerts().contains(&pending));
    world.dispatch.leave(a_id).unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/revoke".into(),
        code: pubky_dispatch_core::http::ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&a_id).is_none());
    assert!(doc.listed_cert(&b_id).is_some());
    assert!(signer.alerts().contains(&pending));
    // Once the Dispatch takes it, the next run removes `b` and the alert goes.
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&b_id).is_none());
    assert!(!signer.alerts().contains(&pending));
}

#[tokio::test]
async fn test_full_bundle_request_refused_for_one_app_doesnt_hold_back_the_others() {
    // `a`'s renewal stored a newer certificate before it was given up, so the `cert.put` its
    // full-bundle answer needs is refused (`409`, Dispatch wire 6.2). `b`'s request is answered
    // all the same, and `a`'s isn't tried again until it asks anew.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let (a_id, b_id) = (a.keys.app_id_bytes(), b.keys.app_id_bytes());
    signer
        .renew(
            a_id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * DAY_MS),
            },
        )
        .await
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .renew(
            a_id,
            CertChange {
                scopes: Some(vec!["notes".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap_err();
    world.dispatch.request_full_bundle(a_id);
    world.dispatch.request_full_bundle(b_id);
    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&b_id).full_requested.is_none());
    assert!(world.dispatch.app(&a_id).full_requested.is_some());
    assert!(
        signer
            .alerts()
            .contains(&Alert::FullBundleRefused { app_id: a_id })
    );
    let sent = world.dispatch.applied().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.dispatch.applied().len(), sent);
}

#[tokio::test]
async fn test_revocation_refuses_an_app_that_isnt_listed() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let error = signer.revoke([1; 16], None, confirmed()).await.unwrap_err();
    assert_eq!(error, SignerError::Refused(Refusal::NotListed));
    assert!(world.dispatch.app(&[1; 16]).revoked_at.is_none());
}

#[tokio::test]
async fn test_revocation_drops_the_apps_undelivered_claim() {
    // `a`'s revocation stays pending at the Dispatch: its claim is gone at once and after a
    // reload, while `b`'s claim is kept and still released (Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let a = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    let b = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    let mut requests = Vec::new();
    for app in [&a, &b] {
        let review = signer.review(&app.request, &app.auth).unwrap();
        requests.push(signer.approve(review).await.unwrap().request);
    }
    let (a_request, b_request) = (requests[0], requests[1]);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer
        .revoke(a.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap_err();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&a.keys.app_id_bytes()).is_some());
    let check = |signer: &Signer| {
        assert!(!signer.holds_claim(&a_request).unwrap());
        assert!(signer.approved(&a_request).unwrap().is_none());
        assert!(signer.holds_claim(&b_request).unwrap());
        assert!(signer.approved(&b_request).unwrap().is_some());
    };
    check(&signer);
    drop(signer);
    let signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    check(&signer);
}

#[tokio::test]
async fn test_revocation_pending_in_loaded_records_holds_no_claim() {
    // Records loaded with a revocation asked for and the app's claim still in them, no write
    // since: the claim is never released, so none is held either (Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = signer.approve(review).await.unwrap().request;
    drop(signer);
    let ns = signer_namespace(&world.key.public());
    edit_record(&store, &ns, b"state", |s| {
        s["revoking"] = serde_json::json!([{
            "app_id": app.keys.app_id_bytes(),
            "distrust_from": null,
            "revoked_at": null,
            "taken_at": null,
        }]);
    });
    let signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert!(signer.approved(&request).unwrap().is_none());
    assert!(!signer.holds_claim(&request).unwrap());
}

#[tokio::test]
async fn test_revocation_loaded_records_that_never_release_hold_no_claim() {
    // Records loaded naming another install as the signer, or behind a newer version of
    // their own, with the app's claim still in them and no write since: these records never
    // release it, so none is held, nor after a run that writes nothing (Dispatch spec 4.3;
    // Dispatch wire 3.10.1).
    for edit in [
        (|s: &mut Value| s["managed_by"] = serde_json::to_value([7_u8; 16]).unwrap())
            as fn(&mut Value),
        |s: &mut Value| s["records_behind"] = serde_json::json!(9),
    ] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let app = App::new(&["notes"], None, [9; 32]);
        let review = signer.review(&app.request, &app.auth).unwrap();
        let request = signer.approve(review).await.unwrap().request;
        drop(signer);
        let ns = signer_namespace(&world.key.public());
        edit_record(&store, &ns, b"state", edit);
        let mut signer = Signer::open(world.env(store), world.keyring())
            .await
            .unwrap();
        assert!(signer.approved(&request).unwrap().is_none());
        assert!(!signer.holds_claim(&request).unwrap());
        let _ = signer.resume().await;
        assert!(!signer.holds_claim(&request).unwrap());
    }
}

#[tokio::test]
async fn test_revocation_keeps_the_claim_of_an_app_not_revoked() {
    // A revocation refused before anything is kept leaves every claim in place.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = signer.approve(review).await.unwrap().request;
    assert_eq!(
        signer.revoke([7; 16], None, confirmed()).await.unwrap_err(),
        Refusal::NotListed.into()
    );
    assert!(signer.holds_claim(&request).unwrap());
    assert!(signer.approved(&request).unwrap().is_some());
}

#[tokio::test]
async fn test_revocation_departure_drops_the_apps_claim_when_its_removal_isnt_delivered() {
    // The app joined without its claim reported delivered, then left at the Dispatch. The
    // version removing it isn't delivered: the app is cut off, and its claim goes with it at
    // once and after a reload (Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    world.join(&app, &approved);
    let id = app.keys.app_id_bytes();
    assert!(signer.holds_claim(&approved.request).unwrap());
    world.dispatch.leave(id).unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.complete_removals().await.unwrap_err();
    assert!(refused_for_good(&signer, &app));
    assert!(!signer.holds_claim(&approved.request).unwrap());
    assert!(signer.approved(&approved.request).unwrap().is_none());
    drop(signer);
    let signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert!(!signer.holds_claim(&approved.request).unwrap());
}

#[tokio::test]
async fn test_revocation_cut_short_is_completed_at_the_next_run() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert_eq!(doc.data_epoch(), 2);
    assert!(holds(&world, &opened(&world, &b), 2, "notes"));
}

#[tokio::test]
async fn test_revocation_survives_a_crash_at_every_commit() {
    // Under each fault the revocation is asked once and the store is reopened as a restarted
    // process finds it: the app is either never revoked at the Dispatch, or revoked and
    // removed, at the Dispatch's time for its revocation, and nothing is signed twice.
    let revoke = |fault| async move {
        let world = World::new();
        let (mut signer, memory) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        world.clock.advance_ms(DAY_MS);
        drop(signer);

        let store = Arc::new(FaultStore::new(memory, fault));
        let mut signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        let result = signer
            .revoke(a.keys.app_id_bytes(), None, confirmed())
            .await;
        (world, a, store, result)
    };
    let commits = {
        let (world, a, store, result) = revoke(Fault::None).await;
        let doc = result.unwrap();
        let id = a.keys.app_id_bytes();
        assert!(world.dispatch.app(&id).departed);
        assert!(doc.listed_cert(&id).is_none());
        store.commits()
    };
    assert!(commits > 0, "revoking an app must commit");

    for n in 1..=commits {
        for fault in [Fault::StopBefore(n), Fault::StopAfter(n)] {
            let (world, a, store, _) = revoke(fault).await;
            assert!(store.stopped(), "{fault:?} did not fire");
            let id = a.keys.app_id_bytes();
            world.clock.advance_ms(DAY_MS);
            let mut restarted = Signer::open(world.env(store.inner()), world.keyring())
                .await
                .unwrap();
            restarted
                .run_due()
                .await
                .unwrap_or_else(|e| panic!("{fault:?}: {e:?}"));
            let doc = restarted.identity_doc().unwrap().unwrap();
            let held = world.dispatch.app(&id);
            // Once the revocation was kept, its App ID is refused, and it reaches the Dispatch.
            let kept = refused_for_good(&restarted, &a);
            assert_eq!(held.departed, kept, "{fault:?}");
            if held.departed {
                assert_eq!(
                    doc.body().removed,
                    [RemovedApp {
                        app_id: id,
                        distrust_from: held.revoked_at.unwrap(),
                    }],
                    "{fault:?}"
                );
                assert!(doc.listed_cert(&id).is_none(), "{fault:?}");
            } else {
                assert!(doc.listed_cert(&id).is_some(), "{fault:?}");
            }
            assert_eq!(
                world.dispatch.identity_doc().unwrap().signed(),
                doc.signed(),
                "{fault:?}"
            );
            world.assert_no_version_sent_twice();
        }
    }
}

#[tokio::test]
async fn test_revocation_the_signer_didnt_ask_for_is_completed_at_the_next_run() {
    // The Dispatch shows a revocation the records don't: the next run removes the app too,
    // and keeps its App ID.
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    world.clock.advance_ms(DAY_MS);
    world.dispatch.revoke(id).unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, START_MS + DAY_MS);
    assert!(refused_for_good(&signer, &a));
    assert!(signer.alerts().contains(&Alert::RemovedAtDispatch {
        app_id: id,
        left: false,
    }));
}

#[tokio::test]
async fn test_departure_is_completed_at_the_next_run_from_its_time() {
    // An app leaves (Dispatch spec 12.3): the next run removes it with the departure time as
    // `distrust_from` and rotates, and the Dispatch no longer shows it awaiting its rotation.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let closed = closed_then_open(&mut signer, id).await;
    world.clock.advance_ms(DAY_MS);
    world.dispatch.leave(id).unwrap();
    world.clock.advance_ms(DAY_MS);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        doc.body().removed,
        [RemovedApp {
            app_id: id,
            distrust_from: START_MS + DAY_MS,
        }]
    );
    assert_eq!(doc.data_epoch(), 2);
    assert_eq!(doc.body().renewed, [closed]);
    assert!(holds(&world, &opened(&world, &b), 2, "notes"));
    assert!(refused_for_good(&signer, &a));
    // Nothing more is owed: a second run delivers nothing.
    let sent = world.sent_docs().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), sent);
}

/// `app` approved, its claim delivered, and not joined: the Dispatch lists it and holds no
/// record of it (Dispatch spec 12.1).
async fn approved_unjoined(signer: &mut Signer, app: &App) -> ApprovedRequest {
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    approved
}

/// A third app beside [`two_joined`]'s, of the keyed scope `notes`.
fn newcomer() -> App {
    App::with_keys(
        AppKeys::from_secrets([7; 32], [8; 32]),
        &["notes"],
        None,
        [11; 32],
    )
}

/// The writes sent since request `from`, each by the end of its path.
fn writes_since(world: &World, from: usize) -> Vec<String> {
    let requests = world.transport.requests();
    let writes = requests[from..].iter().filter(|r| r.method != "GET");
    writes
        .map(|r| r.path_and_query[r.path_and_query.rfind('/').unwrap()..].to_owned())
        .collect()
}

#[tokio::test]
async fn test_departure_rotation_gives_an_app_not_joined_yet_its_keys() {
    // An app is approved after another left, and the run right after the approval removes the
    // one that left with a rotation: the new app, which hasn't joined yet, is one that remains
    // (Dispatch spec 12.2 step 2). It joins later and finds its part stored, with no run of
    // the signer in between.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, c) = two_joined(&world, &mut signer).await;
    let b = newcomer();
    world.dispatch.leave(a.keys.app_id_bytes()).unwrap();
    let approved = approved_unjoined(&mut signer, &b).await;
    let sent = world.transport.requests().len();
    signer.run_due().await.unwrap();
    // One batch holds both parts, sent before the version that makes the epoch current
    // (Dispatch spec 12.2 steps 2 and 3).
    assert_eq!(writes_since(&world, sent), ["/ops", "/identity"]);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.data_epoch(), 2);
    assert!(doc.listed_cert(&b.keys.app_id_bytes()).is_some());

    world.join(&b, &approved);
    let from_approval = world.approval_keys.lock().unwrap()[&b.keys.app_id_bytes()].clone();
    assert_eq!(
        from_approval.get(1, "notes"),
        Some(world.key.scope_key(1, "notes"))
    );
    assert_eq!(from_approval.get(2, "notes"), None);
    assert!(holds(&world, &opened(&world, &c), 2, "notes"));
    assert!(!holds(&world, &opened(&world, &a), 2, "notes"));
    assert!(holds(&world, &opened(&world, &b), 2, "notes"));
}

#[tokio::test]
async fn test_revocation_rotation_skips_an_app_not_joined_whose_certificate_expired() {
    // The Dispatch shows no expiry for an app without a record, so the certificate it would
    // join with is judged by the Dispatch's time, the device clock a few minutes behind it: just
    // before its expiry the app gets its part, just past it none (Dispatch wire 3.8).
    for (past, given) in [(false, true), (true, false)] {
        let world = World::new();
        let (mut signer, memory) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        let b = newcomer();
        approved_unjoined(&mut signer, &b).await;
        drop(signer);
        let now = if past {
            EXPIRY_MS + 60_000
        } else {
            EXPIRY_MS - 60_000
        };
        world.clock.set_ms(now);
        let mut signer = with_device_clock(&world, memory, now - 180_000).await;
        let removing = signer
            .revoke(a.keys.app_id_bytes(), None, confirmed())
            .await
            .unwrap();
        assert_eq!(removing.data_epoch(), 2);
        assert_eq!(
            holds(&world, &opened(&world, &b), 2, "notes"),
            given,
            "past its expiry: {past}"
        );
    }
}

#[tokio::test]
async fn test_revoked_app_not_joined_yet_gets_no_keys() {
    // A revocation asked for that hasn't reached the Dispatch, which still lists the app as
    // current: the rotation of another app's reduction gives it nothing, nor does its own
    // removal's once the Dispatch took it (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, c) = two_joined(&world, &mut signer).await;
    let b = newcomer();
    let b_id = b.keys.app_id_bytes();
    approved_unjoined(&mut signer, &b).await;
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(b_id, None, confirmed()).await.unwrap_err();
    let renewing = signer
        .renew(
            a.keys.app_id_bytes(),
            CertChange {
                scopes: Some(vec!["notes_sync".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(renewing.data_epoch(), 2);
    assert!(renewing.listed_cert(&b_id).is_some());
    assert!(holds(&world, &opened(&world, &c), 2, "notes"));
    assert!(world.dispatch.bundle_parts_of(&b_id).is_empty());
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.lists_removed(&b_id));
    assert_eq!(doc.data_epoch(), 3);
    assert!(holds(&world, &opened(&world, &c), 3, "notes"));
    assert_eq!(key_bundle_puts(&world, &b_id), 0);
}

#[tokio::test]
async fn test_departure_rotation_cut_short_gives_an_app_not_joined_yet_its_keys() {
    // The rotation stops before its batch, after it with the answer lost, or before its
    // delivery, and is resumed before or after the new app joins: the signed batch goes again
    // as it is, and the app holds its keys either way (Dispatch wire 3.5 "Parts").
    let unreachable = |path: &str| DispatchFault::Unreachable {
        path: path.into(),
        after: 0,
    };
    let lost = |path: &str| DispatchFault::LoseAnswer { path: path.into() };
    let cuts = [
        unreachable("/ops"),
        lost("/ops"),
        unreachable("/identity"),
        lost("/identity"),
    ];
    for cut in cuts {
        for joins_first in [false, true] {
            let world = World::new();
            let (mut signer, store) = world.enrolled().await;
            let (a, c) = two_joined(&world, &mut signer).await;
            let b = newcomer();
            world.dispatch.leave(a.keys.app_id_bytes()).unwrap();
            let approved = approved_unjoined(&mut signer, &b).await;
            world.dispatch.fail_next(cut.clone());
            signer.run_due().await.unwrap_err();
            drop(signer);
            if joins_first {
                world.join(&b, &approved);
            }
            let mut signer = Signer::open(world.env(store), world.keyring())
                .await
                .unwrap();
            signer.resume().await.unwrap();
            let doc = signer.identity_doc().unwrap().unwrap();
            assert_eq!(doc.data_epoch(), 2);
            if !joins_first {
                world.join(&b, &approved);
            }
            let parts = opened(&world, &b);
            assert_eq!(parts.len(), 1, "{cut:?}, joins first: {joins_first}");
            assert_eq!((parts[0].first_epoch, parts[0].last_epoch), (2, 2));
            assert!(holds(&world, &parts, 2, "notes"));
            assert!(holds(&world, &opened(&world, &c), 2, "notes"));
            assert!(!holds(&world, &opened(&world, &a), 2, "notes"));
            world.assert_no_version_sent_twice();
        }
    }
}

#[tokio::test]
async fn test_given_up_epoch_completed_gives_an_app_not_joined_yet_its_keys() {
    // A reduction's rotation was given up, so epoch 2's keys went out while the version stays
    // at epoch 1, which the new app's approval carries. The next removal completes epoch 2,
    // then rotates to 3: the app gets a part for each (Dispatch spec 3.2, 3.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, c) = two_joined(&world, &mut signer).await;
    give_up_a_reduction(&world, &mut signer, &c).await;
    let b = newcomer();
    let b_id = b.keys.app_id_bytes();
    let approved = approved_unjoined(&mut signer, &b).await;
    assert_eq!(signer.identity_doc().unwrap().unwrap().data_epoch(), 1);
    world.dispatch.leave(a.keys.app_id_bytes()).unwrap();
    signer.run_due().await.unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().data_epoch(), 3);
    world.join(&b, &approved);
    let parts = opened(&world, &b);
    let ranges: Vec<_> = parts
        .iter()
        .map(|p| (p.first_epoch, p.last_epoch))
        .collect();
    assert_eq!(ranges, [(2, 2), (3, 3)]);
    assert!((2..=3).all(|epoch| holds(&world, &parts, epoch, "notes")));
    assert_eq!(key_bundle_puts(&world, &b_id), 2);
}

#[tokio::test]
async fn test_revocation_completes_a_given_up_epoch_first() {
    // A reduction's rotation is given up after its batches, so epoch 2's keys went out. The
    // revocation completes epoch 2 in a version of its own, then rotates to 3 (Dispatch spec
    // 3.2, 3.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .renew(
            b.keys.app_id_bytes(),
            CertChange {
                scopes: Some(vec!["notes_tags".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap_err();
    let removing = signer
        .revoke(b.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    assert_eq!(removing.data_epoch(), 3);
    let completed = world
        .sent_docs()
        .into_iter()
        .find(|d| d.version() + 1 == removing.version())
        .unwrap();
    assert_eq!(completed.data_epoch(), 2);
    // `a` holds epoch 1 from its approval, and epochs 2 and 3 from the stored parts.
    assert!((2..=3).all(|epoch| holds(&world, &opened(&world, &a), epoch, "notes")));
}

#[tokio::test]
async fn test_revocation_record_cleanup_waits_for_the_homeserver() {
    // The record deletion fails: the removal stands, and the deletion is done at the next
    // run.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    fail_record_deletion(&world, id);
    // The removal is done; only the record's deletion waits.
    signer.revoke(id, None, confirmed()).await.unwrap();
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(world.homeserver.file(&app_record_path(&id)).is_some());
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(world.homeserver.file(&app_record_path(&id)).is_none());
    assert_eq!(
        world.published().unwrap().signed(),
        world.dispatch.identity_doc().unwrap().signed()
    );
}

#[tokio::test]
async fn test_purge_removed_drops_the_entry_and_keeps_the_app_id() {
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    let closed = closed_then_open(&mut signer, id).await;
    let removed = signer.revoke(id, None, confirmed()).await.unwrap();
    assert_eq!(removed.body().renewed, [closed]);
    assert!(
        world
            .backup()
            .certs()
            .iter()
            .any(|cert| cert.hash() == closed.cert)
    );
    let purged = signer.purge_removed(id).await.unwrap();
    assert!(purged.body().removed.is_empty());
    assert!(purged.body().renewed.is_empty());
    assert!(
        !world
            .backup()
            .certs()
            .iter()
            .any(|cert| cert.hash() == closed.cert)
    );
    assert!(refused_for_good(&signer, &a));
    assert_eq!(
        signer.purge_removed(id).await.unwrap_err(),
        SignerError::Refused(Refusal::NotRemoved)
    );
}

/// Change one saved record while the signer is closed (Dispatch spec 12.8).
fn edit_record(store: &MemoryStore, ns: &str, key: &[u8], edit: impl FnOnce(&mut Value)) {
    let mut record = serde_json::from_slice(&store.get(ns, key).unwrap().unwrap()).unwrap();
    edit(&mut record);
    let mut batch = WriteBatch::new();
    batch
        .put(ns, key, serde_json::to_vec(&record).unwrap())
        .unwrap();
    store.commit(batch).unwrap();
}

#[tokio::test]
async fn test_removal_restore_keeps_the_same_closures_at_the_size_limit() {
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let mut ids = [a.keys.app_id_bytes(), b.keys.app_id_bytes()];
    ids.sort();
    let [lower, higher] = ids;
    let survivor = App::with_keys(
        AppKeys::from_secrets([7; 32], [8; 32]),
        &["notes"],
        None,
        [11; 32],
    );
    world.approve(&mut signer, &survivor).await;
    renew_for_days(&mut signer, survivor.keys.app_id_bytes(), 60).await;
    renew_for_days(&mut signer, higher, 60).await;
    world.clock.advance_ms(DAY_MS);
    let cert = world
        .dispatch
        .app(&survivor.keys.app_id_bytes())
        .renewed
        .unwrap();
    let record = AppRecord::sign(
        &survivor.keys,
        AppRecordBody::new(&cert, Vec::new(), START_MS + DAY_MS),
    )
    .unwrap();
    world
        .dispatch
        .app_op(
            &survivor.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    renew_for_days(&mut signer, higher, 50).await;
    renew_for_days(&mut signer, lower, 60).await;
    renew_for_days(&mut signer, lower, 50).await;
    world.clock.advance_ms(DAY_MS);
    renew_for_days(&mut signer, lower, 40).await;
    let parent = signer.revoke(lower, None, confirmed()).await.unwrap();
    drop(signer);

    // Only two closures must go: the oldest eligible one, then the lower hash of the
    // lower App ID at the tied time. The surviving app keeps even its oldest closure.
    let mut expected = parent.body().clone();
    let entries = &expected.renewed;
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[2].until, entries[3].until);
    assert_eq!(entries[3].until, entries[4].until);
    assert!(entries[1].until < entries[2].until && entries[4].until < entries[5].until);
    let dropped = [entries[1].cert, entries[3].cert.min(entries[4].cert)];
    expected.renewed.retain(|r| !dropped.contains(&r.cert));
    expected.version += 1;
    expected.data_epoch += 1;
    expected.apps.retain(|r| r.app_id != higher);
    expected.removed.push(RemovedApp {
        app_id: higher,
        distrust_from: START_MS + 2 * DAY_MS,
    });
    let signed = IdentityDoc::sign(&world.key, expected.clone()).unwrap();

    // Fill the enrollment with purged IDs until the conservatively priced subset fits with
    // headroom, but cannot carry one more closure (Dispatch wire 3.3, 3.7, 7.1).
    let mut priced_expected = expected.clone();
    priced_expected.version = pubky_dispatch_core::json::MAX_INT;
    priced_expected.data_epoch = pubky_dispatch_core::json::MAX_INT;
    let priced_signed = IdentityDoc::sign(&world.key, priced_expected).unwrap();
    let mut reserved = vec![survivor.keys.app_id_bytes(), lower, higher];
    reserved.extend((0..7_000_u128).map(u128::to_be_bytes));
    let limit = pubky_dispatch_core::http::body_cap("POST", "/v1/enroll").unwrap();
    let lengths: Vec<_> = (ids.len() + 1..=reserved.len()).collect();
    let fits = lengths.partition_point(|&n| {
        Enrollment::max_request_len(
            &expected.policy,
            Some(priced_signed.signed()),
            &reserved[..n],
        )
        .unwrap()
            + 16
            <= limit
    });
    assert!(fits > 0 && fits < lengths.len());
    let mut tombstones = vec![lower];
    tombstones.extend_from_slice(&reserved[3..lengths[fits - 1]]);
    let ns = signer_namespace(&world.key.public());
    edit_record(&store, &ns, b"state", |s| {
        s["tombstones"] = serde_json::json!(tombstones)
    });
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    world.dispatch.leave(higher).unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.complete_removals().await.unwrap_err();
    drop(signer);

    // The original signed successor is owed. Restore reconstructs it from the predecessor
    // and rejects even a valid signature over the wrong retained history (Dispatch spec 12.8).
    let flow: Value = serde_json::from_slice(&store.get(&ns, b"flow").unwrap().unwrap()).unwrap();
    assert_eq!(
        flow["Renew"]["doc"],
        serde_json::to_value(signed.signed()).unwrap()
    );
    edit_record(&store, &ns, b"state", |s| {
        s["newest"]["account"] = Value::Null
    });
    let mut shorter = expected;
    shorter.renewed.pop();
    let wrong = IdentityDoc::sign(&world.key, shorter).unwrap();
    edit_record(&store, &ns, b"flow", |f| {
        f["Renew"]["doc"] = serde_json::json!(wrong.signed())
    });
    let restore = || {
        Signer::restore_over_unusable(
            world.env(store.clone()),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed(),
        )
    };
    assert_eq!(
        Box::pin(restore()).await.unwrap_err(),
        Refusal::FlowInProgress.into()
    );
    edit_record(&store, &ns, b"flow", |f| *f = flow);
    let restored = Box::pin(restore()).await.unwrap();
    assert_eq!(
        restored.identity_doc().unwrap().unwrap().signed(),
        signed.signed()
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        signed.signed()
    );
    assert!(
        restored
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::IdentityNearLimit { .. }))
    );
}

#[tokio::test]
async fn test_full_bundle_request_gets_every_epoch_and_the_listed_certificate() {
    // `a` is renewed, and its record still carries the earlier certificate. A later
    // rotation's prune lets the signer forget the part it stored for `a`, once `a` passed it,
    // so it can't tell what `a` holds. `a` asks for its full bundle: the signer stores the
    // listed certificate again with `cert.put`, then the parts for every epoch (Dispatch wire
    // 3.5 "Full bundles on request").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let extend = || CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * DAY_MS),
    };
    signer.renew(id, extend()).await.unwrap();
    signer.renew(b.keys.app_id_bytes(), extend()).await.unwrap();
    let listed = signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .listed_cert(&id)
        .unwrap();
    let cert_puts = |world: &World| {
        world
            .dispatch
            .applied()
            .iter()
            .filter(|op| {
                matches!(&op.body().kind, OpKind::CertPut { target_app_id, .. } if *target_app_id == id)
            })
            .count()
    };
    let before = cert_puts(&world);
    world.dispatch.request_full_bundle(id);
    signer.run_due().await.unwrap();
    assert_eq!(cert_puts(&world), before + 1);
    assert!(world.dispatch.app(&id).full_requested.is_none());
    let parts = opened(&world, &a);
    assert!(parts.iter().any(|p| p.cert == listed));
    assert!(holds(&world, &parts, 1, "notes"));
    // The backup lists the parts, at the same version.
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(world.backup().identity_doc().signed(), newest.signed());
    // Answered, nothing more is sent.
    let sent = world.dispatch.applied().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.dispatch.applied().len(), sent);
}

#[tokio::test]
async fn test_full_bundle_request_after_the_approval_stores_every_epoch() {
    // The approval's bundle came in its claim, not as stored parts, so the signer can't tell
    // what the app holds: it stores every epoch, once (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    assert!(world.dispatch.bundle_parts_of(&id).is_empty());
    world.dispatch.request_full_bundle(id);
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [id]);
    assert!(holds(&world, &opened(&world, &a), 1, "notes"));
    assert!(world.dispatch.app(&id).full_requested.is_none());
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_revocation_of_an_app_whose_certificate_lapsed_isnt_unconfirmed() {
    // The Dispatch couldn't take the revocation of `a`, whose certificate merely lapsed: `a` is
    // still current in spec 3.4's sense, so this isn't a Dispatch showing no time for a removal.
    // The revocation stays pending, with no `RevocationUnconfirmed`, and the next run sends it.
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.clock.advance_ms(800 * DAY_MS);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/revoke".into(),
        code: pubky_dispatch_core::http::ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(
        !signer
            .alerts()
            .contains(&Alert::RevocationUnconfirmed { app_id: id })
    );
    assert!(signer.alerts().iter().any(|alert| matches!(
        alert,
        Alert::RevocationPending { app_id, at_dispatch: false } if *app_id == id
    )));
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    let _ = signer.run_due().await;
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert!(doc.body().removed.iter().any(|r| r.app_id == id));
    assert!(
        !signer
            .alerts()
            .contains(&Alert::RevocationUnconfirmed { app_id: id })
    );
}

#[tokio::test]
async fn test_revocation_rotation_serves_apps_by_the_dispatchs_time() {
    // The device clock runs past the other app's certificate's expiry, the Dispatch's time
    // doesn't: the revocation's rotation still gives it the new epoch's keys (Dispatch wire 3.8).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    drop(signer);
    let mut env = world.env(memory);
    env.clock = Arc::new(pubky_dispatch_client::clock::TestClock::new(
        START_MS + 400 * DAY_MS,
    ));
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let removing = signer
        .revoke(a.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    assert_eq!(removing.data_epoch(), 2);
    assert!(holds(&world, &opened(&world, &b), 2, "notes"));
}

/// A signer for `world` on `memory` whose device clock reads `device_ms`, while the Dispatch
/// keeps `world`'s clock.
async fn with_device_clock(world: &World, memory: Arc<MemoryStore>, device_ms: u64) -> Signer {
    let mut env = world.env(memory);
    env.clock = Arc::new(pubky_dispatch_client::clock::TestClock::new(device_ms));
    Signer::open(env, world.keyring()).await.unwrap()
}

/// The default certificate lifetime, 365 days (Dispatch wire 3.1): the apps' certificates,
/// issued at the start, expire then.
const EXPIRY_MS: u64 = START_MS + 365 * DAY_MS;

#[tokio::test]
async fn test_revocation_rotation_skips_an_app_expired_by_the_dispatchs_time() {
    // Just past the other app's expiry by the Dispatch's time, with the device clock a few
    // minutes behind, within the tolerance: the Dispatch doesn't serve it, so the rotation gives
    // it no part (Dispatch wire 3.8).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    drop(signer);
    world.clock.set_ms(EXPIRY_MS + 60_000);
    let mut signer = with_device_clock(&world, memory, EXPIRY_MS - 120_000).await;
    signer
        .revoke(a.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    assert!(!holds(&world, &opened(&world, &b), 2, "notes"));
}

#[tokio::test]
async fn test_full_bundle_request_is_judged_on_the_dispatchs_time() {
    // The device clock runs past the app's certificate's expiry, the Dispatch's time doesn't:
    // the app is served, and its full bundle stored. Just past its expiry by the Dispatch's
    // time, with the device clock a few minutes behind, it isn't (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    drop(signer);
    let id = a.keys.app_id_bytes();
    world.dispatch.request_full_bundle(id);
    let mut signer = with_device_clock(&world, memory.clone(), EXPIRY_MS + DAY_MS).await;
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [id]);
    drop(signer);

    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    drop(signer);
    let id = a.keys.app_id_bytes();
    world.dispatch.request_full_bundle(id);
    world.clock.set_ms(EXPIRY_MS + 60_000);
    let mut signer = with_device_clock(&world, memory, EXPIRY_MS - 120_000).await;
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
    assert!(world.dispatch.app(&id).full_requested.is_some());
}

#[tokio::test]
async fn test_owed_record_cleanup_waits_for_a_fresh_check() {
    // A removed app's record deletion is owed; another install delivers behind this one's
    // back. The next run checks the copies before deleting: it finds the other install
    // signing, and leaves the deletion to it (Dispatch spec 4.3, 12.2 step 4).
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    fail_record_deletion(&world, id);
    signer.revoke(id, None, confirmed()).await.unwrap();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let other = world.other_install_version(&signer.identity_doc().unwrap().unwrap(), [9; 16]);
    world.dispatch.deliver_identity(&other).unwrap();
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::NotNamed { install: [9; 16] }
    );
    assert!(world.homeserver.file(&app_record_path(&id)).is_some());
}

#[tokio::test]
async fn test_revocation_checks_the_dispatch_again_after_completing_a_given_up_epoch() {
    // The revocation completes a given-up epoch in a version of its own, then another
    // install delivers the next version before the rotation goes out. The rotation's batches
    // check the Dispatch before each one (`send_renewal`): the other install is named, and
    // nothing more is sent, no batch and no version (Dispatch spec 4.3, 3.2).
    use pubky_dispatch_client::transport::MockTransport;
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (_, b) = two_joined(&world, &mut signer).await;
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .renew(
            b.keys.app_id_bytes(),
            CertChange {
                scopes: Some(vec!["notes_tags".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap_err();
    drop(signer);
    let dispatch = Arc::clone(&world.dispatch);
    let key = IdentityKey::from_secret(world.key.secret_bytes());
    let other = [7; 16];
    let delivered = Arc::new(std::sync::Mutex::new(false));
    // The writes sent once the other install delivered.
    let after = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writes = Arc::clone(&after);
    let transport = Arc::new(MockTransport::with_handler(move |request| {
        let mut delivered = delivered.lock().unwrap();
        if *delivered && request.method != "GET" {
            writes
                .lock()
                .unwrap()
                .push(format!("{} {}", request.method, request.path_and_query));
        }
        let answer = dispatch.handle(request);
        if request.method == "PUT" && request.path_and_query.ends_with("/identity") && !*delivered {
            // Right after the completing version lands, the other install delivers.
            *delivered = true;
            let mark = dispatch.identity_doc().unwrap();
            let mut body = mark.body().clone();
            body.version += 1;
            body.signer = other;
            dispatch
                .deliver_identity(&IdentityDoc::sign(&key, body).unwrap())
                .unwrap();
        }
        answer
    }));
    let mut env = world.env(store);
    env.transport = transport;
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let error = signer
        .revoke(b.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: other }, "{error:?}");
    assert_eq!(world.dispatch.identity_doc().unwrap().body().signer, other);
    assert_eq!(
        *after.lock().unwrap(),
        Vec::<String>::new(),
        "nothing more signed"
    );
}

#[tokio::test]
async fn test_full_bundle_request_is_answered_though_the_stored_parts_cover_every_epoch() {
    // `a`'s renewal stored its full bundle, so the parts at the Dispatch already cover every
    // epoch for its listed certificate. `a` asks all the same, as an app that lost its copy
    // does: the signer stores every epoch again, which clears the request (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * DAY_MS),
            },
        )
        .await
        .unwrap();
    let current = signer.identity_doc().unwrap().unwrap().data_epoch();
    assert_eq!(world.dispatch.bundles_of(&id), [(1, current)]);
    let stored = world.dispatch.bundle_parts_of(&id);
    world.dispatch.request_full_bundle(id);
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [id]);
    assert!(world.dispatch.app(&id).full_requested.is_none());
    assert_ne!(world.dispatch.bundle_parts_of(&id), stored, "stored again");
    assert!(holds(&world, &opened(&world, &a), 1, "notes"));
    // Answered, nothing more is sent.
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
}

fn key_bundle_puts(world: &World, id: &[u8; 16]) -> usize {
    world
        .dispatch
        .applied()
        .iter()
        .filter(
            |op| matches!(&op.body().kind, OpKind::KeyBundlePut(put) if put.target_app_id == *id),
        )
        .count()
}

#[tokio::test]
async fn test_full_bundle_request_at_epoch_two_holds_every_epoch_from_one() {
    // A removal rotated the data epoch past 1, and the catch-up stored `a`'s part for the
    // new epoch alone. `a` asks: one range from epoch 1 to the current one, every epoch of
    // both its scopes and no other scope, the request cleared, and the backup records what
    // the Dispatch holds (Dispatch wire 3.5 "Full bundles on request").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    signer
        .revoke(b.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    let current = signer.identity_doc().unwrap().unwrap().data_epoch();
    assert!(current >= 2, "epoch {current}");
    world.dispatch.request_full_bundle(id);
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [id]);
    assert!(world.dispatch.app(&id).full_requested.is_none(), "cleared");
    assert_eq!(world.dispatch.bundles_of(&id), [(1, current)]);
    let parts = opened(&world, &a);
    for epoch in 1..=current {
        assert!(holds(&world, &parts, epoch, "notes"), "notes at {epoch}");
        assert!(
            holds(&world, &parts, epoch, "notes_sync"),
            "notes_sync at {epoch}"
        );
    }
    // Only the listed certificate's scopes.
    assert!(parts.iter().all(|p| {
        p.keys
            .keys
            .iter()
            .all(|k| k.scope == "notes" || k.scope == "notes_sync")
    }));
    // The signer's record and its backup say what the Dispatch holds.
    let backup = world.backup();
    let recorded: Vec<(u64, u64)> = backup
        .bundle_parts()
        .iter()
        .filter(|p| p.app_id == id)
        .map(|p| (p.first_epoch, p.last_epoch))
        .collect();
    assert_eq!(recorded, [(1, current)]);
}

#[tokio::test]
async fn test_full_bundle_second_request_replaces_the_first() {
    // Two requests, each answered with a full bundle: the second's parts replace the first's,
    // one range, the request cleared (Dispatch wire 3.5, 6.2).
    let world = World::new();
    let (mut signer, a, id) = signer_with_two_apps(&world).await;
    world.dispatch.request_full_bundle(id);
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [id]);
    let first = world.dispatch.bundle_parts_of(&id);
    world.dispatch.request_full_bundle(id);
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [id]);
    let second = world.dispatch.bundle_parts_of(&id);
    assert_ne!(first, second);
    assert_eq!(world.dispatch.bundles_of(&id).len(), 1);
    assert!(world.dispatch.app(&id).full_requested.is_none());
    assert!(holds(&world, &opened(&world, &a), 1, "notes"));
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_full_bundle_lost_answer_is_resumed_with_the_same_parts() {
    // The batch lands and its answer is lost: the flow keeps the signed parts, and the next
    // run sends the same bytes, which the Dispatch takes as stored once (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.request_full_bundle(id);
    let before = key_bundle_puts(&world, &id);
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/ops".into(),
    });
    signer.serve_full_bundles().await.unwrap_err();
    let landed = world.dispatch.bundle_parts_of(&id);
    assert_eq!(key_bundle_puts(&world, &id), before + landed.len());
    // A later run: the flow goes first, with the same bytes.
    assert!(
        signer.serve_full_bundles().await.is_err(),
        "a flow in progress"
    );
    signer.resume().await.unwrap();
    assert_eq!(
        world.dispatch.bundle_parts_of(&id),
        landed,
        "the same parts"
    );
    assert_eq!(
        key_bundle_puts(&world, &id),
        before + landed.len(),
        "stored once"
    );
    assert!(world.dispatch.app(&id).full_requested.is_none());
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
}

/// How many `POST /ops` the Dispatch got so far.
fn ops_sent(world: &World) -> usize {
    world
        .transport
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path_and_query.ends_with("/ops"))
        .count()
}

#[tokio::test]
async fn test_full_bundle_request_of_an_app_that_left_is_skipped_quietly() {
    // `b` left, and the signer hasn't processed the departure yet: the Dispatch shows it not
    // current. Its request is skipped: nothing is sent, and no refusal is raised (Dispatch wire
    // 3.5, 7.4.12).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (_, b) = two_joined(&world, &mut signer).await;
    let b_id = b.keys.app_id_bytes();
    world.dispatch.request_full_bundle(b_id);
    world.dispatch.leave(b_id).unwrap();
    let sent = ops_sent(&world);
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
    assert_eq!(ops_sent(&world), sent, "nothing sent");
    assert!(
        !signer
            .alerts()
            .contains(&Alert::FullBundleRefused { app_id: b_id })
    );
}

#[tokio::test]
async fn test_full_bundle_refused_request_isnt_sent_again() {
    // The Dispatch refuses `a`'s full bundle (`409`): the refusal is raised, and the same
    // request isn't sent again at later runs (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let a_id = a.keys.app_id_bytes();
    world.dispatch.request_full_bundle(a_id);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: pubky_dispatch_core::http::ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
    assert!(
        signer
            .alerts()
            .contains(&Alert::FullBundleRefused { app_id: a_id })
    );
    let sent = ops_sent(&world);
    for _ in 0..2 {
        assert!(signer.serve_full_bundles().await.unwrap().is_empty());
    }
    assert_eq!(ops_sent(&world), sent, "not sent again");
    assert!(world.dispatch.app(&a_id).full_requested.is_some());
}

#[tokio::test]
async fn test_revocation_shows_and_warns_of_the_open_attempts_it_orphans() {
    // Before the user confirms, the host shows how many attempts the app owns open; the
    // revocation goes on all the same, even after a compromise, and the warning stays while
    // they are open (Dispatch spec 12.2, 10.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.open_attempt([1; 32], [1; 16], id).unwrap();
    world.dispatch.open_attempt([2; 32], [2; 16], id).unwrap();
    assert_eq!(signer.open_attempts(id).await.unwrap(), 2);
    let picked = pubky_dispatch_client::clock::Clock::now_ms(&*world.clock) - 1_000;
    let removed = signer
        .revoke(id, Some(picked), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(removed.listed_cert(&id).is_none(), "never held back");
    let warning = |open_attempts| Alert::RevokedWithOpenAttempts {
        app_id: id,
        open_attempts,
    };
    assert!(
        signer.alerts().contains(&warning(2)),
        "{:?}",
        signer.alerts()
    );
    world.dispatch.fail_attempt([1; 32], [1; 16], [7; 16]);
    world.dispatch.fail_attempt([2; 32], [2; 16], [7; 16]);
    signer.complete_removals().await.unwrap();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RevokedWithOpenAttempts { .. })),
        "{:?}",
        signer.alerts()
    );
}

#[tokio::test]
async fn test_revocation_cleared_open_attempts_warning_stays_cleared_while_a_time_is_owed() {
    // The removal is signed with the first time picked, then the user picks an earlier one,
    // and clears the warning of the app's open attempts once the removal is delivered. The
    // run that signs the earlier time doesn't raise that warning again: the app is removed
    // (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    world.dispatch.open_attempt([1; 32], [1; 16], id).unwrap();
    world.clock.advance_ms(DAY_MS);
    let (first, earlier) = (START_MS + DAY_MS - 3_600_000, START_MS + DAY_MS / 2);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .revoke(id, Some(first), confirmed())
        .await
        .unwrap_err();
    signer
        .revoke(id, Some(earlier), confirmed())
        .await
        .unwrap_err();
    signer.resume().await.unwrap();
    let warning = Alert::RevokedWithOpenAttempts {
        app_id: id,
        open_attempts: 1,
    };
    assert!(signer.alerts().contains(&warning), "{:?}", signer.alerts());
    signer
        .clear_alert(&occurrence(&signer, &warning))
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().removed[0].distrust_from, earlier);
    assert_eq!(revoked_warnings(&signer), []);
}

#[tokio::test]
async fn test_revocation_without_open_attempts_warns_of_none() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    assert_eq!(signer.open_attempts(id).await.unwrap(), 0);
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RevokedWithOpenAttempts { .. }))
    );
}

/// The warnings `signer` holds of a revoked app's open attempts: each app and its count.
fn revoked_warnings(signer: &Signer) -> Vec<([u8; 16], u64)> {
    signer
        .alerts()
        .iter()
        .filter_map(|alert| match alert {
            Alert::RevokedWithOpenAttempts {
                app_id,
                open_attempts,
            } => Some((*app_id, *open_attempts)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn test_revocation_goes_on_when_the_removal_read_fails() {
    // The revocation reaches the Dispatch, and the removal's own read of `GET /apps` doesn't
    // get through: nothing holds it back, and the next run warns of the open attempts and
    // removes the app (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.open_attempt([1; 32], [1; 16], id).unwrap();
    // The check before the revocation and the revocation go through; the removal's read
    // doesn't.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 2,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(
        world.dispatch.app(&id).revoked_at.is_some(),
        "taken at the Dispatch"
    );
    assert!(revoked_warnings(&signer).is_empty());
    assert!(signer.complete_removals().await.unwrap());
    assert_eq!(revoked_warnings(&signer), vec![(id, 1)]);
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
}

#[tokio::test]
async fn test_revocation_warning_stays_current_once_the_app_is_removed() {
    // Once the app is removed its revocation is no longer asked for, and the warning it left
    // is still brought up to date at each read (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.open_attempt([1; 32], [1; 16], id).unwrap();
    world.dispatch.open_attempt([2; 32], [2; 16], id).unwrap();
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert_eq!(revoked_warnings(&signer), vec![(id, 2)]);
    signer.complete_removals().await.unwrap();
    signer.complete_removals().await.unwrap();
    assert_eq!(revoked_warnings(&signer), vec![(id, 2)], "still open");
    world.dispatch.fail_attempt([1; 32], [1; 16], [7; 16]);
    signer.run_due().await.unwrap();
    assert_eq!(
        revoked_warnings(&signer),
        vec![(id, 1)],
        "brought up to date"
    );
}

#[tokio::test]
async fn test_revocation_warning_keeps_its_place_among_the_alerts() {
    // Alerts are kept oldest first: a held warning brought up to date keeps its place, and a
    // run that changes nothing writes nothing (Dispatch spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &first).await;
    let second = App::with_keys(
        pubky_dispatch_core::keys::AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [8; 32],
    );
    world.approve(&mut signer, &second).await;
    let (a, b) = (first.keys.app_id_bytes(), second.keys.app_id_bytes());
    world.dispatch.open_attempt([1; 32], [1; 16], a).unwrap();
    world.dispatch.open_attempt([2; 32], [2; 16], a).unwrap();
    world.dispatch.open_attempt([3; 32], [3; 16], b).unwrap();
    for id in [a, b] {
        signer
            .revoke(id, None, UserConfirmed::shown_and_confirmed())
            .await
            .unwrap();
    }
    assert_eq!(revoked_warnings(&signer), vec![(a, 2), (b, 1)]);
    let place = |signer: &Signer| {
        signer.alerts().iter().position(
            |alert| matches!(alert, Alert::RevokedWithOpenAttempts { app_id, .. } if *app_id == a),
        )
    };
    let before = place(&signer);
    assert!(before < Some(signer.alerts().len() - 1), "not last already");
    world.dispatch.fail_attempt([1; 32], [1; 16], [7; 16]);
    signer.complete_removals().await.unwrap();
    assert_eq!(revoked_warnings(&signer), vec![(a, 1), (b, 1)], "in place");
    assert_eq!(place(&signer), before, "its place among all the alerts");
    let alerts = signer.alerts().to_vec();
    signer.complete_removals().await.unwrap();
    assert_eq!(signer.alerts(), alerts.as_slice(), "unchanged");
}

#[tokio::test]
async fn test_revocation_goes_on_when_the_first_read_fails() {
    // The read of the Dispatch's copy before the revocation is answered with an error, signed
    // or not, or never answered: the revocation isn't held back, since it may answer a
    // compromise. It goes to the Dispatch in the same call, and the version that removes the
    // app follows on the next read, which succeeds (Dispatch spec 12.2).
    use pubky_dispatch_core::http::ErrorCode;
    let faults = [
        Some(ErrorCode::Unavailable),
        Some(ErrorCode::RateLimited),
        Some(ErrorCode::StaleTimestamp),
        Some(ErrorCode::NotFound),
        Some(ErrorCode::PermissionMissing),
        None,
    ];
    for code in faults {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, _) = two_joined(&world, &mut signer).await;
        let id = a.keys.app_id_bytes();
        world.dispatch.fail_next(match code {
            Some(code) => DispatchFault::Error {
                path: "/apps".into(),
                code,
                current: serde_json::Value::Null,
            },
            None => DispatchFault::Unreachable {
                path: "/apps".into(),
                after: 0,
            },
        });
        let doc = signer
            .revoke(id, None, confirmed())
            .await
            .unwrap_or_else(|e| panic!("{code:?}: {e:?}"));
        assert!(world.dispatch.app(&id).departed, "{code:?}");
        assert!(doc.listed_cert(&id).is_none(), "{code:?}");
        assert!(
            doc.body().removed.iter().any(|r| r.app_id == id),
            "{code:?}"
        );
        assert!(
            !signer
                .alerts()
                .iter()
                .any(|a| matches!(a, Alert::RevocationPending { .. })),
            "{code:?}"
        );
    }
}

#[tokio::test]
async fn test_revocation_sent_without_a_read_waits_for_one_to_remove_the_app() {
    // Neither the read before the revocation nor the one after it is answered: the Dispatch
    // takes the revocation all the same, but the version that removes the app isn't signed
    // without a read of the Dispatch's copy. The revocation shows pending at the Dispatch, and
    // the next run removes the app (Dispatch spec 12.2, 4.3).
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    let before = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/apps".into(),
        code: pubky_dispatch_core::http::ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    // Past the revocation itself, the next read.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 1,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.hash(), before.hash(), "nothing signed");
    assert!(signer.alerts().iter().any(|alert| matches!(
        alert,
        Alert::RevocationPending { app_id, at_dispatch: true } if *app_id == id
    )));
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert!(doc.body().removed.iter().any(|r| r.app_id == id));
}

#[tokio::test]
async fn test_revocation_stops_when_the_first_read_cant_be_kept() {
    // The read before the revocation is answered, but the records can't keep what it showed:
    // its commit, which clears `AccountNotHosted`, fails. A store failure isn't a copy that
    // can't be read: the revocation stops there, with nothing sent, and goes on at the next
    // call.
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    drop(signer);
    let dispatch = Arc::clone(&world.dispatch);
    let transport = Arc::new(
        pubky_dispatch_client::transport::MockTransport::with_handler(move |request| {
            if request.method == "GET" && request.path_and_query.ends_with("/apps") {
                return Ok(pubky_dispatch_client::transport::Response {
                    status: 404,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                });
            }
            dispatch.handle(request)
        }),
    );
    let mut env = world.env(memory.clone());
    env.transport = transport;
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    signer.run_due().await.unwrap_err();
    assert!(signer.alerts().contains(&Alert::AccountNotHosted));
    drop(signer);
    // Commit 1 keeps the revocation, commit 2 is the read's.
    let faulty: Arc<dyn StateStore> = Arc::new(FaultStore::new(memory, Fault::FailBefore(2)));
    let mut signer = Signer::open(world.env(faulty), world.keyring())
        .await
        .unwrap();
    let error = signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(matches!(error, SignerError::Store(_)), "{error:?}");
    assert!(!world.dispatch.app(&id).departed);
    let doc = signer.revoke(id, None, confirmed()).await.unwrap();
    assert!(doc.listed_cert(&id).is_none());
    assert!(world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_revocation_goes_on_past_a_copy_that_doesnt_verify() {
    // The Dispatch answers the read before the revocation with a copy of `identity.json` that
    // doesn't verify for the identity: a broken or hostile Dispatch, which shows nothing of
    // who signs. The revocation goes on, as past a copy that can't be read, and the version
    // that removes the app follows the next read, which gives the Dispatch's own copy (Dispatch
    // spec 12.2).
    let world = World::new();
    let (mut signer, _, id) = signer_with_two_apps(&world).await;
    let newest = signer.identity_doc().unwrap().unwrap();
    let mut forged = world
        .other_install_version(&newest, [7; 16])
        .signed()
        .clone();
    forged.sig.clone_from(&newest.signed().sig);
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(&forged).unwrap(),
    });
    let doc = signer.revoke(id, None, confirmed()).await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    assert!(doc.listed_cert(&id).is_none());
    assert!(doc.body().removed.iter().any(|r| r.app_id == id));
}

/// The earlier time `a` is distrusted from in [`owing_an_earlier_time`], and the later one the
/// version removing it was signed with.
const EARLIER: u64 = START_MS + DAY_MS / 2;
const LATER: u64 = START_MS + DAY_MS - 3_600_000;

/// `a` and `b` approved, then `a` removed in a delivered version distrusting it from
/// [`LATER`], after the user picked [`EARLIER`]: a version moving the time earlier is owed.
/// With `renewal_open`, `b`'s certificate was renewed first, and `b` hasn't taken the new one.
/// Returns the signer, its store, `a`'s App ID and `b`.
async fn owing_an_earlier_time(
    world: &World,
    renewal_open: bool,
) -> (Signer, Arc<MemoryStore>, [u8; 16], App) {
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    if renewal_open {
        signer
            .renew(
                b.keys.app_id_bytes(),
                CertChange {
                    scopes: None,
                    expires_at: Some(START_MS + 400 * DAY_MS),
                },
            )
            .await
            .unwrap();
    }
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .revoke(id, Some(LATER), confirmed())
        .await
        .unwrap_err();
    signer
        .revoke(id, Some(EARLIER), confirmed())
        .await
        .unwrap_err();
    signer.resume().await.unwrap();
    (signer, memory, id, b)
}

/// Gives `b`'s reduction up: the Dispatch refuses its batch, so no version of it is signed,
/// and its epoch stays ahead of the newest version's (Dispatch spec 3.2).
async fn give_up_a_reduction(world: &World, signer: &mut Signer, b: &App) {
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: pubky_dispatch_core::http::ErrorCode::Conflict,
        current: Value::Null,
    });
    signer
        .renew(
            b.keys.app_id_bytes(),
            CertChange {
                scopes: Some(vec!["notes_tags".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap_err();
}

/// For each commit in turn, the records `setup` leaves are opened on a store that stops after
/// it, and `step` runs. Where the stop left a renewal flow whose document, number of batches
/// and number of them sent `wanted` picks, the records lose their account binding, `meanwhile`
/// happens, to the world or the records, and the restore over them must deliver that flow's
/// version, distrusting `a` from [`EARLIER`], or with `refused` must refuse it, leaving the
/// Dispatch as it was (Dispatch spec 12.2, 12.8). Returns how many stops were restored.
async fn restore_each_stop(
    setup: impl AsyncFn(&World) -> (Arc<MemoryStore>, [u8; 16]),
    step: impl AsyncFn(&World, &mut Signer),
    wanted: impl Fn(&IdentityDoc, usize, u64) -> bool,
    meanwhile: impl Fn(&World, &MemoryStore),
    refused: bool,
) -> usize {
    let mut restored = 0;
    let mut ran_to_end = false;
    for n in 1..=16 {
        // A run its store never stopped is the run every later stop would repeat.
        if ran_to_end {
            break;
        }
        let world = World::new();
        let (memory, id) = setup(&world).await;
        let store = Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(n)));
        let mut signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        step(&world, &mut signer).await;
        ran_to_end = !store.stopped();
        drop(signer);
        let ns = signer_namespace(&world.key.public());
        let Some(flow) = memory.get(&ns, b"flow").unwrap() else {
            continue;
        };
        let flow: Value = serde_json::from_slice(&flow).unwrap();
        let (Some(doc), Some(batches)) = (
            flow["Renew"].get("doc"),
            flow["Renew"]["batches"].as_array(),
        ) else {
            continue;
        };
        let signed = serde_json::from_value(doc.clone()).unwrap();
        let in_flow = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
        let sent = flow["Renew"]["sent"].as_u64().unwrap();
        if !wanted(&in_flow, batches.len(), sent) {
            continue;
        }
        edit_record(&memory, &ns, b"state", |s| {
            s["newest"]["account"] = Value::Null
        });
        meanwhile(&world, &memory);
        let held = world.dispatch.identity_doc().unwrap();
        let restoring = Box::pin(Signer::restore_over_unusable(
            world.env(memory.clone()),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed(),
        ))
        .await;
        if refused {
            assert_eq!(
                restoring.err(),
                Some(SignerError::Refused(Refusal::FlowInProgress)),
                "stop {n}"
            );
            assert_eq!(
                world.dispatch.identity_doc().unwrap().signed(),
                held.signed()
            );
            restored += 1;
            continue;
        }
        let signer = restoring.unwrap_or_else(|error| panic!("stop {n}: {error:?}"));
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.signed(), in_flow.signed(), "stop {n}");
        assert_eq!(
            doc.body().removed,
            [RemovedApp {
                app_id: id,
                distrust_from: EARLIER,
            }]
        );
        assert_eq!(
            world.dispatch.identity_doc().unwrap().signed(),
            doc.signed()
        );
        restored += 1;
    }
    restored
}

/// A version that only moves removed apps' times earlier: no batch, and every removed app
/// distrusted from [`EARLIER`].
fn a_correction(doc: &IdentityDoc, batches: usize, _: u64) -> bool {
    batches == 0
        && doc
            .body()
            .removed
            .iter()
            .all(|r| r.distrust_from == EARLIER)
}

#[tokio::test]
async fn test_revocation_epoch_completion_with_an_earlier_time_interrupted_restores() {
    // A rotation is given up while an earlier time is owed. The next reduction completes the
    // given-up epoch first, in a version that carries the earlier time too, and stops after
    // its batches, before its delivery. The restore over records with no account binding takes that version as
    // the epoch's completion and delivers it (Dispatch spec 3.2, 12.2, 12.8).
    let restored = restore_each_stop(
        async |world| {
            let (mut signer, memory, id, b) = owing_an_earlier_time(world, false).await;
            give_up_a_reduction(world, &mut signer, &b).await;
            let newest = world.dispatch.identity_doc().unwrap();
            assert_eq!(world.backup().identity_doc().signed(), newest.signed());
            let ns = signer_namespace(&world.key.public());
            let state: Value =
                serde_json::from_slice(&memory.get(&ns, b"state").unwrap().unwrap()).unwrap();
            assert!(state["epoch_through"].as_u64() > Some(newest.data_epoch()));
            (memory, id)
        },
        async |_, signer| {
            let b = AppKeys::from_secrets([5; 32], [6; 32]).app_id_bytes();
            let _ = signer
                .renew(
                    b,
                    CertChange {
                        scopes: Some(vec!["notes_tags".into()]),
                        expires_at: None,
                    },
                )
                .await;
        },
        |doc, batches, sent| {
            batches > 0
                && sent == batches as u64
                && doc
                    .body()
                    .removed
                    .iter()
                    .all(|r| r.distrust_from == EARLIER)
                && doc.body().renewed.is_empty()
        },
        |_, _| {},
        false,
    )
    .await;
    assert!(restored > 0, "no stop left the completion's flow stored");
}

#[tokio::test]
async fn test_revocation_correction_restores_beside_a_full_bundle_request() {
    // The correction stops before its delivery, and then a surviving app asks for its full
    // bundle. The correction sends no keys, so the request doesn't hold its restore back
    // (Dispatch spec 12.2, 12.8).
    let restored = restore_each_stop(
        async |world| {
            let (_, memory, id, _) = owing_an_earlier_time(world, false).await;
            (memory, id)
        },
        async |_, signer| {
            let _ = signer.run_due().await;
        },
        a_correction,
        |world, _| {
            let b = AppKeys::from_secrets([5; 32], [6; 32]).app_id_bytes();
            world.dispatch.request_full_bundle(b);
        },
        false,
    )
    .await;
    assert!(restored > 0, "no stop left the correction's flow stored");
}

#[tokio::test]
async fn test_revocation_correction_restores_beside_an_open_renewal() {
    // A surviving app's renewal was delivered before the removal, and the app hasn't taken
    // its new certificate when the correction stops before its delivery. The correction sends no keys, so the open
    // renewal doesn't hold its restore back (Dispatch spec 12.2, 12.8).
    let restored = restore_each_stop(
        async |world| {
            let (_, memory, id, _) = owing_an_earlier_time(world, true).await;
            (memory, id)
        },
        async |_, signer| {
            let _ = signer.run_due().await;
        },
        a_correction,
        |_, _| {},
        false,
    )
    .await;
    assert!(restored > 0, "no stop left the correction's flow stored");
}

#[tokio::test]
async fn test_revocation_correction_restores_after_a_given_up_rotation() {
    // A rotation is given up while an earlier time is owed: the correction is signed at the
    // newest version's epoch, below the epoch the given-up rotation sent keys for, and stops
    // before its delivery. The restore takes it as a correction, not a rotation (Dispatch
    // spec 3.2, 12.2, 12.8).
    let restored = restore_each_stop(
        async |world| {
            let (mut signer, memory, id, b) = owing_an_earlier_time(world, false).await;
            give_up_a_reduction(world, &mut signer, &b).await;
            let newest = world.dispatch.identity_doc().unwrap();
            assert_eq!(world.backup().identity_doc().signed(), newest.signed());
            let ns = signer_namespace(&world.key.public());
            let state: Value =
                serde_json::from_slice(&memory.get(&ns, b"state").unwrap().unwrap()).unwrap();
            assert!(state["epoch_through"].as_u64() > Some(newest.data_epoch()));
            (memory, id)
        },
        async |_, signer| {
            let _ = signer.run_due().await;
        },
        a_correction,
        |_, _| {},
        false,
    )
    .await;
    assert!(restored > 0, "no stop left the correction's flow stored");
}

/// The records of [`owing_an_earlier_time`] after a given-up rotation: `epoch_through` one
/// above the newest version's epoch.
async fn owing_after_a_given_up_rotation(world: &World) -> (Arc<MemoryStore>, [u8; 16]) {
    let (mut signer, memory, id, b) = owing_an_earlier_time(world, false).await;
    give_up_a_reduction(world, &mut signer, &b).await;
    (memory, id)
}

#[tokio::test]
async fn test_revocation_correction_restore_refuses_a_lowered_epoch_floor() {
    // A given-up rotation left `epoch_through` one above the newest version's epoch, and the
    // records hold a part of that epoch. Damaged records that keep the part but lower the
    // floor to the newest version's epoch, or to none, are refused: the next removal would use
    // the epoch whose keys went out (Dispatch spec 3.5, 12.2).
    for lowered in [None, Some(0)] {
        let restored = restore_each_stop(
            owing_after_a_given_up_rotation,
            async |_, signer| {
                let _ = signer.run_due().await;
            },
            a_correction,
            |world, memory| {
                let epoch = world.dispatch.identity_doc().unwrap().data_epoch();
                let ns = signer_namespace(&world.key.public());
                edit_record(memory, &ns, b"state", |s| {
                    let mut part = s["bundle_parts"][0].clone();
                    part["first_epoch"] = (epoch + 1).into();
                    part["last_epoch"] = (epoch + 1).into();
                    s["bundle_parts"].as_array_mut().unwrap().push(part);
                    s["epoch_through"] = lowered.unwrap_or(epoch).into();
                });
            },
            true,
        )
        .await;
        assert!(restored > 0, "no stop left the correction's flow stored");
    }
}

#[tokio::test]
async fn test_revocation_correction_restore_refuses_an_inflated_epoch_floor() {
    // The damaged records keep an epoch two above the newest version's, which no given-up
    // rotation leaves: the restore refuses it (Dispatch spec 3.5, 12.2).
    let restored = restore_each_stop(
        async |world| {
            let (_, memory, id, _) = owing_an_earlier_time(world, false).await;
            (memory, id)
        },
        async |_, signer| {
            let _ = signer.run_due().await;
        },
        a_correction,
        |world, memory| {
            let epoch = world.dispatch.identity_doc().unwrap().data_epoch();
            let ns = signer_namespace(&world.key.public());
            edit_record(memory, &ns, b"state", |s| {
                s["epoch_through"] = (epoch + 2).into()
            });
        },
        true,
    )
    .await;
    assert!(restored > 0, "no stop left the correction's flow stored");
}

/// [`owing_an_earlier_time`], with `b`'s revocation asked for from `B_FROM` too, which the
/// Dispatch never takes: `b` stays listed, and the backup holds its pending time.
const B_FROM: u64 = START_MS + DAY_MS / 4;

async fn owing_beside_a_pending_revocation(world: &World) -> (Arc<MemoryStore>, [u8; 16]) {
    let (mut signer, memory) = world.enrolled().await;
    let (a, b) = two_joined(world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    let b = b.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer
        .revoke(b, Some(B_FROM), confirmed())
        .await
        .unwrap_err();
    // `b`'s revocation goes first, and fails; `a`'s is taken.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .revoke(id, Some(LATER), confirmed())
        .await
        .unwrap_err();
    for _ in 0..16 {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    signer
        .revoke(id, Some(EARLIER), confirmed())
        .await
        .unwrap_err();
    let _ = signer.resume().await;
    let newest = world.dispatch.identity_doc().unwrap();
    assert!(newest.listed_cert(&id).is_none());
    assert!(newest.listed_cert(&b).is_some());
    assert!(
        world
            .backup()
            .pending_distrust()
            .iter()
            .any(|p| p.app_id == b && p.distrust_from == B_FROM)
    );
    (memory, id)
}

#[tokio::test]
async fn test_revocation_correction_restore_keeps_a_listed_apps_pending_revocation() {
    // A correction stops before its delivery while `b`'s revocation is still pending, its time
    // in the backup. Records that kept it restore the correction; damaged records that lost
    // it are refused, so the next backup can't seal the loss (Dispatch wire 3.12).
    let b = AppKeys::from_secrets([5; 32], [6; 32]).app_id_bytes();
    for refused in [false, true] {
        let restored = restore_each_stop(
            owing_beside_a_pending_revocation,
            async |_, signer| {
                let _ = signer.run_due().await;
            },
            a_correction,
            |world, memory| {
                if refused {
                    let ns = signer_namespace(&world.key.public());
                    edit_record(memory, &ns, b"state", |s| {
                        let kept: Vec<Value> = s["revoking"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|r| r["app_id"] != serde_json::to_value(b).unwrap())
                            .cloned()
                            .collect();
                        s["revoking"] = Value::Array(kept);
                    });
                }
            },
            refused,
        )
        .await;
        assert!(restored > 0, "no stop left the correction's flow stored");
    }
}

#[tokio::test]
async fn test_revocation_restore_refuses_a_same_epoch_version_that_moves_no_time() {
    // The records' flow holds a version at its predecessor's epoch whose removed apps and
    // times are its predecessor's, and no earlier time is picked: it corrects nothing, so it
    // isn't taken as a correction, and the restore refuses it (Dispatch spec 12.2, 12.8).
    let restored = restore_each_stop(
        async |world| {
            let (_, memory, id, _) = owing_an_earlier_time(world, false).await;
            (memory, id)
        },
        async |_, signer| {
            let _ = signer.run_due().await;
        },
        a_correction,
        |world, memory| {
            let ns = signer_namespace(&world.key.public());
            edit_record(memory, &ns, b"state", |s| {
                for r in s["revoking"].as_array_mut().unwrap() {
                    r["distrust_from"] = LATER.into();
                }
            });
            edit_record(memory, &ns, b"flow", |f| {
                let signed = serde_json::from_value(f["Renew"]["doc"].clone()).unwrap();
                let doc = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
                let mut body = doc.body().clone();
                for removed in &mut body.removed {
                    removed.distrust_from = LATER;
                }
                let moved_nothing = IdentityDoc::sign(&world.key, body).unwrap();
                f["Renew"]["doc"] = serde_json::to_value(moved_nothing.signed()).unwrap();
            });
        },
        true,
    )
    .await;
    assert!(restored > 0, "no stop left the correction's flow stored");
}

/// For each commit in turn, the records `setup` leaves are opened on a store that stops after
/// it, and `flow` runs; then the records are opened again, on the same transport, and
/// `finish` runs, as a restart would. Each time, `check` must hold. Runs until `flow` goes
/// through with no stop, and returns how many stops it covered.
async fn each_stop(
    setup: impl AsyncFn(&World) -> (Arc<MemoryStore>, Option<Arc<Router>>, [u8; 16]),
    flow: impl AsyncFn(&World, &mut Signer),
    finish: impl AsyncFn(&World, &mut Signer),
    check: impl Fn(&World, &Signer, [u8; 16]),
) -> u64 {
    for n in 1..=40 {
        let world = World::new();
        let (memory, router, id) = setup(&world).await;
        let env = |store: Arc<dyn StateStore>| {
            let mut env = world.env(store);
            if let Some(router) = &router {
                env.transport = router.clone();
            }
            env
        };
        let store = Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(n)));
        let mut signer = Signer::open(env(store.clone()), world.keyring())
            .await
            .unwrap();
        flow(&world, &mut signer).await;
        let stopped = store.stopped();
        drop(signer);
        let mut signer = Signer::open(env(memory), world.keyring()).await.unwrap();
        finish(&world, &mut signer).await;
        check(&world, &signer, id);
        if !stopped {
            return n;
        }
    }
    panic!("the flow never went through");
}

/// Whether `doc` distrusts `id` from [`EARLIER`].
fn carries_earlier(doc: &IdentityDoc, id: [u8; 16]) -> bool {
    doc.body()
        .removed
        .iter()
        .any(|r| r.app_id == id && r.distrust_from == EARLIER)
}

/// A recovery with the key alone, in place: the survey, then the restore under it.
async fn recover_with_the_key(signer: &mut Signer) {
    if let Ok(shown) = signer.survey_key_recovery().await {
        let _ = signer
            .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
            .await;
    }
}

#[tokio::test]
async fn test_revocation_key_recovery_carries_an_earlier_time() {
    // An earlier time is owed for a removed app when the backup is lost, and the user recovers
    // with the key alone, in place. The recovery's version carries the earlier time, and the
    // Dispatch takes it, also when the recovery stops after any of its commits and goes on
    // after a restart (Dispatch spec 12.2, 12.8).
    let covered = each_stop(
        async |world| {
            let (_, memory, id, _) = owing_an_earlier_time(world, false).await;
            world
                .homeserver
                .files
                .lock()
                .unwrap()
                .remove(SIGNER_BACKUP_PATH);
            (memory, None, id)
        },
        async |_, signer| recover_with_the_key(signer).await,
        async |_, signer| {
            if signer.resume().await.is_err() || signer.status() != SignerStatus::Signing {
                recover_with_the_key(signer).await;
            }
        },
        |world, signer, id| {
            let held = world.dispatch.identity_doc().unwrap();
            assert!(carries_earlier(&held, id), "{:?}", held.body().removed);
            assert_eq!(held.body().signer, signer.install_id());
            assert_eq!(signer.status(), SignerStatus::Signing);
        },
    )
    .await;
    assert!(covered > 1);
}

/// The service at `origin` the signer recovers at, and a router to it and the lost one.
fn recovery_service(world: &World, origin: &str) -> (Arc<ScriptedDispatch>, Arc<Router>) {
    let service =
        ScriptedDispatch::unenrolled_at(&world.key, [0x5e; 32], Arc::clone(&world.clock), origin);
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(origin, &service);
    (service, router)
}

const RECOVERY_ORIGIN: &str = "https://recovery.example";

#[tokio::test]
async fn test_revocation_provider_loss_carries_an_earlier_time() {
    // An earlier time is owed for a removed app when the service is declared lost, at another
    // service and at the same one. The recovery's version carries the earlier time, and the
    // service takes it, also when the recovery stops after any of its commits and goes on
    // after a restart (Dispatch spec 12.2, 12.6 step 1).
    for origin in [RECOVERY_ORIGIN, DISPATCH_ORIGIN] {
        let services = std::sync::Mutex::new(Vec::new());
        let covered = each_stop(
            async |world| {
                let (_, memory, id, _) = owing_an_earlier_time(world, false).await;
                let (service, router) = recovery_service(world, RECOVERY_ORIGIN);
                if origin == RECOVERY_ORIGIN {
                    router.remove(DISPATCH_ORIGIN);
                }
                services.lock().unwrap().push(service);
                (memory, Some(router), id)
            },
            async |_, signer| {
                let _ = signer.declare_provider_loss(origin, confirmed()).await;
            },
            async |_, signer| {
                if signer.resume().await.is_err() || signer.status() != SignerStatus::Signing {
                    let _ = signer.declare_provider_loss(origin, confirmed()).await;
                }
            },
            |world, signer, id| {
                let held = if origin == RECOVERY_ORIGIN {
                    services.lock().unwrap().last().unwrap().identity_doc()
                } else {
                    world.dispatch.identity_doc()
                }
                .unwrap();
                assert_eq!(held.body().recovery_from, Some(held.generation() - 1));
                assert!(carries_earlier(&held, id), "{:?}", held.body().removed);
                assert_eq!(signer.status(), SignerStatus::Signing, "{origin}");
            },
        )
        .await;
        assert!(covered > 1, "{origin}");
    }
}
