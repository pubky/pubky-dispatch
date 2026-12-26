//! A provider loss against scripted Dispatches (Dispatch spec 12.6 steps 1 and 2; Dispatch wire
//! 3.3, 3.7, 7.4.2, 7.4.14): the signer enrolls at another service, delivers the next
//! generation there with `recovery_from`, and ends the staged admission it started when no
//! listed app holds `lists.manage`; who may declare it, and what the version carries.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::clock::Clock;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault, Router, ScriptedDispatch};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{AppRecord, AppRecordBody, IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::{
    Alert, CertChange, Protocols, Refusal, Signer, SignerError, SignerStatus, UserAction,
    UserConfirmed,
};
use serde_json::{Value, json};

/// The service the signer recovers at.
const NEW_ORIGIN: &str = "https://recovery.example";

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

/// The new service at [`NEW_ORIGIN`], and a router that reaches it and the lost one.
fn new_service(world: &World) -> (Arc<ScriptedDispatch>, Arc<Router>) {
    let service = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &service);
    (service, router)
}

/// The signer of `store`, reopened on `router` with `protocols`.
async fn reopened(
    world: &World,
    store: Arc<MemoryStore>,
    router: &Arc<Router>,
    protocols: Protocols,
) -> Signer {
    let mut env = world.env_with(store, protocols);
    env.transport = router.clone();
    Signer::open(env, world.keyring()).await.unwrap()
}

/// An enrolled signer with one app approved under `protocols`, then the lost service made
/// unreachable: the signer reopened on a router to the new service.
async fn lost_with_an_app(
    world: &World,
    protocols: Protocols,
) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    lost_with_an_app_in(world, protocols, Arc::new(MemoryStore::new())).await
}

/// [`lost_with_an_app`], its records in `store`.
async fn lost_with_an_app_in(
    world: &World,
    protocols: Protocols,
    store: Arc<MemoryStore>,
) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    let mut signer = Signer::create(
        world.env_with(store.clone(), protocols.clone()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    drop(signer);
    let (service, router) = new_service(world);
    router.remove(DISPATCH_ORIGIN);
    let signer = reopened(world, store, &router, protocols).await;
    (signer, service, router)
}

fn notes() -> Protocols {
    Protocols::new(vec![Arc::new(Notes)]).unwrap()
}

#[tokio::test]
async fn test_provider_loss_recovers_at_another_service() {
    // The service is lost. The signer enrolls at another, delivers the next generation there
    // with `recovery_from` the lost one, naming it, and publishes it. No listed app holds
    // `lists.manage`, so the signer ends the staged admission the recovery started (Dispatch
    // spec 12.6 steps 1 and 2).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert_eq!(recovered.body().recovery_from, Some(lost.generation()));
    assert!(recovered.version() > lost.version());
    assert_eq!(recovered.data_epoch(), lost.data_epoch());
    assert_eq!(recovered.inbox().url, NEW_ORIGIN);
    assert_eq!(recovered.body().apps, lost.body().apps);
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(service.generation(), recovered.generation());
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert_eq!(world.backup().identity_doc().hash(), recovered.hash());
    assert!(!service.admission_staged(), "ended by the signer");
    assert!(
        router
            .log()
            .iter()
            .any(|line| line.contains("POST https://recovery.example")
                && line.ends_with("/recovery/admission"))
    );
    assert_eq!(signer.status(), SignerStatus::Signing);
    // The new service is the signer's: a later change is delivered there.
    signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(
        service.identity_doc().unwrap().body().record_max_age,
        Some(60)
    );
}

#[tokio::test]
async fn test_provider_loss_leaves_admission_staged_for_an_app_that_manages_lists() {
    // A listed app holds `lists.manage`: its upload of kept peers ends the staged admission, so
    // the signer leaves it staged, until the user ends it (Dispatch spec 12.6 step 2).
    let world = World::new();
    let protocols = Protocols::new(vec![Arc::new(NotesGiving(vec![
        Permission::ListsRead,
        Permission::ListsManage,
    ]))])
    .unwrap();
    let (mut signer, service, _) = lost_with_an_app(&world, protocols).await;
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(service.admission_staged(), "left for the app's upload");
    signer.end_staged_admission().await.unwrap();
    assert!(!service.admission_staged());
    // Ending it again changes nothing.
    signer.end_staged_admission().await.unwrap();
}

#[tokio::test]
async fn test_provider_loss_ends_staged_admission_once_it_approves_another_list_manager() {
    // The app that managed the lists never comes back, as on a lost phone, and only its upload
    // ended the wait. An app approved at the new generation has no lists of the lost one to
    // upload, so its approval ends the wait once it manages the lists itself (Dispatch spec
    // 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = waiting_for_a_list_manager(&world).await;
    for (seed, scope, waits) in [(5, "notes_sync", true), (7, "notes", false)] {
        approve(&mut signer, &another_app(seed, scope))
            .await
            .unwrap();
        assert_eq!(service.admission_staged(), waits, "{scope}");
    }
}

/// A provider loss of an app that manages the lists, recovered at the new service: senders wait
/// there for that app's upload.
async fn waiting_for_a_list_manager(world: &World) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    let gives = Protocols::new(vec![Arc::new(NotesGiving(vec![Permission::ListsManage]))]);
    let (mut signer, service, router) = lost_with_an_app(world, gives.unwrap()).await;
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(service.admission_staged());
    (signer, service, router)
}

/// Another app that asks for `scope`, its keys from `seed`.
fn another_app(seed: u8, scope: &str) -> App {
    let keys = AppKeys::from_secrets([seed; 32], [seed + 1; 32]);
    App::with_keys(keys, &[scope], None, [seed; 32])
}

async fn approve(signer: &mut Signer, app: &App) -> Result<(), SignerError> {
    let review = signer.review(&app.request, &app.auth).unwrap();
    signer.approve(review).await.map(drop)
}

/// The admission's end isn't taken by `service` once.
fn fail_the_admissions_end(service: &ScriptedDispatch) {
    service.fail_next(Fault::Unreachable {
        path: "/recovery/admission".into(),
        after: 0,
    });
}

#[tokio::test]
async fn test_provider_loss_keeps_admission_staged_when_an_approval_fails() {
    // The version that lists the other list manager is never in force: the service refuses it
    // for good, answers with no version at all, or took another install's before it. The app
    // isn't approved, so the wait goes on for the upload it is for (Dispatch spec 12.6 step 2).
    for case in ["refused", "alarm", "taken over"] {
        let world = World::new();
        let (mut signer, service, _) = waiting_for_a_list_manager(&world).await;
        let newest = signer.identity_doc().unwrap().unwrap();
        let theirs = world.other_install_version(&newest, [7; 16]);
        let (code, current) = match case {
            "refused" => (ErrorCode::BadRequest, Value::Null),
            "alarm" => (ErrorCode::StaleIdentity, json!({ "identity": null })),
            _ => (
                ErrorCode::StaleIdentity,
                json!({ "identity": theirs.signed() }),
            ),
        };
        service.fail_next(Fault::Error {
            path: "/identity".into(),
            code,
            current,
        });
        let app = another_app(7, "notes");
        let failed = approve(&mut signer, &app).await.unwrap_err();
        if case == "taken over" {
            assert_eq!(failed, SignerError::NotNamed { install: [7; 16] });
            service.deliver_identity(&theirs).unwrap();
        }
        assert!(service.admission_staged(), "{case}: {failed:?}");
        let resumed = signer.resume().await;
        assert!(service.admission_staged(), "{case}: {resumed:?}");
        let status = match case {
            "refused" => SignerStatus::Signing,
            "alarm" => SignerStatus::Alarm,
            _ => SignerStatus::ManagedBy { install: [7; 16] },
        };
        assert_eq!(signer.status(), status, "{case}");
        if case == "refused" {
            // Approved after all, the app ends it.
            approve(&mut signer, &app).await.unwrap();
            assert!(!service.admission_staged());
        }
    }
}

#[tokio::test]
async fn test_provider_loss_admission_end_stops_with_the_role() {
    // The other list manager is approved and the wait's end still owed when another install
    // takes over: the wait is that install's to end now (Dispatch spec 4.3, 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = waiting_for_a_list_manager(&world).await;
    fail_the_admissions_end(&service);
    approve(&mut signer, &another_app(7, "notes"))
        .await
        .unwrap();
    assert!(service.admission_staged());
    assert_eq!(signer.alerts(), [Alert::AdmissionNotEnded]);
    let newest = signer.identity_doc().unwrap().unwrap();
    let theirs = world.other_install_version(&newest, [7; 16]);
    service.deliver_identity(&theirs).unwrap();
    let managed = SignerError::NotNamed { install: [7; 16] };
    assert_eq!(signer.resume().await.unwrap_err(), managed);
    signer.resume().await.unwrap();
    assert!(service.admission_staged());
    assert_eq!(
        signer.alerts(),
        [Alert::ManagedByOtherInstall { install: [7; 16] }]
    );
}

#[tokio::test]
async fn test_provider_loss_admission_end_stops_with_records_behind() {
    // The wait's end is still owed when this install finds a backup of its own above every
    // version it signed, as another copy of it wrote: the newer copy is the one to end the
    // wait (Dispatch spec 4.3, 12.6 step 2).
    let world = World::new();
    let (mut signer, service, router) = waiting_for_a_list_manager(&world).await;
    fail_the_admissions_end(&service);
    approve(&mut signer, &another_app(7, "notes"))
        .await
        .unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    let ahead = world.other_install_version(&newest, signer.install_id());
    let backup = backup_on(&world, &ahead, &newest);
    world.homeserver.set(SIGNER_BACKUP_PATH, backup);
    let behind = Refusal::RecordsBehind {
        version: ahead.version(),
    };
    let sent = router.log().len();
    let refused = signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert_eq!(refused, behind.into());
    for _ in 0..2 {
        signer.resume().await.unwrap();
    }
    assert!(service.admission_staged());
    let ends = |line: &String| line.ends_with("/recovery/admission");
    assert!(!router.log()[sent..].iter().any(ends));
    let alerts = signer.alerts();
    assert!(
        matches!(alerts[..], [Alert::RecordsBehind { .. }]),
        "{alerts:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_admission_end_stops_with_a_restore_in_place() {
    // The wait's end is still owed when another install takes over, unseen, and this one is
    // restored in place. An app that manages the lists is listed, so nothing is owed to the
    // wait any more, and no alert says that it is (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, router) = waiting_for_a_list_manager(&world).await;
    fail_the_admissions_end(&service);
    approve(&mut signer, &another_app(7, "notes"))
        .await
        .unwrap();
    assert_eq!(signer.alerts(), [Alert::AdmissionNotEnded]);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let other = Signer::restore_new(env, world.keyring(), confirmed()).await;
    drop(other.unwrap());
    signer.restore(confirmed()).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    signer.resume().await.unwrap();
    assert!(service.admission_staged());
    assert_eq!(signer.alerts(), []);
}

#[tokio::test]
async fn test_provider_loss_second_loss_starts_its_own_wait() {
    // The other list manager is approved and the wait's end still owed when that service is
    // lost too. The next recovery starts a wait of its own, for the lists that app manages by
    // then, so what the last one owed doesn't end it (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, router) = waiting_for_a_list_manager(&world).await;
    fail_the_admissions_end(&service);
    approve(&mut signer, &another_app(7, "notes"))
        .await
        .unwrap();
    assert!(service.admission_staged());
    router.remove(NEW_ORIGIN);
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(third.admission_staged(), "left for an app's upload");
    assert_eq!(signer.alerts(), []);
    signer.resume().await.unwrap();
    assert!(third.admission_staged());
}

#[tokio::test]
async fn test_provider_loss_ends_staged_admission_once_a_renewal_gives_an_app_the_lists() {
    // An app renewed with `lists.manage` manages the lists from then on, as an app approved with
    // it does. Renewing one that held it already gives it nothing, and the wait goes on for the
    // lists it kept (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = waiting_for_a_list_manager(&world).await;
    let manager = App::new(&["notes"], None, [9; 32]);
    let other = another_app(5, "notes_sync");
    approve(&mut signer, &other).await.unwrap();
    for (app, waits) in [(&manager, true), (&other, false)] {
        let id = app.keys.app_id_bytes();
        let listed = signer.apps().unwrap();
        let listed = listed.iter().find(|listed| listed.app_id == id).unwrap();
        let cert = listed.cert.as_ref().unwrap();
        let body = AppRecordBody::new(cert, Vec::new(), START_MS);
        let record = AppRecord::sign(&app.keys, body).unwrap();
        let record = record.signed().clone();
        service
            .app_op(&app.keys, OpKind::AppPut { record })
            .unwrap();
        let change = CertChange {
            scopes: Some(vec!["notes".into(), "notes_sync".into()]),
            ..Default::default()
        };
        signer.renew(id, change).await.unwrap();
        assert_eq!(service.admission_staged(), waits, "manager {waits}");
    }
}

#[tokio::test]
async fn test_approval_of_a_list_manager_sends_no_more_requests() {
    // Without a provider loss no wait is staged. The read before publication shows it, so the
    // approval asks for nothing more than any other, then or later (Dispatch spec 12.6 step 2).
    let mut sent = Vec::new();
    for permission in [Permission::ListsRead, Permission::ListsManage] {
        let world = World::new();
        let gives = Protocols::new(vec![Arc::new(NotesGiving(vec![permission]))]);
        let env = world.env_with(Arc::new(MemoryStore::new()), gives.unwrap());
        let created = Signer::create(env, world.keyring(), DISPATCH_ORIGIN).await;
        let mut signer = created.unwrap();
        signer.resume().await.unwrap();
        let before = world.transport.requests().len();
        approve(&mut signer, &another_app(7, "notes"))
            .await
            .unwrap();
        signer.resume().await.unwrap();
        sent.push(world.transport.requests().len() - before);
    }
    assert_eq!(sent[0], sent[1]);
}

#[tokio::test]
async fn test_provider_loss_keeps_admission_staged_only_for_a_peer_list_manager() {
    for permission in [
        Permission::ListsRead,
        Permission::ReplyAdd,
        Permission::ListsManage,
    ] {
        let world = World::new();
        let protocols = Protocols::new(vec![Arc::new(NotesGiving(vec![permission]))]).unwrap();
        let (mut signer, service, _) = lost_with_an_app(&world, protocols).await;
        signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap();
        assert_eq!(
            service.admission_staged(),
            permission == Permission::ListsManage
        );
    }
}

#[tokio::test]
async fn test_provider_loss_admission_end_is_resumed_after_a_failure() {
    // The new service can't be reached for the admission's end, right after the recovery's
    // delivery: the version is published all the same, since apps find the service through
    // it, and the end stays owed, sent at the next run (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/recovery/admission".into(),
        after: 0,
    });
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert!(service.admission_staged());
    signer.resume().await.unwrap();
    assert!(!service.admission_staged());
}

#[tokio::test]
async fn test_provider_loss_while_an_alarm_about_the_lost_service_is_held() {
    // The lost service answered with no copy: a rollback alarm, which holds every signing
    // step back. A provider loss is the way out of it, and the alarm goes with the recovery
    // (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    world.dispatch.lose_identity();
    let error = signer.set_record_max_age(Some(5)).await.unwrap_err();
    assert!(
        matches!(error, SignerError::Alarm(Alert::Rollback { .. })),
        "{error:?}"
    );
    drop(signer);
    let (service, router) = new_service(&world);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::Rollback { .. }))
    );
    signer.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_provider_loss_enrolls_an_erased_account_again() {
    // An erased install declares a provider loss at another service: how an erased account
    // is enrolled again (Dispatch spec 12.6 step 1, 12.7 step 4). It signs there again.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    signer.close_account(confirmed()).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Erased);
    drop(signer);
    let (service, router) = new_service(&world);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        world.homeserver.file(IDENTITY_PATH).is_some(),
        "published again"
    );
    signer.set_record_max_age(Some(60)).await.unwrap();
}

#[tokio::test]
async fn test_provider_loss_ends_an_erasure_in_progress() {
    // An erasure whose request may have landed: the account at the lost service counts as
    // gone, and the provider loss ends the erasure, withdrawing the grant reminder it raised
    // for an app still listed (Dispatch spec 12.6 step 1, 12.7).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let reminder = Alert::GrantRevocationOwed {
        app_id: app.keys.app_id_bytes(),
    };
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/erase".into(),
        after: 0,
    });
    signer.close_account(confirmed()).await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::Erasing);
    assert!(signer.alerts().contains(&reminder));
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert!(!signer.alerts().contains(&reminder), "withdrawn");
}

#[tokio::test]
async fn test_provider_loss_names_the_revoked_apps_in_its_enrollment() {
    // The enrollment names every App ID the signer revoked, so the new service refuses them
    // from the start (Dispatch spec 12.6 step 1, wire 3.7).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    signer.revoke(id, None, confirmed()).await.unwrap();
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(service.kept_app_ids().contains(&id));
}

#[tokio::test]
async fn test_provider_loss_refused_while_another_install_signs() {
    // Not an install another install signs for (Dispatch spec 12.6 step 1): nothing is sent.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let mine = signer.identity_doc().unwrap().unwrap();
    let other = world.other_install_version(&mine, [0x77; 16]);
    world.dispatch.deliver_identity(&other).unwrap();
    let error = signer.set_record_max_age(Some(5)).await.unwrap_err();
    assert!(matches!(error, SignerError::NotNamed { .. }), "{error:?}");
    drop(signer);
    let (service, router) = new_service(&world);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(matches!(error, SignerError::NotNamed { .. }), "{error:?}");
    assert!(service.identity_doc().is_none(), "nothing sent");
}

#[tokio::test]
async fn test_provider_loss_refuses_an_origin_that_isnt_a_dispatch_origin() {
    let world = World::new();
    let (mut signer, _, _) = lost_with_an_app(&world, notes()).await;
    let error = signer
        .declare_provider_loss("http://recovery.example", confirmed())
        .await
        .unwrap_err();
    assert!(
        !matches!(error, SignerError::Refused(Refusal::FlowInProgress)),
        "{error:?}"
    );
    // Nothing was kept: a recovery at a proper origin goes through.
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
}

#[tokio::test]
async fn test_provider_loss_closes_an_owed_reduction_itself() {
    // A reduction's closing can't reach the lost service: the recovery's version closes it
    // itself, at the time it is signed plus the clock tolerance, so a reader takes the
    // earlier certificate's writes up to then and none after (Dispatch spec 12.6 step 1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes", "notes_sync"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    // The lost service takes the renewing version, and its answer is lost: the version is
    // in flight, and owes its closing.
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    signer.renew(id, change).await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    assert!(
        renewing
            .body()
            .renewed
            .iter()
            .any(|r| r.app_id == id && r.until.is_none()),
        "the closing is owed"
    );
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    world.clock.advance_ms(60_000);
    let signed_at = world.clock.now_ms();
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    let closed: Vec<_> = recovered
        .body()
        .renewed
        .iter()
        .filter(|r| r.app_id == id)
        .collect();
    assert!(!closed.is_empty());
    assert!(
        closed
            .iter()
            .all(|r| r.until == Some(signed_at + pubky_dispatch_core::records::CLOCK_TOLERANCE_MS)),
        "{closed:?}"
    );
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    // The recovery's version itself closed it: no closing followed it, so the new service
    // chained the recovery transition, that one version, and the admission's end.
    assert_eq!(recovered.body().recovery_from, Some(renewing.generation()));
    assert_eq!(service.seq(), 3);
    // Built on the renewing version the lost service took: its epoch and certificate carry
    // over, whatever the signer's records held as delivered.
    assert_eq!(recovered.data_epoch(), renewing.data_epoch());
    assert_eq!(recovered.listed_cert(&id), renewing.listed_cert(&id));
    assert!(recovered.version() > renewing.version());
}

/// Another service the signer may declare the loss at.
const THIRD_ORIGIN: &str = "https://third.example";

/// The service at `origin`, unenrolled, reached through `router`.
fn service_on(world: &World, router: &Router, origin: &str, secret: u8) -> Arc<ScriptedDispatch> {
    let service =
        ScriptedDispatch::unenrolled_at(&world.key, [secret; 32], Arc::clone(&world.clock), origin);
    router.add_dispatch(origin, &service);
    service
}

/// The App ID of the app [`lost_with_an_app`] approves.
fn notes_app_id() -> [u8; 16] {
    App::new(&["notes"], None, [9; 32]).keys.app_id_bytes()
}

#[tokio::test]
async fn test_provider_loss_completes_a_pending_revocation_at_the_new_service() {
    // A revocation the lost service never took: the app stays listed, so the enrollment
    // doesn't name it, and the revocation is completed at the new service right after the
    // recovery's version, a removal with its own rotation (Dispatch spec 12.6 step 1, 12.2).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let lost = signer.identity_doc().unwrap().unwrap();
    assert!(lost.listed_cert(&id).is_some());
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert!(
        recovered.listed_cert(&id).is_none(),
        "removed at the service"
    );
    assert!(recovered.body().removed.iter().any(|r| r.app_id == id));
    assert_eq!(recovered.data_epoch(), lost.data_epoch() + 1);
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert!(
        router
            .log()
            .iter()
            .any(|line| line.contains(NEW_ORIGIN) && line.contains("/revoke")),
        "revoked there"
    );
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. }))
    );
}

#[tokio::test]
async fn test_provider_loss_declared_again_after_an_origin_that_never_answers() {
    // A mistyped origin never answers the enrollment: the recovery shows as in progress
    // there, signs nothing else, and declaring it again at the right origin replaces it
    // (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    let typo = "https://recovery.exmaple";
    signer
        .declare_provider_loss(typo, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: typo.into()
        }
    );
    assert_eq!(
        signer.set_record_max_age(Some(5)).await.unwrap_err(),
        Refusal::FlowInProgress.into()
    );
    signer.resume().await.unwrap_err();
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(recovered.inbox().url, NEW_ORIGIN);
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_declared_again_after_a_refused_version() {
    // The service refuses the recovery's version for good: nothing is sent there again, the
    // recovery waits to be declared again, refusing every other step meanwhile, and a second
    // declaration elsewhere comes out at a higher version (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let refused = world.backup().identity_doc().clone();
    assert_eq!(refused.inbox().url, NEW_ORIGIN, "backed up, then refused");
    assert!(service.identity_doc().is_none());
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    assert_eq!(
        signer.set_record_max_age(Some(5)).await.unwrap_err(),
        Refusal::Recovering.into()
    );
    assert_eq!(
        signer.end_staged_admission().await.unwrap_err(),
        Refusal::Recovering.into()
    );
    let sent = router.log().len();
    signer.resume().await.unwrap();
    assert_eq!(router.log().len(), sent, "nothing sent again");
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.version() > refused.version());
    assert_eq!(recovered.generation(), refused.generation());
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_declared_again_while_the_version_is_in_flight() {
    // The recovery's version is signed and backed up, its delivery unanswered, when the user
    // declares again elsewhere: the new version is higher, so no version has two bodies
    // (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let first = world.backup().identity_doc().clone();
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let second = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(second.version() > first.version());
    assert_eq!(third.identity_doc().unwrap().hash(), second.hash());
}

#[tokio::test]
async fn test_provider_loss_lost_answers_are_retried_with_the_same_bytes() {
    // The enrollment's answer and the delivery's are lost: each is sent again with its
    // bytes, and the recovery ends delivered, published and admitted (Dispatch spec 12.6).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.resume().await.unwrap_err();
    signer.resume().await.unwrap();
    let held = service.identity_doc().unwrap();
    assert_eq!(held.hash(), signer.identity_doc().unwrap().unwrap().hash());
    assert_eq!(world.published().unwrap().hash(), held.hash());
    assert!(!service.admission_staged());
}

#[tokio::test]
async fn test_provider_loss_second_loss_starts_the_next_generation() {
    // The new service is lost too, before the admission's end: a second declaration
    // recovers from the first recovery's generation (Dispatch spec 12.6).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/recovery/admission".into(),
        after: 0,
    });
    let first = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    router.remove(NEW_ORIGIN);
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let second = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(second.generation(), first.generation() + 1);
    assert_eq!(second.body().recovery_from, Some(first.generation()));
    assert!(second.version() > first.version());
    assert!(!third.admission_staged());
    assert_eq!(world.published().unwrap().hash(), second.hash());
}

#[tokio::test]
async fn test_provider_loss_refused_for_a_newer_own_version_on_the_homeserver() {
    // The Homeserver holds a newer version of this install's own, and the signer backup is
    // gone: the records are behind, which the recovery's check of the copies finds before
    // anything is signed or sent (Dispatch spec 12.6 step 1, 4.3).
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let mine = signer.identity_doc().unwrap().unwrap();
    let mut body = mine.body().clone();
    body.version += 1;
    body.record_max_age = Some(7);
    let own = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(own.signed()).unwrap());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    world.homeserver.gets.lock().unwrap().clear();
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        Refusal::RecordsBehind {
            version: own.version()
        }
        .into()
    );
    assert!(router.log().is_empty(), "nothing sent");
    assert!(service.identity_doc().is_none());
    let gets = world.homeserver.gets.lock().unwrap();
    let reads = gets.iter().filter(|path| *path == IDENTITY_PATH).count();
    assert_eq!(reads, 1, "judged by the one read");
}

#[tokio::test]
async fn test_provider_loss_judges_the_homeserver_copy_it_read_when_it_goes_after() {
    // The Homeserver's copy goes right after the declaration read it: that copy still decides,
    // one of this install's own and one of another install's, whether or not a backup is there
    // that shows neither (Dispatch spec 12.6 step 1, 4.3).
    for (is_own, has_backup) in [(true, true), (true, false), (false, true), (false, false)] {
        let world = World::new();
        let (signer, store) = world.enrolled().await;
        let mut body = signer.identity_doc().unwrap().unwrap().body().clone();
        body.version += 1;
        if !is_own {
            body.signer = [0x77; 16];
        }
        let (version, install) = (body.version, body.signer);
        let newer = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(newer.signed()).unwrap());
        if !has_backup {
            let mut files = world.homeserver.files.lock().unwrap();
            files.remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
        }
        drop(signer);
        let (service, router) = new_service(&world);
        router.remove(DISPATCH_ORIGIN);
        let mut signer = reopened(&world, store, &router, notes()).await;
        let homeserver = Arc::clone(&world.homeserver);
        let goes = move || {
            homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
        };
        *world.homeserver.after_get.lock().unwrap() =
            Some((IDENTITY_PATH.to_owned(), 1, Box::new(goes)));
        let error = signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap_err();
        let refused = if is_own {
            Refusal::RecordsBehind { version }.into()
        } else {
            SignerError::NotNamed { install }
        };
        assert_eq!(error, refused, "backup {has_backup}");
        assert!(router.log().is_empty(), "nothing sent");
        assert!(service.identity_doc().is_none());
    }
}

#[tokio::test]
async fn test_provider_loss_refused_while_the_records_are_behind() {
    // Not an install whose records are behind (Dispatch spec 12.6 step 1): the gate refuses it
    // before anything is sent.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let mine = signer.identity_doc().unwrap().unwrap();
    let mut body = mine.body().clone();
    body.version += 1;
    body.record_max_age = Some(3);
    let own = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&own).unwrap();
    signer.set_record_max_age(Some(5)).await.unwrap_err();
    drop(signer);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        Refusal::RecordsBehind {
            version: own.version()
        }
        .into()
    );
    assert!(router.log().is_empty(), "nothing sent");
}

#[tokio::test]
async fn test_provider_loss_refused_during_a_hand_over() {
    // Not an install handing the identity over (Dispatch spec 12.6 step 1, 12.8): refused
    // before anything is sent.
    let world = World::new();
    let (mut old, store) = world.enrolled().await;
    let app = App::with_keys(
        pubky_dispatch_core::keys::AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    world.approve(&mut old, &app).await;
    old.hand_over_to(&asks(&app.keys), confirmed())
        .await
        .unwrap();
    drop(old);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        Refusal::HandingOver {
            to_app: app.keys.app_id_bytes()
        }
        .into()
    );
    assert!(router.log().is_empty(), "nothing sent");
}

#[tokio::test]
async fn test_provider_loss_waits_for_a_homeserver_alarm_to_publish() {
    // Another body at the mark on the Homeserver: the equivocation alarm, which the recovery
    // passes and doesn't clear, since a new service doesn't resolve it. Its version is
    // delivered and waits for the user to clear the alarm before it is published, and so
    // does the admission's end (Dispatch spec 12.6 step 1, wire 3.3, 7.4.14).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    world
        .approve(&mut signer, &App::new(&["notes"], None, [9; 32]))
        .await;
    let mine = signer.identity_doc().unwrap().unwrap();
    let mut body = mine.body().clone();
    body.record_max_age = Some(11);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert!(service.admission_staged(), "waits with publication");
    let alarm = Alert::Equivocation {
        source: pubky_dispatch_signer::Source::Homeserver,
        version: mine.version(),
    };
    assert!(signer.alerts().contains(&alarm), "{:?}", signer.alerts());
    assert_eq!(signer.status(), SignerStatus::Alarm);
    assert_eq!(world.published().unwrap().hash(), other.hash());
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert!(!service.admission_staged());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_sent_again_after_an_alarm_is_kept_after_an_unsigned_answer() {
    // The new service took the recovery's version, whose publication failed, and then answered
    // with the lost generation's: the alarm. The Homeserver still holds a version of that
    // generation, by another install. The recovery's version, sent again once the user
    // cleared the alarm, gets an answer nobody signed, which shows nothing: it stays the
    // newest (Dispatch spec 4.3, 12.6 step 1).
    let world = World::new();
    let (mut signer, service, _router) = lost_with_an_app(&world, notes()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    let mut body = lost.body().clone();
    (body.version, body.signer) = (recovered.version() + 1, [7; 16]);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    service.fail_next(Fault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::json!(lost.signed()),
    });
    signer.resume().await.unwrap_err();
    let alarm = Alert::Rollback {
        source: pubky_dispatch_signer::Source::Dispatch,
        version: Some(lost.version()),
        generation: Some(lost.generation()),
        high_water_version: recovered.version(),
    };
    assert!(signer.alerts().contains(&alarm), "{:?}", signer.alerts());
    service.fail_next(Fault::ErrorSignedWith {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::Unavailable,
        secret: [23; 32],
    });
    let cleared = signer.clear_alert(&occurrence(&signer, &alarm)).await;
    assert!(
        matches!(
            cleared,
            Err(SignerError::Dispatch(
                pubky_dispatch_client::ClientError::BadServiceSignature { .. }
            ))
        ),
        "{cleared:?}"
    );
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(newest.hash(), recovered.hash());
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
}

#[tokio::test]
async fn test_provider_loss_writes_a_missing_backup_when_the_homeserver_agrees() {
    // The backup is gone and the lost service can't be asked who signs: the Homeserver's
    // copy names this install at its mark, so the backup is written over, with the alert
    // (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    signer.resume().await.unwrap();
    drop(signer);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.backup().identity_doc().hash(), recovered.hash());
    assert!(signer.alerts().contains(&Alert::BackupMissing));
}

#[tokio::test]
async fn test_provider_loss_stops_at_a_take_over_the_homeserver_shows() {
    // The backup is gone, and the Homeserver's copy is another install's newer version: it
    // took the identity over at the lost service, so this install signs nothing and sends
    // nothing (Dispatch spec 12.6 step 1, 4.3).
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let mine = signer.identity_doc().unwrap().unwrap();
    let mut body = mine.body().clone();
    body.version += 1;
    body.signer = [0x77; 16];
    let theirs = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(theirs.signed()).unwrap());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SignerError::NotNamed {
            install: [0x77; 16]
        }
    );
    assert!(router.log().is_empty(), "nothing sent");
    assert!(service.identity_doc().is_none());
}

#[tokio::test]
async fn test_provider_loss_carries_an_epoch_the_lost_service_took() {
    // A reduction rotates the data epoch; the lost service takes the renewing version and
    // its answer is lost. The recovery is built on that version, so its epoch never goes
    // back, which apps that saw it would refuse (Dispatch spec 12.6 step 1, 4.3).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes", "notes_sync"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let before = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes".into()]),
        expires_at: None,
    };
    signer.renew(id, change).await.unwrap_err();
    let at_lost = world.dispatch.identity_doc().unwrap();
    assert!(
        at_lost.data_epoch() > before.data_epoch(),
        "a reduction rotates"
    );
    drop(signer);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.data_epoch(), at_lost.data_epoch());
    assert_eq!(recovered.listed_cert(&id), at_lost.listed_cert(&id));
}

#[tokio::test]
async fn test_provider_loss_withdraws_an_erased_accounts_grant_reminders() {
    // An erased account enrolled again lists its apps again, so the reminders to revoke
    // their grants go, as at an erasure the recovery ends (Dispatch spec 12.7 step 4).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    signer.close_account(confirmed()).await.unwrap();
    let reminder = Alert::GrantRevocationOwed {
        app_id: app.keys.app_id_bytes(),
    };
    assert!(signer.alerts().contains(&reminder));
    drop(signer);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.listed_cert(&app.keys.app_id_bytes()).is_some());
    assert!(!signer.alerts().contains(&reminder), "withdrawn");
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_end_staged_admission_without_a_recovery_sends_nothing() {
    // No recovery, so no wait: ending it sends nothing and owes nothing, and later steps go
    // on, publication included (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, _store) = world.enrolled().await;
    signer.end_staged_admission().await.unwrap();
    let sent = world.transport.requests().len();
    signer.resume().await.unwrap();
    assert_eq!(world.transport.requests().len(), sent, "nothing owed");
    let changed = signer.set_record_max_age(Some(5)).await.unwrap();
    assert_eq!(world.published().unwrap().hash(), changed.hash());
    assert_eq!(
        world.dispatch.identity_doc().unwrap().hash(),
        changed.hash()
    );
}

#[tokio::test]
async fn test_provider_loss_admission_end_owed_after_a_restore() {
    // The admission's end failed and this install is gone: an install restored from the
    // backup finds the wait from the service's `GET /apps` and ends it (Dispatch spec 12.6
    // step 2, wire 7.4.12).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/recovery/admission".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(service.admission_staged());
    drop(signer);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    restored.resume().await.unwrap();
    assert!(!service.admission_staged());
}

#[tokio::test]
async fn test_provider_loss_keeps_its_base_after_a_refused_version() {
    // The recovery builds on a renewing version the lost service took, its answer lost; the
    // first service refuses the recovery's version, and the second declaration builds on
    // the same version, its certificate kept for it (Dispatch spec 12.6 step 1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes", "notes_sync"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes".into()]),
        expires_at: None,
    };
    signer.renew(id, change).await.unwrap_err();
    let at_lost = world.dispatch.identity_doc().unwrap();
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.data_epoch(), at_lost.data_epoch());
    assert_eq!(recovered.listed_cert(&id), at_lost.listed_cert(&id));
}

#[tokio::test]
async fn test_provider_loss_resumed_stops_at_a_take_over_the_homeserver_shows() {
    // The declaration passed its checks; before the recovery's backup is written, another
    // install's newer version is on the Homeserver and the backup is gone. The resumed
    // recovery doesn't write over it: that install signs (Dispatch spec 12.6 step 1, 4.3).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let mine = signer.identity_doc().unwrap().unwrap();
    let mut body = mine.body().clone();
    body.version += 1;
    body.signer = [0x77; 16];
    let theirs = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(theirs.signed()).unwrap());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    let error = signer.resume().await.unwrap_err();
    assert_eq!(
        error,
        SignerError::NotNamed {
            install: [0x77; 16]
        }
    );
    assert!(service.identity_doc().is_none());
    assert!(
        world
            .homeserver
            .file(pubky_dispatch_core::records::SIGNER_BACKUP_PATH)
            .is_none()
    );
}

#[tokio::test]
async fn test_provider_loss_holds_no_claim_once_the_homeserver_names_another_install() {
    // A recovery is declared with an approval's claim undelivered; before its backup is
    // written, the backup is gone and the Homeserver holds another install's newer version.
    // This install stops with its own newest version kept, which still lists the app: it
    // never releases again in these records, so it holds no claim (Dispatch spec 4.3, 12.6
    // step 1; Dispatch wire 3.10.1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = signer.approve(review).await.unwrap().request;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(signer.holds_claim(&request).unwrap());
    let mine = signer.identity_doc().unwrap().unwrap();
    assert!(mine.listed_cert(&app.keys.app_id_bytes()).is_some());
    let mut body = mine.body().clone();
    body.version += 1;
    body.signer = [0x77; 16];
    let theirs = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(theirs.signed()).unwrap());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: [0x77; 16]
        }
    );
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        mine.signed()
    );
    assert!(signer.approved(&request).unwrap().is_none());
    assert!(!signer.holds_claim(&request).unwrap());
    drop(signer);
    let signer = reopened(&world, store, &router, notes()).await;
    assert!(!signer.holds_claim(&request).unwrap());
}

#[tokio::test]
async fn test_provider_loss_drops_a_claim_once_another_installs_version_removes_the_app() {
    // A recovery is declared with an approval's claim undelivered, and the new service takes
    // its version, the answer lost. Declared there again, the service holds another install's
    // newer version, which removes the app: that version is the newest, and the base this
    // install's recovery built on keeps no claim, since this install delivers none (Dispatch
    // spec 4.3, 12.6 step 1; Dispatch wire 3.10.1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = signer.approve(review).await.unwrap().request;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    signer
        .declare_provider_loss("https://unanswered.example", confirmed())
        .await
        .unwrap_err();
    assert!(signer.holds_claim(&request).unwrap());
    let taken = service.identity_doc().unwrap();
    let id = app.keys.app_id_bytes();
    let mut body = taken.body().clone();
    body.version += 1;
    body.signer = [0x77; 16];
    body.apps.retain(|listed| listed.app_id != id);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: id,
        distrust_from: world.clock.now_ms(),
    });
    let theirs = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    service.deliver_identity(&theirs).unwrap();
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy {
            install: [0x77; 16]
        }
    );
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        theirs.signed()
    );
    assert!(signer.approved(&request).unwrap().is_none());
    assert!(!signer.holds_claim(&request).unwrap());
    drop(signer);
    let signer = reopened(&world, store, &router, notes()).await;
    assert!(!signer.holds_claim(&request).unwrap());
}

#[tokio::test]
async fn test_provider_loss_keeps_the_claim_of_an_approval_in_flight() {
    // The lost service took the version listing a new app, its answer lost. The recovery
    // builds on that version; the first service refuses the recovery's version, and the
    // second takes one built on the same base: the approval's claim, kept for the base, is
    // released with it (Dispatch spec 12.6 step 1; Dispatch wire 3.10.1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.approve(review).await.unwrap_err();
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(signer.holds_claim(&request).unwrap());
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.listed_cert(&app.keys.app_id_bytes()).is_some());
    let released = signer.approved(&request).unwrap().unwrap();
    pubky_dispatch_core::records::ApprovalClaim::from_plaintext(&released.claim)
        .unwrap()
        .verify(&world.key.public(), &app.auth)
        .unwrap();
}

#[tokio::test]
async fn test_provider_loss_carries_a_removal_in_flight() {
    // The lost service took a revocation, and the version removing the app never got
    // through: the recovery is built on that version, so the app stays removed, its App ID
    // named in the enrollment, and nothing is left pending (Dispatch spec 12.6 step 1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let before = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.listed_cert(&id).is_none());
    assert!(recovered.body().removed.iter().any(|r| r.app_id == id));
    assert_eq!(recovered.data_epoch(), before.data_epoch() + 1);
    assert!(
        service.kept_app_ids().contains(&id),
        "named in the enrollment"
    );
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. })),
        "{:?}",
        signer.alerts()
    );
}

#[tokio::test]
async fn test_provider_loss_sends_a_revocation_the_lost_service_took_again() {
    // The lost service took a revocation, then failed before the version removing the app
    // was signed: the new service hasn't taken it, so the alert for a revocation not
    // completed there says so (Dispatch spec 12.6 step 1, 12.2).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    // The check before the revocation and the revocation go through; the read before the
    // removal doesn't.
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 2,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: true
    }));
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    // Neither the revocation, sent before publication and again with the removal, nor the
    // version removing the app gets through there.
    for _ in 0..2 {
        service.fail_next(Fault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.listed_cert(&id).is_some(), "still listed");
    assert!(
        signer.alerts().contains(&Alert::RevocationPending {
            app_id: id,
            at_dispatch: false
        }),
        "{:?}",
        signer.alerts()
    );
}

#[tokio::test]
async fn test_provider_loss_stops_at_a_newer_own_backup() {
    // The backup holds a newer version of this install's own than its records, while the
    // Homeserver's copy is at the mark: the records are behind, which the recovery's check
    // of the backup finds before anything is signed or sent (Dispatch spec 12.6 step 1, wire
    // 3.13).
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let mine = signer.identity_doc().unwrap().unwrap();
    let mut body = mine.body().clone();
    body.version += 1;
    body.record_max_age = Some(7);
    let own = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        own.clone(),
        world.backup().account_created(),
        &[],
        &[],
        pubky_dispatch_core::records::Limits::default(),
        &[],
        Some(mine.hash()),
    )
    .unwrap();
    let backup = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(&backup).unwrap(),
    );
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        Refusal::RecordsBehind {
            version: own.version()
        }
        .into()
    );
    assert!(router.log().is_empty(), "nothing sent");
    assert!(service.identity_doc().is_none());
}

/// A recovery whose version the new service refused for good, once its backup was written:
/// the signer, the service, the router, the lost version and the refused one.
async fn refused_after_its_backup(
    world: &World,
) -> (
    Signer,
    Arc<ScriptedDispatch>,
    Arc<Router>,
    pubky_dispatch_core::records::IdentityDoc,
    pubky_dispatch_core::records::IdentityDoc,
) {
    let (mut signer, service, router) = lost_with_an_app(world, notes()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let refused = world.backup().identity_doc().clone();
    assert_eq!(refused.body().recovery_from, Some(lost.generation()));
    (signer, service, router, lost, refused)
}

#[tokio::test]
async fn test_provider_loss_restored_mid_recovery_on_a_new_install_declares_again() {
    // The backup holds a recovery's version the service refused: an install restored from
    // it is recovering, refused there, and declares the loss again at another service, the
    // lost generation the same and the version higher (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (signer, service, router, lost, refused) = refused_after_its_backup(&world).await;
    drop(signer);
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let store = Arc::new(MemoryStore::new());
    let mut env = world.env_with(store.clone(), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(
        restored.identity_doc().unwrap().unwrap().hash(),
        refused.hash()
    );
    assert_eq!(
        restored.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = restored
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert_eq!(recovered.body().recovery_from, Some(lost.generation()));
    assert!(recovered.version() > refused.version());
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert_eq!(restored.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_restored_mid_recovery_in_place_declares_again() {
    // The same, restored in place: the restore delivers the backup's version again, is
    // refused, and the recovery is declared again elsewhere (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router, lost, refused) = refused_after_its_backup(&world).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let restored = signer.restore(confirmed()).await.unwrap();
    assert_eq!(restored.hash(), refused.hash());
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert_eq!(recovered.body().recovery_from, Some(lost.generation()));
    assert!(recovered.version() > refused.version());
}

#[tokio::test]
async fn test_provider_loss_restored_mid_recovery_is_returned_by_each_call() {
    // The backup holds a recovery's version, which its service refuses, or which it can't be
    // reached for: the call that goes on by itself and the take-over return the signer with
    // that recovery in progress, and so does the call made again. The loss is then declared
    // again elsewhere (Dispatch spec 12.6 step 1, 12.8).
    for (own, refuses) in [(true, true), (true, false), (false, true), (false, false)] {
        let label = format!("own {own}, refuses {refuses}");
        let world = World::new();
        let (signer, service, router, lost, _) = refused_after_its_backup(&world).await;
        let install = signer.install_id();
        drop(signer);
        let origin = NEW_ORIGIN.to_owned();
        let status = if refuses {
            service.fail_next(Fault::Error {
                path: "/identity".into(),
                code: pubky_dispatch_core::http::ErrorCode::BadRequest,
                current: serde_json::Value::Null,
            });
            SignerStatus::RecoveryRefused { origin }
        } else {
            router.remove(NEW_ORIGIN);
            SignerStatus::Recovering { origin }
        };
        let store = Arc::new(MemoryStore::new());
        let mut install_ids = Vec::new();
        for call in ["first", "again"] {
            let mut env = world.env_with(store.clone(), notes());
            env.transport = router.clone();
            let action = UserAction::started();
            let restored = if own {
                Signer::restore_own(env, world.keyring(), install, action).await
            } else {
                Signer::take_over_signing(env, world.keyring(), action).await
            };
            let restored = restored.unwrap_or_else(|error| panic!("{label}, {call}: {error:?}"));
            assert_eq!(restored.signer.status(), status, "{label}, {call}");
            assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new(), "{label}, {call}");
            install_ids.push(restored.signer.install_id());
        }
        assert_eq!(install_ids[0], install_ids[1], "{label}");

        let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
        let mut signer = reopened(&world, store, &router, notes()).await;
        let recovered = signer
            .declare_provider_loss(THIRD_ORIGIN, confirmed())
            .await
            .unwrap();
        assert_eq!(recovered.body().recovery_from, Some(lost.generation()));
        signs_again(&world, &mut signer, &third).await;
    }
}

#[tokio::test]
async fn test_provider_loss_ended_by_a_newer_signer_is_no_signer_to_return() {
    // The recovery's version was never answered. Another install restored from its backup and
    // signs at the new service, or a copy of this one goes on there, and this install found
    // that in an earlier run. The records still say that a provider loss is in progress, but
    // no call returns a signer that doesn't sign for it (Dispatch spec 4.3, 12.8).
    for other in [true, false] {
        for own in [true, false] {
            let label = format!("other {other}, own {own}");
            let world = World::new();
            let store = Arc::new(MemoryStore::new());
            let (mut signer, service, router) =
                lost_with_an_app_in(&world, notes(), store.clone()).await;
            let install = signer.install_id();
            service.fail_next(Fault::Unreachable {
                path: "/identity".into(),
                after: 0,
            });
            let stopped = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
            assert!(matches!(stopped, Err(SignerError::Dispatch(_))), "{label}");
            drop(signer);
            let env = |store: &Arc<MemoryStore>| {
                let mut env = world.env_with(store.clone(), notes());
                env.transport = router.clone();
                env
            };
            let elsewhere = Arc::new(MemoryStore::new());
            if other {
                let action = UserAction::started();
                let taken = Signer::take_over_signing(env(&elsewhere), world.keyring(), action);
                assert_ne!(taken.await.unwrap().signer.install_id(), install);
            } else {
                replace(&world, &elsewhere, &snapshot(&world, &store));
                let mut copy = reopened(&world, elsewhere, &router, notes()).await;
                copy.resume().await.unwrap();
                copy.set_record_max_age(Some(60)).await.unwrap();
            }
            let held = service.identity_doc().unwrap();
            let named = held.body().signer;
            assert_eq!(named == install, !other, "{label}");
            let mut signer = reopened(&world, store.clone(), &router, notes()).await;
            signer.resume().await.unwrap_err();
            let status = if other {
                SignerStatus::ManagedBy { install: named }
            } else {
                SignerStatus::RecordsBehind {
                    version: held.version(),
                }
            };
            assert_eq!(signer.status(), status, "{label}");
            drop(signer);

            let action = UserAction::started();
            let restored = if own {
                Signer::restore_own(env(&store), world.keyring(), install, action).await
            } else {
                Signer::take_over_signing(env(&store), world.keyring(), action).await
            };
            if own && other {
                let refused = restored.unwrap_err();
                assert_eq!(refused, SignerError::NotNamed { install: named });
                assert_eq!(service.identity_doc().unwrap().hash(), held.hash());
                continue;
            }
            let restored = restored.unwrap_or_else(|error| panic!("{label}: {error:?}"));
            assert_eq!(restored.signer.status(), SignerStatus::Signing, "{label}");
            let signing = restored.signer.install_id();
            assert_ne!(signing, install, "{label}");
            let newest = service.identity_doc().unwrap();
            assert_eq!(newest.body().signer, signing, "{label}");
            assert!(newest.version() > held.version(), "{label}");
        }
    }
}

#[tokio::test]
async fn test_provider_loss_restored_mid_recovery_completes_it() {
    // The install stopped after the recovery's backup, its delivery never sent: an install
    // restored from that backup delivers it, and the recovery is done there, the admission
    // ended (Dispatch spec 12.6, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let backed_up = world.backup().identity_doc().clone();
    drop(signer);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    restored.resume().await.unwrap();
    let held = service.identity_doc().unwrap();
    assert_eq!(held.generation(), backed_up.generation());
    assert!(
        held.version() > backed_up.version(),
        "the restore's own next version"
    );
    assert!(!service.admission_staged());
    assert_eq!(restored.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_admission_end_owed_after_a_restore_in_place() {
    // As after a restore on a new install: restored in place, the install still finds the
    // wait from the service's `GET /apps`, and ends it (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/recovery/admission".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(service.admission_staged());
    signer.restore(confirmed()).await.unwrap();
    signer.resume().await.unwrap();
    assert!(!service.admission_staged());
}

/// The signer signs again after its recovery: a new version, delivered at `at` and
/// published.
async fn signs_again(world: &World, signer: &mut Signer, at: &ScriptedDispatch) {
    let doc = signer.set_record_max_age(Some(77)).await.unwrap();
    assert_eq!(at.identity_doc().unwrap().hash(), doc.hash());
    assert_eq!(world.published().unwrap().hash(), doc.hash());
}

/// A recovery refused at the new service because its app limit is below the listed apps,
/// once the version's backup was written.
async fn refused_for_its_app_limit(world: &World) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    let (mut signer, service, router) = lost_with_an_app(world, notes()).await;
    service.set_enroll_limits(pubky_dispatch_core::records::Limits {
        app_limit: 0,
        ..pubky_dispatch_core::records::Limits::default()
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(service.identity_doc().is_none());
    (signer, service, router)
}

#[tokio::test]
async fn test_provider_loss_refused_for_an_app_limit_then_another_provider() {
    // A provider whose app limit is below the listed apps refuses the recovery with `400`:
    // another provider is declared next, and the signer signs there (Dispatch spec 12.6).
    let world = World::new();
    let (mut signer, _, router) = refused_for_its_app_limit(&world).await;
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.body().recovery_from, Some(1));
    signs_again(&world, &mut signer, &third).await;
}

#[tokio::test]
async fn test_provider_loss_refused_for_an_app_limit_restored_in_place() {
    // The backup holds the refused version; restored in place, the recovery is in progress,
    // and declared at another provider from the lost generation (Dispatch spec 12.6, wire 3.13).
    let world = World::new();
    let (mut signer, _, router) = refused_for_its_app_limit(&world).await;
    signer.restore(confirmed()).await.unwrap();
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.body().recovery_from, Some(1));
    signs_again(&world, &mut signer, &third).await;
}

#[tokio::test]
async fn test_provider_loss_refused_for_an_app_limit_restored_on_a_new_install() {
    // The same backup restored on a new install (Dispatch spec 12.6, wire 3.13).
    let world = World::new();
    let (signer, _, router) = refused_for_its_app_limit(&world).await;
    drop(signer);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = restored
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.body().recovery_from, Some(1));
    signs_again(&world, &mut restored, &third).await;
}

#[tokio::test]
async fn test_provider_loss_restored_mid_recovery_with_the_service_gone() {
    // The recovery's version is backed up, its delivery never answered, and the service is
    // then gone: a new install restored from the backup is recovering there, and declares
    // the loss again elsewhere (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    drop(signer);
    router.remove(NEW_ORIGIN);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(
        restored.status(),
        SignerStatus::Recovering {
            origin: NEW_ORIGIN.into()
        }
    );
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = restored
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.body().recovery_from, Some(1));
    signs_again(&world, &mut restored, &third).await;
}

#[tokio::test]
async fn test_provider_loss_declared_again_where_its_version_is_in_flight() {
    // The service took the recovery's version and its answer was lost: declaring again at
    // that service sends the same version again, which it takes, rather than a second one
    // at the same generation (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    let enrollments = |router: &Router| {
        router
            .log()
            .iter()
            .filter(|line| line.contains("/enroll"))
            .count()
    };
    let enrolled = enrollments(&router);
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.hash(), taken.hash());
    assert_eq!(enrollments(&router), enrolled, "no second enrollment");
    signs_again(&world, &mut signer, &service).await;
}

#[tokio::test]
async fn test_provider_loss_never_takes_its_own_earlier_version_as_records_behind() {
    // A service answers the recovery's version with `409 stale_identity` carrying the
    // first declaration's version, which another service took: this recovery's own, so
    // never records behind. The delivery is over, and the loss is declared again elsewhere
    // (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let first = service.identity_doc().unwrap();
    let holding = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    holding.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::StaleIdentity,
        current: serde_json::json!({ "identity": first.signed() }),
    });
    let error = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: THIRD_ORIGIN.into()
        },
        "{error:?}"
    );
    let fourth = service_on(&world, &router, "https://fourth.example", 0x7e);
    let recovered = signer
        .declare_provider_loss("https://fourth.example", confirmed())
        .await
        .unwrap();
    assert!(recovered.version() > first.version());
    signs_again(&world, &mut signer, &fourth).await;
}

#[tokio::test]
async fn test_provider_loss_refused_for_a_missing_homeserver_copy() {
    // Another install took over at the lost service and published there; this install,
    // behind, never saw it, and the Homeserver's copy and the backup are gone since. The
    // records don't explain a missing copy, so the declaration is refused until the user
    // confirms no other install signs (Dispatch spec 12.6 step 1, 4.3).
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let mine = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let other = world.other_install_version(&mine, [0x77; 16]);
    world.dispatch.deliver_identity(&other).unwrap();
    for path in [
        IDENTITY_PATH,
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
    ] {
        world.homeserver.files.lock().unwrap().remove(path);
    }
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(error, Refusal::HomeserverCopyMissing.into());
    assert!(router.log().is_empty(), "nothing sent");
    let recovered = signer
        .declare_provider_loss_confirming_records(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert!(signer.alerts().contains(&Alert::BackupMissing));
}

#[tokio::test]
async fn test_provider_loss_refused_for_an_unreadable_homeserver_copy() {
    // A Homeserver copy that doesn't verify, which the signer's own steps never leave, is
    // refused the same way, with the same way past it (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    drop(signer);
    world.homeserver.set(
        IDENTITY_PATH,
        b"{\"body\":\"garbage\",\"sig\":\"x\"}".to_vec(),
    );
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(error, Refusal::HomeserverCopyUnreadable.into());
    assert!(router.log().is_empty(), "nothing sent");
    let recovered = signer
        .declare_provider_loss_confirming_records(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
}

#[tokio::test]
async fn test_provider_loss_resumed_refuses_a_missing_copy_it_didnt_waive() {
    // The declaration found the Homeserver's copy; before the backup is written, the copy
    // and the backup are gone. The resumed recovery doesn't write the backup over without
    // that copy (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    for path in [
        IDENTITY_PATH,
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
    ] {
        world.homeserver.files.lock().unwrap().remove(path);
    }
    assert_eq!(
        signer.resume().await.unwrap_err(),
        Refusal::HomeserverCopyMissing.into()
    );
    assert!(service.identity_doc().is_none());
}

#[tokio::test]
async fn test_provider_loss_resumed_stops_at_a_take_over_behind_an_unreadable_backup() {
    // As at a missing backup: one that doesn't open is written over only when the
    // Homeserver's copy agrees, and another install's newer version there stops the resumed
    // recovery (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let mine = signer.identity_doc().unwrap().unwrap();
    let theirs = world.other_install_version(&mine, [0x77; 16]);
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(theirs.signed()).unwrap());
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        b"not a backup".to_vec(),
    );
    assert_eq!(
        signer.resume().await.unwrap_err(),
        SignerError::NotNamed {
            install: [0x77; 16]
        }
    );
    assert!(service.identity_doc().is_none());
}

#[tokio::test]
async fn test_provider_loss_revokes_at_the_new_service_before_publication() {
    // A revocation pending at the loss: the app is revoked at the new service right after
    // the delivery, before the publication through which apps find it, so a failed
    // publication leaves it revoked there (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
    assert!(
        router
            .log()
            .iter()
            .any(|line| line.contains(NEW_ORIGIN) && line.contains("/revoke")),
        "revoked there"
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_none());
}

#[tokio::test]
async fn test_provider_loss_tells_the_user_while_the_admission_end_fails() {
    // The admission's end keeps failing: the user is told, and the alert goes once it ends
    // (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Error {
        path: "/recovery/admission".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(service.admission_staged());
    assert!(signer.alerts().contains(&Alert::AdmissionNotEnded));
    signer.resume().await.unwrap();
    assert!(!service.admission_staged());
    assert!(!signer.alerts().contains(&Alert::AdmissionNotEnded));
}

#[tokio::test]
async fn test_provider_loss_admission_end_owed_after_restores_while_it_fails() {
    // The admission's end fails at the declaration and again at the restores' own runs: a
    // later run ends it, in place and on a new install (Dispatch spec 12.6 step 2).
    for in_place in [true, false] {
        let world = World::new();
        let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
        for _ in 0..4 {
            service.fail_next(Fault::Error {
                path: "/recovery/admission".into(),
                code: pubky_dispatch_core::http::ErrorCode::Conflict,
                current: serde_json::Value::Null,
            });
        }
        signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap();
        let mut signer = if in_place {
            signer.restore(confirmed()).await.unwrap();
            signer
        } else {
            drop(signer);
            let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
            env.transport = router.clone();
            Signer::restore_new(env, world.keyring(), confirmed())
                .await
                .unwrap()
        };
        for _ in 0..4 {
            let _ = signer.resume().await;
        }
        assert!(!service.admission_staged(), "in place: {in_place}");
    }
}

#[tokio::test]
async fn test_provider_loss_takes_its_own_earlier_version_the_service_holds() {
    // The service answers the recovery's version with `409 stale_identity` carrying another
    // version of this recovery that it holds, as a service that took an earlier delivery
    // does: this install signed it for this recovery, so it is the recovery delivered,
    // never records behind (Dispatch spec 12.6 step 1, wire 7.4.2).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let in_flight = world.backup().identity_doc().clone();
    let mut body = in_flight.body().clone();
    body.record_max_age = Some(5);
    let held = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::StaleIdentity,
        current: serde_json::json!({ "identity": held.signed() }),
    });
    // The scripted service doesn't hold that version itself, so the run stops at its next
    // read; the records already took it.
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(signer.identity_doc().unwrap().unwrap().hash(), held.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RecordsBehind { .. }))
    );
}

#[tokio::test]
async fn test_provider_loss_ends_the_admission_only_after_publication() {
    // Publication comes first, since apps find the new service through it: while the
    // Homeserver refuses the version, the admission's end waits, and follows once the
    // version is published (Dispatch spec 12.6 step 2).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    signer.resume().await.unwrap_err();
    assert!(service.identity_doc().is_some(), "delivered");
    assert!(service.admission_staged(), "not before publication");
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert!(!service.admission_staged());
}

#[tokio::test]
async fn test_provider_loss_missing_copy_needs_confirming_once_a_version_was_published() {
    // This install published a version, then delivered a newer one whose publication
    // failed; another install took over and published, and the Homeserver's copy and the
    // backup are gone since. An unpublished newest version doesn't explain the missing
    // copy, since an earlier one was published: the user's word is needed (Dispatch spec 12.6
    // step 1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    signer.set_record_max_age(Some(33)).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    let mine = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let other = world.other_install_version(&mine, [0x77; 16]);
    world.dispatch.deliver_identity(&other).unwrap();
    for path in [
        IDENTITY_PATH,
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
    ] {
        world.homeserver.files.lock().unwrap().remove(path);
    }
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    assert_eq!(
        signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap_err(),
        Refusal::HomeserverCopyMissing.into()
    );
    assert!(router.log().is_empty(), "nothing sent");
}

#[tokio::test]
async fn test_provider_loss_missing_copy_explained_when_nothing_was_ever_published() {
    // The account's first version was delivered and never published: the missing copy is
    // explained, and the declaration needs no confirmation (Dispatch spec 12.6 step 1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    signer.resume().await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(world.published().is_none());
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
}

/// The first declaration's version taken at the new service, its answer lost, then the loss
/// declared at a second service that never answers: the signer, the first service, the
/// router and the version taken there.
async fn taken_then_declared_elsewhere(
    world: &World,
) -> (
    Signer,
    Arc<ScriptedDispatch>,
    Arc<Router>,
    pubky_dispatch_core::records::IdentityDoc,
) {
    let (mut signer, service, router) = lost_with_an_app(world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    let second = service_on(world, &router, THIRD_ORIGIN, 0x6e);
    second.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    (signer, service, router, taken)
}

#[tokio::test]
async fn test_provider_loss_declared_again_where_an_earlier_version_was_taken() {
    // Declared again at the first service: it serves the version it took, so the signer
    // reads it there under the key its enrollment answered, before any new enrollment, and
    // takes it as the recovery delivered (Dispatch spec 12.6 step 1, wire 3.7).
    let world = World::new();
    let (mut signer, service, router, taken) = taken_then_declared_elsewhere(&world).await;
    let enrollments = |router: &Router| {
        router
            .log()
            .iter()
            .filter(|line| line.contains(NEW_ORIGIN) && line.contains("/enroll"))
            .count()
    };
    let enrolled = enrollments(&router);
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.hash(), taken.hash());
    assert_eq!(enrollments(&router), enrolled, "no new enrollment");
    signs_again(&world, &mut signer, &service).await;
}

#[tokio::test]
async fn test_provider_loss_takes_its_version_from_a_stale_answer() {
    // The read before enrolling again doesn't get through, so the signer enrolls: the
    // service, which serves the version it took, answers with its one key, and refuses the
    // new version with `409 stale_identity` carrying the version it took. The signer takes
    // that version as the recovery delivered (Dispatch spec 12.6 step 1, wire 3.7, 7.4.2).
    let world = World::new();
    let (mut signer, service, _, taken) = taken_then_declared_elsewhere(&world).await;
    service.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.hash(), taken.hash());
    assert_eq!(service.identity_doc().unwrap().hash(), taken.hash());
    signs_again(&world, &mut signer, &service).await;
}

#[tokio::test]
async fn test_provider_loss_ends_a_delivery_whose_held_copy_names_another_key() {
    // A `409 stale_identity` carrying this recovery's version under another key of that
    // service isn't the version it holds for this enrollment: the delivery is over, and the
    // loss is declared again (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let in_flight = world.backup().identity_doc().clone();
    let mut body = in_flight.body().clone();
    body.inbox.service_key = [0x42; 32];
    let held = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::StaleIdentity,
        current: serde_json::json!({ "identity": held.signed() }),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
}

#[tokio::test]
async fn test_provider_loss_takes_a_newer_own_version_as_records_behind() {
    // A `409 stale_identity` carrying a version of this install's own above every version it
    // signed is no version of this recovery: the records are behind (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let in_flight = world.backup().identity_doc().clone();
    let mut body = in_flight.body().clone();
    body.version += 5;
    let held = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::StaleIdentity,
        current: serde_json::json!({ "identity": held.signed() }),
    });
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        Refusal::RecordsBehind {
            version: held.version()
        }
        .into()
    );
}

#[tokio::test]
async fn test_provider_loss_restored_recovery_taken_later_names_the_restored_install() {
    // A new install restored mid-recovery while the service can't be reached; a later run
    // delivers the recovery's version, which names the first install, so the restored one
    // signs the version naming itself, as a restore does, and the first stops signing
    // (Dispatch wire 3.13, spec 12.6 step 1).
    let world = World::new();
    let (mut original, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    original
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    service.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(
        restored.status(),
        SignerStatus::Recovering {
            origin: NEW_ORIGIN.into()
        }
    );
    restored.resume().await.unwrap();
    let held = service.identity_doc().unwrap();
    assert_eq!(held.body().signer, restored.install_id());
    assert_eq!(restored.status(), SignerStatus::Signing);
    original.resume().await.unwrap_err();
    assert!(matches!(original.status(), SignerStatus::ManagedBy { .. }));
}

#[tokio::test]
async fn test_provider_loss_later_version_restored_while_the_service_is_unreachable() {
    // A backup at a later version of a recovered generation, built on the one before, is no
    // recovery's version: restored while its service can't be reached, the restore fails
    // with that error, not as a stale backup (Dispatch wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    signs_again(&world, &mut signer, &service).await;
    drop(signer);
    router.remove(NEW_ORIGIN);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let error = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Transport(_))
        ),
        "{error:?}"
    );
}

/// The enrollments sent to `origin`, as `router` logged them.
fn enrollments_at(router: &Router, origin: &str) -> usize {
    router
        .log()
        .iter()
        .filter(|line| line.contains(origin) && line.contains("/enroll"))
        .count()
}

/// The service's next `n` enrollments are answered `code`, signed with its key.
fn enrollment_errors(
    service: &ScriptedDispatch,
    code: pubky_dispatch_core::http::ErrorCode,
    n: usize,
) {
    for _ in 0..n {
        service.fail_next(Fault::Error {
            path: "/enroll".into(),
            code,
            current: serde_json::Value::Null,
        });
    }
}

#[tokio::test]
async fn test_provider_loss_enrollment_sent_again_after_refusal() {
    // The observed target authenticates the refusal; the same enrollment goes again and
    // the recovery completes (Dispatch account binding 3).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    enrollment_errors(
        &service,
        pubky_dispatch_core::http::ErrorCode::BadRequest,
        1,
    );
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(enrollments_at(&router, NEW_ORIGIN), 2);
}

#[tokio::test]
async fn test_provider_loss_enrollment_refusal_preserves_its_continuation() {
    // A bounded run stops on its refusal. Reload and resume retain the original action
    // and observed target, without another discovery (Dispatch account binding 3).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let start = world.transport.requests().len();
    enrollment_errors(
        &world.dispatch,
        pubky_dispatch_core::http::ErrorCode::BadRequest,
        4,
    );
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    let sent = world.transport.requests();
    let initial: Vec<_> = sent[start..]
        .iter()
        .filter(|r| r.path_and_query.ends_with("/enroll"))
        .collect();
    assert_eq!(initial.len(), 3);
    let original = initial[0].body.clone();
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: DISPATCH_ORIGIN.into()
        }
    );
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let sent = world.transport.requests();
    let retries: Vec<_> = sent[start..]
        .iter()
        .filter(|r| r.path_and_query.ends_with("/enroll"))
        .collect();
    assert_eq!(retries.len(), 5);
    assert!(retries.iter().all(|r| r.body == original));
    assert_eq!(
        sent[start..]
            .iter()
            .filter(|r| r.path_and_query.ends_with("/account"))
            .count(),
        1
    );
    signs_again(&world, &mut signer, &world.dispatch).await;
}

#[tokio::test]
async fn test_provider_loss_enrollment_errors_of_a_pinned_service_are_checked_with_its_key() {
    // Declared in place: the service's key is pinned, so its enrollment errors are checked
    // with it and read as its word, `400` and all. Past the bound the same action stays
    // pending (Dispatch account binding 3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    enrollment_errors(
        &world.dispatch,
        pubky_dispatch_core::http::ErrorCode::BadRequest,
        3,
    );
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: DISPATCH_ORIGIN.into()
        }
    );
}

#[tokio::test]
async fn test_provider_loss_in_place_at_a_serving_service() {
    // Declared at the same service while it still serves: the enrollment is answered with the
    // service's one key, the one pinned, and the version naming it starts the account afresh
    // there, its revoked App IDs kept (Dispatch spec 12.6 step 1, wire 3.3, 3.7, 7.4.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let gone = App::with_keys(
        pubky_dispatch_core::keys::AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [8; 32],
    );
    world.approve(&mut signer, &gone).await;
    signer
        .revoke(gone.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let lost = signer.identity_doc().unwrap().unwrap();
    let recovered = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(
        world
            .dispatch
            .kept_app_ids()
            .contains(&gone.keys.app_id_bytes()),
        "the App ID held for the next generation is kept"
    );
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert_eq!(recovered.body().recovery_from, Some(lost.generation()));
    assert_eq!(
        recovered.inbox().service_key,
        lost.inbox().service_key,
        "the one service key"
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().hash(),
        recovered.hash()
    );
    assert_eq!(world.dispatch.generation(), recovered.generation());
    signs_again(&world, &mut signer, &world.dispatch).await;
}

/// A provider loss declared at the same, still serving, service, stopped after its backup
/// was written and before its version reached the service: the enrollment answered the one
/// service key, the backup's version names it, and the service still serves the lost
/// generation.
async fn in_place_stopped_before_its_delivery(
    world: &World,
) -> (
    Signer,
    Arc<MemoryStore>,
    pubky_dispatch_core::records::IdentityDoc,
    pubky_dispatch_core::records::IdentityDoc,
) {
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let backed_up = world.backup().identity_doc().clone();
    assert_eq!(backed_up.body().recovery_from, Some(lost.generation()));
    assert_eq!(backed_up.inbox().service_key, lost.inbox().service_key);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), lost.hash());
    (signer, store, lost, backed_up)
}

#[tokio::test]
async fn test_provider_loss_in_place_restored_on_a_new_install_before_its_delivery() {
    // The backup names the service's one key, and the service still serves the lost
    // generation: its copy of that generation counts as no copy, the restore delivers the
    // recovery's version, and the recovery is done (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (signer, _, lost, backed_up) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let env = world.env(Arc::new(MemoryStore::new()));
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    restored.resume().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.generation(), lost.generation() + 1);
    assert_eq!(held.inbox().service_key, backed_up.inbox().service_key);
    assert!(held.version() >= backed_up.version());
    assert_eq!(world.dispatch.generation(), held.generation());
    assert_eq!(restored.status(), SignerStatus::Signing);
    signs_again(&world, &mut restored, &world.dispatch).await;
}

#[tokio::test]
async fn test_provider_loss_in_place_restored_while_the_service_fails_stop() {
    // The service the recovery is declared at answers the signed notice for the lost
    // generation, as a lost service does: it holds no copy the restore can use, and the
    // restore goes on with the recovery (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let notice = pubky_dispatch_core::http::RecoveryNotice {
        generation: lost.generation(),
        reason: pubky_dispatch_core::http::NoticeReason::Behind,
        permanent: false,
    };
    world.dispatch.fail_next(Fault::Error {
        path: "/apps".into(),
        code: pubky_dispatch_core::http::ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    let env = world.env(Arc::new(MemoryStore::new()));
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    restored.resume().await.unwrap();
    assert_eq!(world.dispatch.generation(), lost.generation() + 1);
    assert_eq!(restored.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_in_place_restore_refuses_a_notice_of_another_generation() {
    // A notice naming neither the lost generation nor the recovery's is no copy the restore
    // can take: it fails, nothing taken (Dispatch wire 3.13).
    let world = World::new();
    let (signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let notice = pubky_dispatch_core::http::RecoveryNotice {
        generation: lost.generation() + 5,
        reason: pubky_dispatch_core::http::NoticeReason::Behind,
        permanent: false,
    };
    world.dispatch.fail_next(Fault::Error {
        path: "/apps".into(),
        code: pubky_dispatch_core::http::ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    let env = world.env(Arc::new(MemoryStore::new()));
    let error = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch { status: 503, .. })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_in_place_restore_refuses_a_copy_at_the_recoverys_version() {
    // Under the key it served, the service holds a version of the lost generation at the
    // recovery's version, another install's: the backup is stale, as for any other copy
    // (Dispatch wire 3.13).
    let world = World::new();
    let (signer, _, lost, backed_up) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let other = world.other_install_version(&lost, [0x77; 16]);
    assert!(other.version() >= backed_up.version());
    world.dispatch.deliver_identity(&other).unwrap();
    let env = world.env(Arc::new(MemoryStore::new()));
    let error = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(error, SignerError::Refused(Refusal::StaleBackup)),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_in_place_refused_delivery_is_refused_for_good() {
    // The service refuses the version that starts the new generation, signing the refusal
    // with the key it serves: a refusal, read as one, and not sent again (Dispatch wire 7.4.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let lost = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch { status: 400, .. })
        ),
        "{error:?}"
    );
    let refused = SignerStatus::RecoveryRefused {
        origin: DISPATCH_ORIGIN.into(),
    };
    assert_eq!(signer.status(), refused);
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), refused);
    assert_eq!(world.dispatch.generation(), lost.generation());
}

#[tokio::test]
async fn test_provider_loss_in_place_keeps_the_lost_generations_key_through_an_outage() {
    // The service changed its key, still serves the lost generation under the earlier one,
    // and has no trusted time for a while: it answers every request with `503 unavailable`
    // under the new key, before it looks at the account. That doesn't show the new key
    // serving the account, so the refusal the earlier key signs afterwards is still read as
    // one (Dispatch spec 10.1, 12.5, Dispatch wire 7.4.2).
    use pubky_dispatch_core::http::ErrorCode;
    let world = World::new();
    let (first, store) = world.enrolled().await;
    let lost = first.identity_doc().unwrap().unwrap();
    drop(first);
    let mut env = world.env(store);
    env.transport = other_key_at(&world, &["/account", "/enroll"], true);
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let unavailable = || {
        for path in ["/identity", "/apps"] {
            world.dispatch.fail_next(Fault::ErrorSignedWith {
                path: path.into(),
                code: ErrorCode::Unavailable,
                secret: OTHER_KEY,
            });
        }
    };
    let waits = |error: &SignerError| {
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::BadServiceSignature {
                status: 503
            })
        )
    };
    unavailable();
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(waits(&error), "{error:?}");
    for _ in 0..3 {
        unavailable();
        let error = signer.resume().await.unwrap_err();
        assert!(waits(&error), "{error:?}");
        assert_eq!(
            signer.status(),
            SignerStatus::Recovering {
                origin: DISPATCH_ORIGIN.into()
            }
        );
    }
    world.dispatch.fail_next(refusal_400());
    let error = signer.resume().await.unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    assert_eq!(signer.status(), refused_at(DISPATCH_ORIGIN));
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), lost.hash());
}

#[tokio::test]
async fn test_provider_loss_in_place_restored_and_refused_is_refused_for_good() {
    let world = World::new();
    let (signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let env = world.env(Arc::new(MemoryStore::new()));
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let refused = SignerStatus::RecoveryRefused {
        origin: DISPATCH_ORIGIN.into(),
    };
    assert_eq!(restored.status(), refused);
    restored.resume().await.unwrap();
    assert_eq!(restored.status(), refused);
    assert_eq!(world.dispatch.generation(), lost.generation());
}

#[tokio::test]
async fn test_provider_loss_in_place_again_reads_under_the_newer_generations_key() {
    // A second recovery in place, after one that completed: its window's answers are signed
    // with the key the first one's version named, not the key before it.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    signs_again(&world, &mut signer, &world.dispatch).await;
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch { status: 400, .. })
        ),
        "{error:?}"
    );
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: DISPATCH_ORIGIN.into()
        }
    );
    assert_eq!(world.dispatch.generation(), first.generation());
}

#[tokio::test]
async fn test_provider_loss_in_place_restored_refused_and_declared_again_there() {
    // Restored, refused, then declared again at the same service: the key the restore found
    // stays pinned there, so the new refusal is read as one too (Dispatch wire 7.4.2).
    let world = World::new();
    let (signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    for _ in 0..2 {
        world.dispatch.fail_next(Fault::Error {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        });
    }
    let env = world.env(Arc::new(MemoryStore::new()));
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let error = restored
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch { status: 400, .. })
        ),
        "{error:?}"
    );
    assert_eq!(
        restored.status(),
        SignerStatus::RecoveryRefused {
            origin: DISPATCH_ORIGIN.into()
        }
    );
    let recovered = restored
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert_eq!(world.dispatch.generation(), recovered.generation());
}

/// The generation's delivery in place, its answer signed with the key `secret` makes.
async fn in_place_delivery_signed_with(secret: [u8; 32]) {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let lost = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(Fault::SignWith {
        path: "/identity".into(),
        secret,
    });
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::BadServiceSignature {
                status: 200
            })
        ),
        "{error:?}"
    );
    // Not taken as delivered: the recovery goes on, and the same bytes sent again get the
    // service's answer under its one key.
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: DISPATCH_ORIGIN.into()
        }
    );
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.dispatch.generation(), lost.generation() + 1);
}

#[tokio::test]
async fn test_provider_loss_in_place_delivery_under_a_third_key_isnt_taken() {
    in_place_delivery_signed_with([0x33; 32]).await;
}

#[tokio::test]
async fn test_provider_loss_in_place_restore_refuses_a_third_key() {
    let world = World::new();
    let (signer, _, _, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    for _ in 0..2 {
        world.dispatch.fail_next(Fault::SignWith {
            path: "/apps".into(),
            secret: [0x33; 32],
        });
    }
    let env = world.env(Arc::new(MemoryStore::new()));
    let error = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::BadServiceSignature {
                status: 200
            })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_restored_install_needs_confirming_a_missing_copy() {
    // Records restored from a backup came from an install that published: a missing copy is
    // not explained on a new install either, also when the restore's own publication failed
    // (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    drop(signer);
    let store = Arc::new(MemoryStore::new());
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    Signer::restore_new(world.env(store.clone()), world.keyring(), confirmed())
        .await
        .unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    assert_eq!(
        signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap_err(),
        Refusal::HomeserverCopyMissing.into()
    );
}

#[tokio::test]
async fn test_provider_loss_declared_again_after_an_enrollment_never_answered_elsewhere() {
    // As above, but the second service never answers the enrollment, so the first's key
    // is still the pinned one: it is read under that key all the same (Dispatch spec 12.6
    // step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    signer
        .declare_provider_loss("https://unanswered.example", confirmed())
        .await
        .unwrap_err();
    let enrolled = router
        .log()
        .iter()
        .filter(|line| line.contains(NEW_ORIGIN) && line.contains("/enroll"))
        .count();
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.hash(), taken.hash());
    let after = router
        .log()
        .iter()
        .filter(|line| line.contains(NEW_ORIGIN) && line.contains("/enroll"))
        .count();
    assert_eq!(after, enrolled, "no new enrollment");
}

#[tokio::test]
async fn test_provider_loss_declared_again_resends_the_version_in_flight() {
    // The recovery's version never reached the service: declared again there, the same
    // version goes out again, with no new enrollment (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let in_flight = world.backup().identity_doc().clone();
    let enrollments = |router: &Router| {
        router
            .log()
            .iter()
            .filter(|line| line.contains("/enroll"))
            .count()
    };
    let enrolled = enrollments(&router);
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.hash(), in_flight.hash());
    assert_eq!(enrollments(&router), enrolled);
}

#[tokio::test]
async fn test_provider_loss_restored_then_declared_again_where_the_version_was_taken() {
    // A new install restored mid-recovery is refused there; the first install's resend then
    // gets the version taken. Declared again there, the restored install reads it under the
    // key the backup's version names, takes it as the recovery delivered, and signs the
    // version naming itself (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut original, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    original
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let backed_up = world.backup().identity_doc().clone();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(
        restored.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    original.resume().await.unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), backed_up.hash());
    restored
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    let held = service.identity_doc().unwrap();
    assert_eq!(held.body().signer, restored.install_id());
    assert_eq!(held.generation(), backed_up.generation());
    assert_eq!(restored.status(), SignerStatus::Signing);
}

/// The new install restored from the backup on the Homeserver, reaching `router`.
async fn restored_from_the_backup(world: &World, router: &Arc<Router>) -> Signer {
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap()
}

#[tokio::test]
async fn test_provider_loss_restored_install_and_its_source_end_with_one_signer() {
    // A new install restores mid-recovery while the service can't be reached and declares
    // at an origin that never answers; the first install's resend gets the version taken;
    // the new install declares again there. One install ends up signing there, and the
    // other doesn't (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut first, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    first
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    for path in ["/apps", "/identity"] {
        service.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    }
    let mut restored = restored_from_the_backup(&world, &router).await;
    restored
        .declare_provider_loss("https://unanswered.example", confirmed())
        .await
        .unwrap_err();
    first.resume().await.unwrap();
    restored
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    let held = service.identity_doc().unwrap();
    assert_eq!(held.body().signer, restored.install_id());
    assert_eq!(restored.status(), SignerStatus::Signing);
    signs_again(&world, &mut restored, &service).await;
    first.set_record_max_age(Some(41)).await.unwrap_err();
    assert!(matches!(first.status(), SignerStatus::ManagedBy { .. }));
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_keeps_its_earlier_services() {
    // The first service took the recovery's version, its answer lost; a second refused its
    // own; restored in place, the install still reads the first under the key it answered,
    // and takes that version as the recovery delivered (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    let second = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    for _ in 0..2 {
        second.fail_next(Fault::Error {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        });
    }
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    signer.restore(confirmed()).await.unwrap();
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(signer.identity_doc().unwrap().unwrap().hash(), taken.hash());
    signs_again(&world, &mut signer, &service).await;
}

#[tokio::test]
async fn test_provider_loss_judges_the_backup_before_reading_an_earlier_service() {
    // The first service took this install's version, its answer lost; the second never
    // answered its delivery; another install restored from the backup and took the second
    // service, writing its backup, its publication failing. Declared again at the first,
    // this install reads the backup first, finds the other install, and publishes nothing
    // (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    let second = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    second.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let other = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .err();
    assert!(other.is_some(), "its publication failed");
    *world.homeserver.failing_path.lock().unwrap() = None;
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(matches!(error, SignerError::NotNamed { .. }), "{error:?}");
    assert!(
        world
            .published()
            .is_none_or(|doc| doc.hash() != taken.hash()),
        "nothing published over the other install"
    );
}

#[tokio::test]
async fn test_provider_loss_owed_own_version_checks_the_copies_first() {
    // A new install restored mid-recovery while the service can't be reached; the first
    // install recovers elsewhere and publishes; the new install's resend then gets the
    // version taken. Before the version naming itself, it reads the copies a restore reads:
    // the Homeserver shows the first install's newer version, so it signs nothing, and no
    // version has two bodies (Dispatch wire 3.13, spec 4.3).
    let world = World::new();
    let (mut first, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    first
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    for path in ["/apps", "/identity"] {
        service.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    }
    let mut restored = restored_from_the_backup(&world, &router).await;
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let elsewhere = first
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    let error = restored.resume().await.unwrap_err();
    assert!(matches!(error, SignerError::NotNamed { .. }), "{error:?}");
    let held = service.identity_doc().unwrap();
    assert_ne!(held.body().signer, restored.install_id(), "nothing signed");
    assert_ne!(held.version(), elsewhere.version());
    assert_eq!(third.identity_doc().unwrap().hash(), elsewhere.hash());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_provider_loss_owed_own_version_waits_for_a_held_alarm() {
    // The owed version naming the restored install passes the signing gate: while an alarm
    // is held, the run goes on without it, and once the user clears the alarm it is signed
    // (Dispatch wire 3.13, spec 4.3).
    let world = World::new();
    let (mut first, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    first
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let backed_up = world.backup().identity_doc().clone();
    drop(first);
    for path in ["/apps", "/identity"] {
        service.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    }
    let mut restored = restored_from_the_backup(&world, &router).await;
    // Another body at that version on the Homeserver: the alarm, raised before the owed
    // version is signed.
    let mut body = backed_up.body().clone();
    body.record_max_age = Some(9);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let error = restored.resume().await.unwrap_err();
    let SignerError::Alarm(alarm) = error else {
        panic!("{error:?}")
    };
    // The Homeserver is put right, the alert still held: the run goes on, signing nothing.
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(backed_up.signed()).unwrap(),
    );
    restored.resume().await.unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), backed_up.hash());
    assert_eq!(restored.status(), SignerStatus::Alarm);
    restored
        .clear_alert(&occurrence(&restored, &alarm))
        .await
        .unwrap();
    restored.resume().await.unwrap();
    assert_eq!(
        service.identity_doc().unwrap().body().signer,
        restored.install_id()
    );
}

/// An enrollment request the scripted Dispatch answers, and whether its answer verifies
/// under the key it names.
fn answer_verifies(
    world: &World,
    request: &pubky_dispatch_client::transport::Request,
    response: &pubky_dispatch_client::transport::Response,
) -> Option<bool> {
    let named = pubky_dispatch_core::records::EnrollmentAnswer::from_json(&response.body)
        .ok()
        .map(|answer| answer.service_key)?;
    Some(
        pubky_dispatch_client::client::check_response(
            &named,
            &world.key.public(),
            &pubky_dispatch_client::client::SentRequest::of(request),
            response,
        )
        .is_ok(),
    )
}

#[tokio::test]
async fn test_scripted_enrollment_again_gets_its_kept_answer() {
    // As at the service: the same enrollment again at a serving account gets its kept
    // answer, signed with the one key it names, also after a recovery in place, which keeps
    // that key; its errors are signed with that key like every answer (Dispatch wire 3.7,
    // 7.4.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let enrollments = |world: &World| -> Vec<pubky_dispatch_client::transport::Request> {
        world
            .transport
            .requests()
            .into_iter()
            .filter(|r| r.method == "POST" && r.path_and_query == "/v1/enroll")
            .collect()
    };
    let creating = enrollments(&world).remove(0);
    let replay = world.dispatch.handle(&creating).unwrap();
    assert_eq!(replay.status, 200);
    assert_eq!(answer_verifies(&world, &creating, &replay), Some(true));
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    let kept = world.dispatch.handle(&creating).unwrap();
    assert_eq!(kept.status, 200);
    assert_eq!(answer_verifies(&world, &creating, &kept), Some(true));
    let under_the_service_key = |response: &pubky_dispatch_client::transport::Response| {
        !matches!(
            pubky_dispatch_client::client::check_response(
                &world.dispatch.service_key(),
                &world.key.public(),
                &pubky_dispatch_client::client::SentRequest::of(&creating),
                response,
            ),
            Err(pubky_dispatch_client::ClientError::BadServiceSignature { .. })
        )
    };
    world.dispatch.fail_next(Fault::Error {
        path: "/enroll".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let injected = world.dispatch.handle(&creating).unwrap();
    assert_eq!(injected.status, 400);
    assert!(under_the_service_key(&injected));
    let declared = enrollments(&world).pop().unwrap();
    let again = world.dispatch.handle(&declared).unwrap();
    assert_eq!(again.status, 200);
    assert_eq!(answer_verifies(&world, &declared, &again), Some(true));
}

#[tokio::test]
async fn test_provider_loss_publication_crash_is_recorded_by_the_next_run() {
    // The install stops after the Homeserver write of its first version and before the
    // commit that records it. The next run finds that copy already there and records it, so
    // a missing copy later still needs the user's word (Dispatch spec 12.6 step 1).
    let counted = World::new();
    let counting = Arc::new(pubky_dispatch_client::store::FaultStore::new(
        Arc::new(MemoryStore::new()),
        pubky_dispatch_client::store::Fault::None,
    ));
    let mut signer = Signer::create(
        counted.env(counting.clone()),
        counted.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let last = counting.commits();
    let world = World::new();
    let memory = Arc::new(MemoryStore::new());
    let stopping = Arc::new(pubky_dispatch_client::store::FaultStore::new(
        memory.clone(),
        pubky_dispatch_client::store::Fault::StopBefore(last),
    ));
    let mut signer = Signer::create(world.env(stopping), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap_err();
    assert!(world.published().is_some(), "written before the stop");
    drop(signer);
    let mut signer = Signer::open(world.env(memory.clone()), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    drop(signer);
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, memory, &router, notes()).await;
    assert_eq!(
        signer
            .declare_provider_loss(NEW_ORIGIN, confirmed())
            .await
            .unwrap_err(),
        Refusal::HomeserverCopyMissing.into()
    );
}

#[tokio::test]
async fn test_provider_loss_pre_read_takes_only_this_recoverys_version() {
    // The first service holds another install's version, not this recovery's: declared
    // again there, the signer doesn't take it as its recovery's, but as the other install's
    // newer copy, which names that install (Dispatch spec 12.6 step 1, 4.3).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    signer
        .declare_provider_loss("https://unanswered.example", confirmed())
        .await
        .unwrap_err();
    let theirs = world.other_install_version(&taken, [0x77; 16]);
    service.deliver_identity(&theirs).unwrap();
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy {
            install: [0x77; 16]
        },
        "not taken as this recovery's"
    );
    assert_eq!(
        service.identity_doc().unwrap().hash(),
        theirs.hash(),
        "nothing signed over it"
    );
}

#[tokio::test]
async fn test_provider_loss_owed_own_version_judges_the_backup() {
    // As above, but the first install's publication elsewhere fails: only its backup shows
    // it signs there, and the restored install still signs nothing (Dispatch wire 3.13).
    let world = World::new();
    let (mut first, service, router) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    first
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    for path in ["/apps", "/identity"] {
        service.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    }
    let mut restored = restored_from_the_backup(&world, &router).await;
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    first
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert_eq!(world.backup().identity_doc().inbox().url, THIRD_ORIGIN);
    let error = restored.resume().await.unwrap_err();
    assert!(matches!(error, SignerError::NotNamed { .. }), "{error:?}");
    assert_ne!(
        service.identity_doc().unwrap().body().signer,
        restored.install_id()
    );
}

/// A recovery's backup written while a revocation of the listed app is pending: the
/// revocation never reached the lost service, the recovery's delivery never reached the new
/// one. The signer, the new service and the router.
async fn recovery_backed_up_with_a_revocation_pending(
    world: &World,
) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    let (mut signer, service, router) = lost_with_an_app(world, notes()).await;
    signer
        .revoke(notes_app_id(), None, confirmed())
        .await
        .unwrap_err();
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let backed_up = world.backup().identity_doc().clone();
    assert!(backed_up.listed_cert(&notes_app_id()).is_some());
    (signer, service, router)
}

/// The revocation of the listed app went to `origin`, and the version removing it is there.
fn revoked_and_removed_at(world: &World, service: &ScriptedDispatch, router: &Router) {
    let held = service.identity_doc().unwrap();
    assert!(held.listed_cert(&notes_app_id()).is_none(), "not listed");
    assert!(
        held.body()
            .removed
            .iter()
            .any(|r| r.app_id == notes_app_id())
    );
    assert!(
        router
            .log()
            .iter()
            .any(|line| line.contains(NEW_ORIGIN) && line.contains("/revoke")),
        "revoked there"
    );
    assert_eq!(world.published().unwrap().hash(), held.hash());
}

#[tokio::test]
async fn test_provider_loss_restore_on_a_new_install_keeps_a_pending_revocation() {
    // Restored on a new install from that backup, the pending revocation is rebuilt from the
    // tombstone the version still lists: the app is revoked at the new service once it takes
    // the recovery, and the version removing it follows (Dispatch spec 12.2, 12.6 step 1, wire
    // 3.13).
    let world = World::new();
    let (signer, service, router) = recovery_backed_up_with_a_revocation_pending(&world).await;
    drop(signer);
    for path in ["/apps", "/identity"] {
        service.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    }
    let mut restored = restored_from_the_backup(&world, &router).await;
    assert!(restored.alerts().contains(&Alert::RevocationPending {
        app_id: notes_app_id(),
        at_dispatch: false
    }));
    restored.resume().await.unwrap();
    assert!(restored.complete_removals().await.unwrap());
    revoked_and_removed_at(&world, &service, &router);
    assert!(
        !restored
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. }))
    );
}

#[tokio::test]
async fn test_provider_loss_restore_in_place_keeps_a_pending_revocation() {
    // The same in place: the new service refused the recovery's version once its backup was
    // written, and the install restores from it. The revocation it asked for stays as it
    // was, and is completed at the new service (Dispatch spec 12.2, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let picked = world.clock.now_ms() - 5_000;
    signer
        .revoke(notes_app_id(), Some(picked), confirmed())
        .await
        .unwrap_err();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        world
            .backup()
            .identity_doc()
            .listed_cert(&notes_app_id())
            .is_some()
    );
    signer.restore(confirmed()).await.unwrap();
    assert!(signer.complete_removals().await.unwrap());
    revoked_and_removed_at(&world, &service, &router);
    let removed = service.identity_doc().unwrap().body().removed.clone();
    assert_eq!(
        removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from),
        Some(picked),
        "the time the user picked"
    );
}

#[tokio::test]
async fn test_restore_keeps_a_revocation_asked_for_before_any_loss() {
    // A revocation the Dispatch didn't take, then a later version backed up with its
    // tombstone: a new install restored from that backup completes the revocation (Dispatch
    // spec 12.2, wire 3.13).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    signer.set_record_max_age(Some(9)).await.unwrap();
    assert!(world.backup().identity_doc().listed_cert(&id).is_some());
    drop(signer);
    let mut restored = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    assert!(restored.complete_removals().await.unwrap());
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert!(held.body().removed.iter().any(|r| r.app_id == id));
}

#[tokio::test]
async fn test_restore_leaves_a_removed_apps_tombstone_alone() {
    // A tombstone in the backup for an app the version no longer lists, its removal signed
    // already: a restore revokes nothing again and lists nothing again (Dispatch spec 12.2, wire
    // 3.13).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    signer.revoke(id, None, confirmed()).await.unwrap();
    drop(signer);
    let revokes = |world: &World| {
        world
            .transport
            .requests()
            .iter()
            .filter(|r| r.path_and_query.ends_with("/revoke"))
            .count()
    };
    let before = revokes(&world);
    let mut restored = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    assert!(!restored.complete_removals().await.unwrap());
    assert_eq!(revokes(&world), before, "not revoked again");
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(
        !restored
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. }))
    );
}

#[tokio::test]
async fn test_provider_loss_restore_on_a_new_install_keeps_the_picked_distrust_time() {
    // The time the user picked to distrust a revoked app from goes into the backup with the
    // pending revocation, so a new install's removal uses it rather than the later
    // revocation time (Dispatch wire 3.13, spec 12.2).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let picked = world.clock.now_ms() - 5_000;
    signer
        .revoke(notes_app_id(), Some(picked), confirmed())
        .await
        .unwrap_err();
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    drop(signer);
    for path in ["/apps", "/identity"] {
        service.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    }
    let mut restored = restored_from_the_backup(&world, &router).await;
    restored.resume().await.unwrap();
    assert!(restored.complete_removals().await.unwrap());
    revoked_and_removed_at(&world, &service, &router);
    let held = service.identity_doc().unwrap();
    assert_eq!(
        held.body()
            .removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from),
        Some(picked),
        "the time the user picked"
    );
}

#[tokio::test]
async fn test_provider_loss_restore_on_a_new_install_completes_a_revocation_the_loss_left() {
    // The revocation the lost service never took is pending at the declaration; the new
    // service takes the recovery from a new install restored from that backup, which revokes
    // the app there and removes it (Dispatch spec 12.2, 12.6 step 1, wire 3.13).
    let world = World::new();
    let (signer, service, router) = recovery_backed_up_with_a_revocation_pending(&world).await;
    drop(signer);
    let mut restored = restored_from_the_backup(&world, &router).await;
    restored.resume().await.unwrap();
    assert!(restored.complete_removals().await.unwrap());
    revoked_and_removed_at(&world, &service, &router);
    assert!(service.app(&notes_app_id()).revoked_at.is_some());
}

#[tokio::test]
async fn test_restore_in_place_takes_another_installs_pending_revocation() {
    // Restored in place from another install's backup, which holds a revocation this
    // install's own records never held: it is pending here too, and carried out (Dispatch spec
    // 12.2, wire 3.13).
    let world = World::new();
    let (first, first_store) = world.enrolled().await;
    drop(first);
    let mut other = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut other, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    other.revoke(id, None, confirmed()).await.unwrap_err();
    other.set_record_max_age(Some(9)).await.unwrap();
    assert!(world.backup().identity_doc().listed_cert(&id).is_some());
    drop(other);
    let mut signer = Signer::open(world.env(first_store), world.keyring())
        .await
        .unwrap();
    signer.restore(confirmed()).await.unwrap();
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: false
    }));
    assert!(signer.complete_removals().await.unwrap());
    let held = world.dispatch.identity_doc().unwrap();
    assert!(held.listed_cert(&id).is_none());
    assert!(world.dispatch.app(&id).revoked_at.is_some());
}

#[tokio::test]
async fn test_provider_loss_counts_every_enrollment_send() {
    // Three sends in all in the run, the same bytes each; the continuation stays pending
    // (Dispatch account binding 3).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    enrollment_errors(
        &service,
        pubky_dispatch_core::http::ErrorCode::BadRequest,
        5,
    );
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(enrollments_at(&router, NEW_ORIGIN), 3);
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: NEW_ORIGIN.into()
        }
    );
}

#[tokio::test]
async fn test_provider_loss_refused_after_the_pre_read_names_the_origin_declared() {
    // The read under the earlier key finds a version of this recovery naming another key
    // there: the delivery is over, and the status names the service just declared, not the
    // one declared before it (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    signer
        .declare_provider_loss("https://unanswered.example", confirmed())
        .await
        .unwrap_err();
    let mut body = taken.body().clone();
    body.inbox.service_key = [0x42; 32];
    let other_key = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    service.deliver_identity(&other_key).unwrap();
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
}

/// The time the user picked to distrust `app_id` from, as `signer`'s summary of the pending
/// revocation shows it.
fn picked_distrust(signer: &Signer, app_id: [u8; 16]) -> Option<u64> {
    signer
        .apps()
        .unwrap()
        .into_iter()
        .find(|app| app.app_id == app_id)
        .and_then(|app| app.distrust_from)
}

#[tokio::test]
async fn test_restore_in_place_takes_an_earlier_time_after_another_install_removed_the_app() {
    // This install picked a time to distrust the app from, but its revocation didn't reach the
    // Dispatch. Another install, restored from a backup that doesn't carry it, removed the app
    // from a later time. Restored in place, this install carries its earlier time into the
    // next version (Dispatch spec 12.2; Dispatch wire 3.12).
    let world = World::new();
    let (mut first, first_store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut first, &app).await;
    let id = app.keys.app_id_bytes();
    let earlier = world.clock.now_ms() - 5_000;
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    first
        .revoke(id, Some(earlier), confirmed())
        .await
        .unwrap_err();
    drop(first);
    let mut other = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    let later = world.clock.now_ms() - 2_000;
    other.revoke(id, Some(later), confirmed()).await.unwrap();
    drop(other);
    let removed = |doc: &pubky_dispatch_core::records::IdentityDoc| {
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == id)
            .map(|r| r.distrust_from)
    };
    assert_eq!(
        removed(&world.dispatch.identity_doc().unwrap()),
        Some(later)
    );
    let mut first = Signer::open(world.env(first_store), world.keyring())
        .await
        .unwrap();
    assert_eq!(picked_distrust(&first, id), Some(earlier));
    first.restore(confirmed()).await.unwrap();
    // The restore's own version carries it already, and so does its backup.
    let restored = first.identity_doc().unwrap().unwrap();
    assert_eq!(removed(&restored), Some(earlier));
    assert_eq!(
        removed(&world.dispatch.identity_doc().unwrap()),
        Some(earlier)
    );
    assert_eq!(world.backup().identity_doc().signed(), restored.signed());
    first.run_due().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(removed(&held), Some(earlier));
    assert_eq!(
        first.identity_doc().unwrap().unwrap().signed(),
        held.signed()
    );
}

#[tokio::test]
async fn test_restore_in_place_keeps_the_earlier_picked_distrust_time() {
    // In place, where this install's user and another install's backup both picked a time
    // to distrust the same app from, the earlier wins, whichever it was: after a compromise
    // it trusts less (Dispatch wire 3.12, spec 12.2).
    for own_first in [true, false] {
        let world = World::new();
        let (mut first, first_store) = world.enrolled().await;
        let app = App::new(&["notes"], None, [9; 32]);
        world.approve(&mut first, &app).await;
        let id = app.keys.app_id_bytes();
        let (earlier, later) = (world.clock.now_ms() - 5_000, world.clock.now_ms() - 2_000);
        let (own, theirs) = if own_first {
            (earlier, later)
        } else {
            (later, earlier)
        };
        // The version first signs goes before its revocation, so the backup the other install
        // restores from doesn't carry the time first picked: each install holds its own.
        first.set_record_max_age(Some(9)).await.unwrap();
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        first.revoke(id, Some(own), confirmed()).await.unwrap_err();
        assert_eq!(picked_distrust(&first, id), Some(own));
        drop(first);
        let mut other = Signer::restore_new(
            world.env(Arc::new(MemoryStore::new())),
            world.keyring(),
            confirmed(),
        )
        .await
        .unwrap();
        world.dispatch.fail_next(Fault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        other
            .revoke(id, Some(theirs), confirmed())
            .await
            .unwrap_err();
        assert_eq!(picked_distrust(&other, id), Some(theirs));
        other.set_record_max_age(Some(10)).await.unwrap();
        drop(other);
        let mut first = Signer::open(world.env(first_store), world.keyring())
            .await
            .unwrap();
        assert_eq!(picked_distrust(&first, id), Some(own));
        first.restore(confirmed()).await.unwrap();
        assert!(first.complete_removals().await.unwrap());
        let held = world.dispatch.identity_doc().unwrap();
        assert_eq!(
            held.body()
                .removed
                .iter()
                .find(|r| r.app_id == id)
                .map(|r| r.distrust_from),
            Some(earlier),
            "own first: {own_first}"
        );
    }
}

#[tokio::test]
async fn test_provider_loss_revocation_asked_meanwhile_waits_for_the_new_service() {
    // A revocation asked for while a recovery is in progress sends nothing, to the lost
    // service or any other: it is kept, shown pending, and the new service is sent it right
    // after it takes the recovery's version, which the version removing the app follows
    // (Dispatch spec 12.6 step 1, 12.2).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    let typo = "https://recovery.exmaple";
    signer
        .declare_provider_loss(typo, confirmed())
        .await
        .unwrap_err();
    let sent = router.log().len();
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        Refusal::Recovering.into()
    );
    assert_eq!(router.log().len(), sent, "nothing sent");
    assert!(signer.alerts().iter().any(|alert| matches!(
        alert,
        Alert::RevocationPending { app_id, at_dispatch: false } if *app_id == id
    )));
    signer.run_due().await.unwrap_err();
    assert!(
        !router.log()[sent..]
            .iter()
            .any(|line| line.contains(DISPATCH_ORIGIN)),
        "nothing to the lost service"
    );
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.listed_cert(&id).is_none());
    assert!(recovered.body().removed.iter().any(|r| r.app_id == id));
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert!(
        router
            .log()
            .iter()
            .any(|line| line.contains(NEW_ORIGIN) && line.contains("/revoke")),
        "revoked there"
    );
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { .. }))
    );
}

#[tokio::test]
async fn test_provider_loss_revocation_asked_meanwhile_keeps_its_alert_with_it() {
    // A revocation asked for during a recovery is kept with its alert in one commit: a store
    // that fails at the next commit leaves neither without the other, and the new service is
    // sent the revocation once it takes the recovery's version (Dispatch spec 12.6 step 1).
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    world
        .approve(&mut signer, &App::new(&["notes"], None, [9; 32]))
        .await;
    drop(signer);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    signer
        .declare_provider_loss("https://recovery.exmaple", confirmed())
        .await
        .unwrap_err();
    drop(signer);
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(store.clone(), StoreFault::FailBefore(2)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    let id = notes_app_id();
    assert_eq!(
        signer.revoke(id, None, confirmed()).await.unwrap_err(),
        Refusal::Recovering.into()
    );
    drop(signer);
    let mut signer = reopened(&world, store, &router, notes()).await;
    assert!(signer.alerts().iter().any(|alert| matches!(
        alert,
        Alert::RevocationPending { app_id, at_dispatch: false } if *app_id == id
    )));
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(recovered.listed_cert(&id).is_none());
}

#[tokio::test]
async fn test_provider_loss_revocation_asked_meanwhile_drops_the_apps_claim() {
    // A revocation kept during a recovery drops the app's undelivered claim in the same commit
    // (Dispatch wire 3.10.1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = signer.approve(review).await.unwrap().request;
    drop(signer);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    signer
        .declare_provider_loss("https://recovery.exmaple", confirmed())
        .await
        .unwrap_err();
    assert!(signer.holds_claim(&request).unwrap());
    assert_eq!(
        signer
            .revoke(notes_app_id(), None, confirmed())
            .await
            .unwrap_err(),
        Refusal::Recovering.into()
    );
    assert!(!signer.holds_claim(&request).unwrap());
    drop(signer);
    let signer = reopened(&world, store, &router, notes()).await;
    assert!(!signer.holds_claim(&request).unwrap());
    assert!(signer.approved(&request).unwrap().is_none());
}

#[tokio::test]
async fn test_provider_loss_revocation_found_in_the_backup_drops_the_apps_claim() {
    // During a recovery, the backup of the version the records hold is written again with the
    // app revoked, as another install of the same records writes it. The next declaration
    // keeps that revocation, and the app's claim goes with it (Dispatch wire 3.10.1, 3.13).
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{Limits, SIGNER_BACKUP_PATH, SignerBackup, SignerRecords};

    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = signer.approve(review).await.unwrap().request;
    drop(signer);
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    signer
        .declare_provider_loss("https://recovery.exmaple", confirmed())
        .await
        .unwrap_err();
    assert!(signer.holds_claim(&request).unwrap());
    let backup = world.backup();
    let revoked = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        backup.identity_doc().clone(),
        backup.account_created(),
        &[notes_app_id()],
        backup.certs(),
        Limits::default(),
        &[],
        backup.prev(),
    )
    .unwrap();
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        serde_json::to_vec(&SignerBackup::seal(&world.key, &revoked).unwrap()).unwrap(),
    );
    let _ = signer
        .declare_provider_loss("https://recovery.exmaple", confirmed())
        .await;
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: notes_app_id(),
        at_dispatch: false
    }));
    assert!(!signer.holds_claim(&request).unwrap());
    assert!(signer.approved(&request).unwrap().is_none());
    drop(signer);
    let signer = reopened(&world, store, &router, notes()).await;
    assert!(!signer.holds_claim(&request).unwrap());
}

#[tokio::test]
async fn test_provider_loss_refused_recovery_of_a_users_reduction_clears_once_delivered() {
    // The user's reduction is taken at the lost service, its answer lost. The recovery builds
    // on that version, and the first service refuses it for good: the user is told the
    // reduction didn't happen. A second declaration delivers the same base, whose listed
    // certificate removes the scope: the alert goes by itself (Dispatch spec 3.2, 12.6 step 1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes", "notes_sync"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes_sync".into()]),
        expires_at: None,
    };
    signer.renew(id, change).await.unwrap_err();
    let reduced = world.dispatch.identity_doc().unwrap().listed_cert(&id);
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let refused = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RenewalRefused { app_id, .. } if *app_id == id))
    };
    assert!(refused(&signer), "told while it isn't delivered");
    assert!(signer.alerts().contains(&Alert::RenewalRefused {
        app_id: id,
        reduction: true,
        by_user: true,
    }));
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(
        recovered.listed_cert(&id),
        reduced,
        "the reduced certificate"
    );
    assert!(!refused(&signer), "met by the listed certificate");
}

fn refusal_400() -> Fault {
    Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    }
}

fn refused_at(origin: &str) -> SignerStatus {
    SignerStatus::RecoveryRefused {
        origin: origin.into(),
    }
}

fn is_dispatch_400(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch { status: 400, .. })
    )
}

async fn signer_on_router(world: &World, store: Arc<MemoryStore>, router: &Arc<Router>) -> Signer {
    let mut env = world.env(store);
    env.transport = router.clone();
    Signer::open(env, world.keyring()).await.unwrap()
}

/// The service at the identity's own origin after it lost every account and its key, as an
/// operator that started again from an empty database and a new key: the enrollment there
/// answers that key (Dispatch wire 7.4.1 "Which key signs", 7.4.2 "at an empty account").
fn emptied_at_the_same_origin(world: &World) -> (Arc<ScriptedDispatch>, Arc<Router>) {
    let emptied = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        DISPATCH_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &emptied);
    (emptied, router)
}

#[tokio::test]
async fn test_provider_loss_in_place_at_an_emptied_service_recovers() {
    // Control: the delivery's `200`, under the service's new key the version names, is taken.
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let lost = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let (emptied, router) = emptied_at_the_same_origin(&world);
    let mut signer = signer_on_router(&world, store, &router).await;
    let recovered = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), lost.generation() + 1);
    assert_eq!(emptied.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_another_key_at_a_pinned_service_is_taken_and_shown() {
    // The enrollment answer names another key than the one pinned for this service: within
    // the declaration the user started, the signer takes it, the version names it, and the
    // user is shown the new key (Dispatch wire 7.4.1 "Which key signs", spec 12.5).
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let lost = signer.identity_doc().unwrap().unwrap();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::ServiceKeyTaken { .. }))
    );
    drop(signer);
    let (emptied, router) = emptied_at_the_same_origin(&world);
    let mut signer = signer_on_router(&world, store, &router).await;
    let recovered = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.inbox().service_key, emptied.service_key());
    assert!(signer.alerts().contains(&Alert::ServiceKeyTaken {
        origin: DISPATCH_ORIGIN.into(),
        pinned: lost.inbox().service_key,
        service_key: emptied.service_key(),
    }));
}

#[tokio::test]
async fn test_provider_loss_same_key_or_a_new_service_shows_no_key_taken() {
    // The answer names the pinned key, in place, or the service was never pinned: no key is
    // taken over a pin, and nothing is shown (Dispatch wire 7.4.1).
    let taken = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::ServiceKeyTaken { .. }))
    };
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(!taken(&signer));
    let world = World::new();
    let (mut signer, _, _) = lost_with_an_app(&world, notes()).await;
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert!(!taken(&signer));
}

#[tokio::test]
async fn test_provider_loss_in_place_at_an_emptied_service_reads_its_refusal() {
    // The emptied service refuses the recovery's version under the only key it has, the new
    // account's: a refusal, not sent again.
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    drop(signer);
    let (emptied, router) = emptied_at_the_same_origin(&world);
    let mut signer = signer_on_router(&world, store, &router).await;
    // Refused again if sent again, as the service would.
    emptied.fail_next(refusal_400());
    emptied.fail_next(refusal_400());
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?} / {:?}", signer.status());
    assert_eq!(signer.status(), refused_at(DISPATCH_ORIGIN));
}

#[tokio::test]
async fn test_provider_loss_erased_then_enrolled_again_in_place_reads_its_refusal() {
    // Spec 12.7 step 4: an erased install declares the loss at the same service to enroll
    // again. The service, started again with a new key, refuses it; its refusal is read as
    // one.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    signer.close_account(confirmed()).await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Erased);
    drop(signer);
    let (emptied, router) = emptied_at_the_same_origin(&world);
    let mut signer = signer_on_router(&world, store, &router).await;
    // Refused again if sent again, as the service would.
    emptied.fail_next(refusal_400());
    emptied.fail_next(refusal_400());
    let error = signer
        .declare_provider_loss_confirming_records(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?} / {:?}", signer.status());
    assert_eq!(signer.status(), refused_at(DISPATCH_ORIGIN));
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_then_elsewhere_then_in_place_again_reads_its_refusal()
{
    // Restored in the window and refused there; declared at another service, whose
    // enrollment answers and whose delivery never arrives; declared again in place. The
    // service still answers under the key it served the lost generation with, so its refusal
    // must be read under that key.
    let world = World::new();
    let (signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5f; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &other);
    world.dispatch.fail_next(refusal_400());
    let mut env = world.env(Arc::new(MemoryStore::new()));
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
    other.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    restored
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        restored.status(),
        SignerStatus::Recovering {
            origin: NEW_ORIGIN.into()
        }
    );
    world.dispatch.fail_next(refusal_400());
    let error = restored
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        is_dispatch_400(&error),
        "{error:?} / {:?}",
        restored.status()
    );
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
    assert_eq!(world.dispatch.generation(), lost.generation());
}

#[tokio::test]
async fn test_provider_loss_revocation_held_through_a_refused_in_place_recovery_and_a_restore() {
    // A revocation asked for in the window is held, survives the refused delivery and a
    // restore in place, and is completed once the service takes the recovery's version.
    let world = World::new();
    let (mut signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    let app_id = App::new(&["notes"], None, [9; 32]).keys.app_id_bytes();
    signer.revoke(app_id, None, confirmed()).await.unwrap_err();
    assert!(
        signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::RevocationPending { app_id: id, .. } if *id == app_id))
    );
    world.dispatch.fail_next(refusal_400());
    let error = signer.resume().await.unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    assert_eq!(signer.status(), refused_at(DISPATCH_ORIGIN));
    signer.restore(confirmed()).await.unwrap();
    signer.complete_removals().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.generation(), lost.generation() + 1);
    assert!(
        held.listed_cert(&app_id).is_none(),
        "removed at the service"
    );
    assert!(held.body().removed.iter().any(|r| r.app_id == app_id));
    assert_eq!(world.published().unwrap().hash(), held.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_revocation_backed_up_survives_a_refused_restored_in_place_recovery() {
    // The earlier provider-loss scenario, in place: a revocation the service never took is in
    // the backup; a new install restores, the delivery is refused, the user declares again
    // there, and the app is revoked and removed at the service.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let app_id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    signer.revoke(app_id, None, confirmed()).await.unwrap_err();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(world.backup().identity_doc().listed_cert(&app_id).is_some());
    drop(signer);
    world.dispatch.fail_next(refusal_400());
    let mut restored = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
    restored.resume().await.unwrap();
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
    restored
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    restored.complete_removals().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert!(
        held.listed_cert(&app_id).is_none(),
        "removed at the service"
    );
    assert!(held.body().removed.iter().any(|r| r.app_id == app_id));
    assert_eq!(restored.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_second_in_place_restored_in_its_window() {
    // A second recovery in place, stopped before its delivery, restored on a new install:
    // the service still serves the first recovery's generation, under its one key.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    signer.set_record_max_age(Some(77)).await.unwrap();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    drop(signer);
    let mut restored = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    restored.resume().await.unwrap();
    assert_eq!(world.dispatch.generation(), first.generation() + 1);
    assert_eq!(restored.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_source_install_finds_the_restore_that_completed_in_place() {
    // A new install restored in the window and completed the recovery, then signed its own
    // version. The source install, still in the window, resends its delivery: the service's
    // `409 stale_identity`, under its one key, shows the take-over (Dispatch wire 3.12, 3.13).
    let world = World::new();
    let (mut source, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    let mut restored = Signer::restore_new(
        world.env(Arc::new(MemoryStore::new())),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    restored.resume().await.unwrap();
    assert_eq!(world.dispatch.generation(), lost.generation() + 1);
    let install = restored.install_id();
    let resumed = source.resume().await;
    assert_eq!(
        source.status(),
        SignerStatus::ManagedBy { install },
        "{resumed:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_source_install_finds_the_restore_that_completed_elsewhere() {
    // Control at another service: the same sequence ends with the source managed by the
    // restored install.
    let world = World::new();
    let (mut source, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut source, &app).await;
    drop(source);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5f; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(NEW_ORIGIN, &other);
    let mut source = signer_on_router(&world, store, &router).await;
    other.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    source
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let mut env = world.env(Arc::new(MemoryStore::new()));
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    restored.resume().await.unwrap();
    let install = restored.install_id();
    let resumed = source.resume().await;
    assert_eq!(
        source.status(),
        SignerStatus::ManagedBy { install },
        "{resumed:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_in_place_resend_after_a_lost_answer_reads_under_the_one_key() {
    // The service took the recovery's version and its `200` was lost; the resend gets a
    // `503`, signed with the service's one key, which the signer pinned: the service's own
    // answer, and the run ends. The next run sends the version again, whose retry is
    // answered (Dispatch wire 7.4.2 "Which key signs the answer").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let lost = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(world.dispatch.generation(), lost.generation() + 1);
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    let count = |method: &str, suffix: &str| {
        world
            .transport
            .requests()
            .into_iter()
            .filter(|r| r.method == method && r.path_and_query.ends_with(suffix))
            .count()
    };
    let sends = count("PUT", "/identity");
    let error = signer.resume().await.unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch { status: 503, .. })
        ),
        "{error:?}"
    );
    assert_eq!(count("PUT", "/identity") - sends, 1);
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(count("PUT", "/identity") - sends, 2);
}

#[tokio::test]
async fn test_provider_loss_in_place_refusal_under_a_third_key_keeps_the_earlier_key() {
    // A refusal of the recovery's version under a third key: the read under the version's
    // key doesn't verify either, since the lost generation is still served, so nothing is
    // taken and the earlier key stays pinned: the service's own refusal, under that key, is
    // then read as one (Dispatch wire 7.4.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.dispatch.fail_next(Fault::ErrorSignedWith {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        secret: [0x33; 32],
    });
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::BadServiceSignature {
                status: 400
            })
        ),
        "{error:?}"
    );
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: DISPATCH_ORIGIN.into()
        }
    );
    world.dispatch.fail_next(refusal_400());
    let error = signer.resume().await.unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    assert_eq!(signer.status(), refused_at(DISPATCH_ORIGIN));
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_keeps_its_key_through_a_bad_answer_elsewhere() {
    // Restored in the window and refused there; declared at another service, whose refusal
    // comes under a third key; declared again in place: the key the restore found is still
    // pinned there, since an answer elsewhere says nothing of that service.
    let world = World::new();
    let (signer, _, lost, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5f; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &other);
    world.dispatch.fail_next(refusal_400());
    let mut env = world.env(Arc::new(MemoryStore::new()));
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
    other.fail_next(Fault::ErrorSignedWith {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        secret: [0x33; 32],
    });
    restored
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    world.dispatch.fail_next(refusal_400());
    let error = restored
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        is_dispatch_400(&error),
        "{error:?} / {:?}",
        restored.status()
    );
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
    assert_eq!(world.dispatch.generation(), lost.generation());
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_reads_a_refusal_elsewhere_under_that_services_key() {
    // Restored in the window and refused there, then declared at another service, which
    // refuses under its own key: the key kept for the first service isn't pinned at the
    // second, so the refusal is read as one.
    let world = World::new();
    let (signer, _, _, _) = in_place_stopped_before_its_delivery(&world).await;
    drop(signer);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5f; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &other);
    world.dispatch.fail_next(refusal_400());
    let mut env = world.env(Arc::new(MemoryStore::new()));
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    other.fail_next(refusal_400());
    let error = restored
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        is_dispatch_400(&error),
        "{error:?} / {:?}",
        restored.status()
    );
    assert_eq!(restored.status(), refused_at(NEW_ORIGIN));
}

/// Declared in place and refused there, then declared at another service, which refuses
/// too once the backup holds its version: the source's store, the other service and the
/// router to both.
async fn refused_in_place_then_elsewhere(
    world: &World,
) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    let (signer, store) = world.enrolled().await;
    drop(signer);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5f; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &other);
    let mut signer = signer_on_router(world, store, &router).await;
    world.dispatch.fail_next(refusal_400());
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    other.fail_next(refusal_400());
    let error = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?}");
    assert_eq!(signer.status(), refused_at(NEW_ORIGIN));
    (signer, other, router)
}

#[tokio::test]
async fn test_provider_loss_new_install_from_a_backup_elsewhere_then_in_place_reads_its_refusal() {
    // A new install restores from the backup written at the other service, which refuses
    // again; the user declares in place again, where the service still serves the lost
    // generation under its key, and refuses: a refusal, read as one.
    let world = World::new();
    let (signer, other, router) = refused_in_place_then_elsewhere(&world).await;
    drop(signer);
    other.fail_next(refusal_400());
    let mut env = world.env(Arc::new(MemoryStore::new()));
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(restored.status(), refused_at(NEW_ORIGIN));
    world.dispatch.fail_next(refusal_400());
    world.dispatch.fail_next(refusal_400());
    let error = restored
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(
        is_dispatch_400(&error),
        "{error:?} / {:?}",
        restored.status()
    );
    assert_eq!(restored.status(), refused_at(DISPATCH_ORIGIN));
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_from_a_backup_elsewhere_then_in_place_reads_its_refusal()
 {
    // The same restored in place, on the install that declared both.
    let world = World::new();
    let (mut signer, other, _) = refused_in_place_then_elsewhere(&world).await;
    other.fail_next(refusal_400());
    signer.restore(confirmed()).await.unwrap();
    assert_eq!(signer.status(), refused_at(NEW_ORIGIN));
    world.dispatch.fail_next(refusal_400());
    world.dispatch.fail_next(refusal_400());
    let error = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(is_dispatch_400(&error), "{error:?} / {:?}", signer.status());
    assert_eq!(signer.status(), refused_at(DISPATCH_ORIGIN));
}

/// A recovery declared in place and taken there, its answer lost; declared at another
/// service, which never answers the delivery; declared at the first again, whose first
/// `GET /apps` fails and whose delivery may meet `refusal`. A later healthy run still finds
/// the version taken there, under the key the first declaration's enrollment answered.
async fn taken_then_elsewhere_then_back(refusal: Option<Fault>) {
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    let lost = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let other = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5f; 32],
        Arc::clone(&world.clock),
        NEW_ORIGIN,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(DISPATCH_ORIGIN, &world.dispatch);
    router.add_dispatch(NEW_ORIGIN, &other);
    let mut signer = signer_on_router(&world, store, &router).await;
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = world.dispatch.identity_doc().unwrap();
    assert_eq!(taken.generation(), lost.generation() + 1);
    other.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    // A refusal comes again at every resend, as the service would answer each.
    if let Some(refusal) = refusal {
        for _ in 0..3 {
            world.dispatch.fail_next(refusal.clone());
        }
    }
    let declared = signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await;
    if declared.is_err() {
        let resumed = signer.resume().await;
        assert!(resumed.is_ok(), "{resumed:?} / {:?}", signer.status());
    }
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.dispatch.generation(), lost.generation() + 1);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().generation(),
        taken.generation()
    );
}

#[tokio::test]
async fn test_provider_loss_in_place_taken_then_elsewhere_then_back_after_a_failed_read() {
    taken_then_elsewhere_then_back(None).await;
}

#[tokio::test]
async fn test_provider_loss_selects_the_observed_account_association() {
    use pubky_dispatch_core::records::EnrollmentIntent;
    for kind in ["existing", "takeover", "create"] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let original = world.dispatch.created();
        match kind {
            "takeover" => world.dispatch.lose_account(),
            "create" => {
                let doc = world.dispatch.identity_doc().unwrap();
                world
                    .signer_client(Some(original))
                    .erase(Some(original), Some(doc.hash()))
                    .await
                    .unwrap();
            }
            _ => {}
        }
        world.clock.advance_ms(1000);
        let start = world.transport.requests().len();
        signer
            .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
            .await
            .unwrap();
        let sent = world.transport.requests();
        let enrollment = sent[start..]
            .iter()
            .find(|request| request.path_and_query.ends_with("/enroll"))
            .unwrap();
        let found = pubky_dispatch_core::records::Enrollment::from_request(
            &enrollment.body,
            &world.key.public(),
            DISPATCH_ORIGIN,
        )
        .unwrap();
        match (&found.body().intent, kind) {
            (EnrollmentIntent::Existing { created }, "existing")
            | (EnrollmentIntent::Takeover { created, .. }, "takeover") => {
                assert_eq!(*created, original);
            }
            (EnrollmentIntent::Create { .. }, "create") => {}
            _ => panic!("the enrollment didn't select the observed association"),
        }
        assert_eq!(
            sent[start..]
                .iter()
                .filter(|r| r.path_and_query.ends_with("/account"))
                .count(),
            1
        );
        assert_eq!(world.backup().account_created(), world.dispatch.created());
        if kind == "existing" {
            assert_eq!(world.dispatch.created(), original);
        } else {
            assert!(world.dispatch.created() > original);
        }
    }
}

#[tokio::test]
async fn test_provider_loss_preparation_survives_discovery_failure() {
    use pubky_dispatch_client::store::StateStore;
    use pubky_dispatch_signer::state::signer_namespace;
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/account".into(),
        after: 0,
    });
    assert!(
        signer
            .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
            .await
            .is_err()
    );
    let flow: serde_json::Value = serde_json::from_slice(
        &store
            .get(&signer_namespace(&world.key.public()), b"flow")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let prepared = flow.pointer("/Recover/enrollment/Preparing").unwrap();
    let nonce: [u8; 16] = serde_json::from_value(prepared["nonce"].clone()).unwrap();
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    assert!(signer.resume().await.is_err());
    let sent = world.transport.requests();
    let first = sent
        .iter()
        .rev()
        .find(|r| r.path_and_query.ends_with("/enroll"))
        .unwrap();
    let enrollment = pubky_dispatch_core::records::Enrollment::from_request(
        &first.body,
        &world.key.public(),
        DISPATCH_ORIGIN,
    )
    .unwrap();
    assert_eq!(enrollment.body().nonce, nonce);
    let original = first.body.clone();
    signer.resume().await.unwrap();
    let sent = world.transport.requests();
    let last = sent
        .iter()
        .rev()
        .find(|r| r.path_and_query.ends_with("/enroll"))
        .unwrap();
    assert_eq!(last.body, original);
}

#[tokio::test]
async fn test_provider_loss_explicit_recovery_replaces_only_the_enrollment() {
    use pubky_dispatch_core::records::{Enrollment, EnrollmentIntent};
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let old_created = world.dispatch.created();
    world.dispatch.lose_account();
    world.clock.advance_ms(1000);
    let start = world.transport.requests().len();
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    assert!(
        signer
            .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
            .await
            .is_err()
    );
    let new_created = world.dispatch.created();
    assert!(new_created > old_created);
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    // Its exact receipt remains useful after the observation expires. Losing that answer
    // again leaves the same old enrollment unresolved, not eligible for automatic rebinding.
    world
        .clock
        .advance_ms(pubky_dispatch_core::records::ACCOUNT_OBSERVATION_VALIDITY_MS);
    world.dispatch.fail_next(Fault::LoseAnswer {
        path: "/enroll".into(),
    });
    assert!(signer.resume().await.is_err());
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap();
    let sent = world.transport.requests();
    let enrollments: Vec<_> = sent[start..]
        .iter()
        .filter(|r| r.path_and_query.ends_with("/enroll"))
        .collect();
    assert_eq!(enrollments.len(), 3);
    assert_eq!(enrollments[0].body, enrollments[1].body);
    assert_ne!(enrollments[1].body, enrollments[2].body);
    let first =
        Enrollment::from_request(&enrollments[0].body, &world.key.public(), DISPATCH_ORIGIN)
            .unwrap();
    let last = Enrollment::from_request(&enrollments[2].body, &world.key.public(), DISPATCH_ORIGIN)
        .unwrap();
    assert!(
        matches!(first.body().intent, EnrollmentIntent::Takeover { created, .. } if created == old_created)
    );
    assert_eq!(
        last.body().intent,
        EnrollmentIntent::Existing {
            created: new_created
        }
    );
    assert_ne!(first.body().nonce, last.body().nonce);
    assert_eq!(
        sent[start..]
            .iter()
            .filter(|r| r.path_and_query.ends_with("/account"))
            .count(),
        2
    );
    assert_eq!(world.dispatch.created(), new_created);
    assert_eq!(world.backup().account_created(), new_created);
}

#[tokio::test]
async fn test_provider_loss_nearly_full_document_with_longer_origin_succeeds_and_alerts() {
    // A provider-loss version is judged only by its own enrollment and `PUT /identity`
    // delivery caps, not by reserved removal room (Dispatch spec 12.6 step 1, 19 question 26).
    // When a nearly full document declares a provider loss to a longer origin that uses up
    // removal room while its own delivery (`prev: None`) still fits 256 KiB, the declaration
    // succeeds and raises `Alert::IdentityNearLimit`.
    use pubky_dispatch_core::http::{IdentityDelivery, body_cap};
    use pubky_dispatch_core::records::{IdentityDoc, RenewedCert};

    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let app_id = app.keys.app_id_bytes();
    world.approve(&mut signer, &app).await;
    let base = signer.identity_doc().unwrap().unwrap();
    drop(signer);

    // Pad `renewed` on the base document so that a version at `DISPATCH_ORIGIN` sits right
    // below the `LeaveRemovalRoom` delivery budget, while a longer replacement origin crosses
    // `LeaveRemovalRoom` yet still fits its own `PUT /identity` delivery (`prev: None`).
    let limit = body_cap("PUT", "/v1/id/identity").unwrap();
    let mut padded = base.body().clone();
    padded.version += 1;
    let mut i = 1u64;
    loop {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&i.to_be_bytes());
        padded.renewed.push(RenewedCert {
            app_id,
            cert: h,
            until: Some(START_MS + i),
        });
        let doc = IdentityDoc::sign(&world.key, padded.clone()).unwrap();
        let bytes = IdentityDelivery {
            identity: doc.signed().clone(),
            prev: None,
        }
        .to_json()
        .len();
        // Leave ~80 bytes under 256 KiB for `prev: None` delivery: plenty for a +40-byte
        // longer origin, while a future removal carrying a 43-char `prev` + 16-byte headroom
        // + wide counters exceeds 256 KiB.
        if bytes + 90 >= limit {
            if bytes + 60 > limit {
                padded.renewed.pop();
            }
            break;
        }
        i += 1;
    }
    let full_doc = IdentityDoc::sign(&world.key, padded).unwrap();
    world.dispatch.deliver_identity(&full_doc).unwrap();
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(full_doc.signed()).unwrap(),
    );

    // The longest replacement origin whose recovery version still fits its own delivery.
    let delivery = |doc: &IdentityDoc, prev: Option<[u8; 32]>| {
        IdentityDelivery {
            identity: doc.signed().clone(),
            prev,
        }
        .to_json()
        .len()
    };
    let origin = |length: usize| {
        let labels = vec!["z".repeat(length / 4); 4].join(".");
        format!("https://{labels}{}.example", "y".repeat(length % 4))
    };
    let fits = |length: &usize| {
        let mut body = full_doc.body().clone();
        body.version += 1;
        body.generation += 1;
        body.recovery_from = Some(full_doc.generation());
        body.inbox.url = origin(*length);
        let doc = IdentityDoc::sign(&world.key, body).unwrap();
        delivery(&doc, None) <= limit
    };
    let longest = (40..200).take_while(fits).last().unwrap();
    assert!(longest < 199, "the origin uses the delivery up");
    let longer_origin = origin(longest);
    let replacement = ScriptedDispatch::unenrolled_at(
        &world.key,
        [0x5e; 32],
        Arc::clone(&world.clock),
        &longer_origin,
    );
    let router = Arc::new(Router::new());
    router.add_dispatch(&longer_origin, &replacement);
    // The version after the declaration's, which drops the certificates this install doesn't
    // hold, doesn't arrive.
    replacement.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });

    // Declare provider loss with the key onto the longer replacement origin; the declaration
    // builds on the nearly full `full_doc` from the Homeserver, passes `measured_recovery`
    // because its own `PUT /identity` delivery (`prev: None`) fits 256 KiB, and raises
    // `Alert::IdentityNearLimit` on delivery because no removal room remains.
    let fresh_store = Arc::new(MemoryStore::new());
    let mut env = world.env_with(fresh_store.clone(), notes());
    env.transport = router.clone();
    let survey = Signer::survey_provider_loss_with_key(env, world.keyring(), &longer_origin)
        .await
        .unwrap();
    let mut env = world.env_with(fresh_store, notes());
    env.transport = router;
    let recovered_signer = Signer::declare_provider_loss_with_key(
        env,
        world.keyring(),
        pubky_dispatch_signer::KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]),
    )
    .await
    .unwrap();
    let recovered = recovered_signer.identity_doc().unwrap().unwrap();
    assert_eq!(recovered.inbox().url, longer_origin);
    assert_eq!(recovered.generation(), full_doc.generation() + 1);
    // It fits as delivered, and leaves no removal room: a full `prev` and the 16 bytes of
    // headroom alone pass the cap.
    assert!(delivery(&recovered, None) <= limit);
    assert!(delivery(&recovered, Some([0xff; 32])) + 16 > limit);
    assert!(
        recovered_signer
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::IdentityNearLimit { .. })),
        "expected IdentityNearLimit after provider loss left no removal room, got {:?}",
        recovered_signer.alerts()
    );
    drop(store);
}

/// An enrolled signer with an app approved, whose renewal is in flight: signed and backed
/// up, its delivery's answer lost, the service holding it with `landed`, not otherwise.
/// Returns the signer, its store, and the app's App ID.
async fn renewal_in_flight(world: &World, landed: bool) -> (Signer, Arc<MemoryStore>, [u8; 16]) {
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store.clone()), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(if landed {
        Fault::LoseAnswer {
            path: "/identity".into(),
        }
    } else {
        Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        }
    });
    signer
        .renew(
            id,
            pubky_dispatch_signer::CertChange {
                scopes: None,
                expires_at: Some(world.clock.now_ms() + 400 * 86_400_000),
            },
        )
        .await
        .unwrap_err();
    (signer, store, id)
}

#[tokio::test]
async fn test_provider_loss_delivers_its_version_beside_a_revoked_renewed_app_at_a_new_service() {
    // The recovery is built on a renewal in flight, and its delivery fails. The renewed app
    // is revoked meanwhile. The recovery's version is no cut-off renewal: resuming delivers it
    // as signed at the new service, which can't answer `GET /apps` before it, and the next
    // run completes the revocation there (Dispatch spec 12.6 step 1, 12.2).
    let world = World::new();
    let (signer, store, id) = renewal_in_flight(&world, false).await;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let recovery = world.backup().identity_doc().clone();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    signer.resume().await.unwrap();
    assert_eq!(service.identity_doc().unwrap().signed(), recovery.signed());
    signer.run_due().await.unwrap();
    let held = service.identity_doc().unwrap();
    assert_eq!(held.generation(), recovery.generation());
    assert!(held.listed_cert(&id).is_none(), "revoked after it landed");
    assert!(service.app(&id).departed);
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_delivers_its_version_beside_a_revoked_renewed_app_at_the_same_service()
{
    // The renewal landed at the service, its answer lost, and the recovery declared at that
    // same service is built on it; its delivery fails, and the renewed app is revoked
    // meanwhile. Resuming delivers the recovery's version as signed, with no records-behind
    // stop over its own base, and the next run completes the revocation (Dispatch spec
    // 12.6 step 1, 12.2).
    let world = World::new();
    let (mut signer, _, id) = renewal_in_flight(&world, true).await;
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let recovery = world.backup().identity_doc().clone();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    signer.resume().await.unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        recovery.signed()
    );
    signer.run_due().await.unwrap();
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(held.generation(), recovery.generation());
    assert!(held.listed_cert(&id).is_none(), "revoked after it landed");
    assert!(world.dispatch.app(&id).departed);
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_restored_mid_recovery_revokes_a_removal_found_on_resume_first() {
    // A restore of a backup written mid-recovery, whose delivery to the new service fails.
    // The Homeserver then shows an older copy, another install's, removing the app. Resumed,
    // the install delivers the recovery's version, keeps that removal and signs its own
    // version: the revocation reaches the new service before any version naming it is
    // published (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    let id = lost.body().apps[0].app_id;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    drop(signer);
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(
        restored.status(),
        SignerStatus::Recovering {
            origin: NEW_ORIGIN.into()
        }
    );
    older_removal_on_the_homeserver(&world, &lost, id);
    let seen = log_at_publication(&world, &router);
    restored.resume().await.unwrap();
    let sent = seen
        .lock()
        .unwrap()
        .clone()
        .expect("a version was published");
    assert!(revoked_at_the_new_service(&sent), "{sent:?}");
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_owes_again_a_revocation_the_lost_service_took() {
    // The lost service took the app's revocation and refused the version removing it. A
    // provider loss is declared at another service, which refuses the recovery's version
    // after its backup. Restored in place from that backup, whose answer shows no copy, the
    // revocation is owed again at the new service: the lost service's time goes into the
    // time picked, and its alert says it is pending, not at the service. When the new
    // service's revocation then fails, the app stays listed there (Dispatch spec 12.2, 12.6
    // step 1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    world.approve(&mut signer, &app).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    world.approve(&mut signer, &other).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let revoked_at = world.dispatch.app(&id).revoked_at.unwrap();
    assert_eq!(picked_distrust(&signer, id), None);
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(world.backup().identity_doc().body().recovery_from.is_some());
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.restore(confirmed()).await.unwrap();
    assert_eq!(picked_distrust(&signer, id), Some(revoked_at));
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: false,
    }));
    for _ in 0..2 {
        service.fail_next(Fault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
    }
    signer.resume().await.unwrap();
    assert!(!signer.complete_removals().await.unwrap());
    let held = service.identity_doc().unwrap();
    assert!(held.body().recovery_from.is_some());
    assert!(held.listed_cert(&id).is_some());
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: false,
    }));
}

/// An older copy of `lost`, another install's, removing `id`: signed by the identity key.
fn older_removal_on_the_homeserver(
    world: &World,
    lost: &pubky_dispatch_core::records::IdentityDoc,
    id: [u8; 16],
) {
    let mut body = lost.body().clone();
    body.version -= 1;
    body.signer = [7; 16];
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: id,
        distrust_from: world.clock.now_ms() - 3_600_000,
    });
    let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
}

/// Another body at `doc`'s version, signed by the identity key: it raises an alarm.
fn another_body(
    world: &World,
    doc: &pubky_dispatch_core::records::IdentityDoc,
) -> pubky_dispatch_core::records::IdentityDoc {
    let mut body = doc.body().clone();
    body.record_max_age = Some(77);
    pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap()
}

/// The requests `router` sent until the next write of `identity.json` on the Homeserver.
fn log_at_publication(
    world: &World,
    router: &Arc<Router>,
) -> Arc<std::sync::Mutex<Option<Vec<String>>>> {
    let seen = Arc::new(std::sync::Mutex::new(None));
    let (log, at_publication) = (Arc::clone(router), Arc::clone(&seen));
    *world.homeserver.after_put.lock().unwrap() = Some((
        IDENTITY_PATH.to_owned(),
        Box::new(move || *at_publication.lock().unwrap() = Some(log.log())),
    ));
    seen
}

/// Whether `sent` holds a revocation sent to the new service.
fn revoked_at_the_new_service(sent: &[String]) -> bool {
    sent.iter().any(|line| {
        line.starts_with("POST") && line.contains(NEW_ORIGIN) && line.contains("/revoke")
    })
}

/// A provider loss whose recovery's version the new service took and whose publication
/// failed, then an older signed copy on the Homeserver removing the lost generation's app.
/// Returns the router and the app's ID.
async fn recovered_but_unpublished(
    world: &World,
) -> (Arc<Router>, Arc<ScriptedDispatch>, [u8; 16]) {
    let (mut signer, service, router) = lost_with_an_app(world, notes()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    let id = lost.body().apps[0].app_id;
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    let held = service.identity_doc().unwrap();
    assert!(held.body().recovery_from.is_some());
    assert!(held.listed_cert(&id).is_some());
    drop(signer);
    older_removal_on_the_homeserver(world, &lost, id);
    (router, service, id)
}

#[tokio::test]
async fn test_provider_loss_restored_after_the_new_service_took_it_revokes_first() {
    // The new service took the recovery's version, whose publication failed. Restored from
    // the matching backup, with an older signed removal on the Homeserver, the install
    // sends the app's revocation to the new service before the first publication naming it
    // (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (router, _, _) = recovered_but_unpublished(&world).await;
    let seen = log_at_publication(&world, &router);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let sent = seen
        .lock()
        .unwrap()
        .clone()
        .expect("a version was published");
    assert!(revoked_at_the_new_service(&sent), "{sent:?}");
}

#[tokio::test]
async fn test_provider_loss_restored_after_the_new_service_took_it_and_resumed_revokes_first() {
    // As above, with the restore stopped after its first commit, its revocation queued
    // already: resumed, the install still revokes at the new service first.
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let world = World::new();
    let (router, _, _) = recovered_but_unpublished(&world).await;
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap_err();
    let seen = log_at_publication(&world, &router);
    let mut signer = reopened(&world, memory, &router, notes()).await;
    signer.resume().await.unwrap();
    let sent = seen
        .lock()
        .unwrap()
        .clone()
        .expect("a version was published");
    assert!(revoked_at_the_new_service(&sent), "{sent:?}");
}

#[tokio::test]
async fn test_provider_loss_restored_revokes_before_the_version_it_owes() {
    // As above, and the delivery of the version naming the restored install fails: the app's
    // revocation has reached the new service all the same, whether the restore signs that
    // version or a resume does (Dispatch spec 12.6 step 1).
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    for resumed in [false, true] {
        let world = World::new();
        let (router, service, id) = recovered_but_unpublished(&world).await;
        let memory = Arc::new(MemoryStore::new());
        let env_on = |store: Arc<dyn StateStore>| {
            let mut env = world.env_with(store, notes());
            env.transport = router.clone();
            env
        };
        if resumed {
            let faulty = Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
            Signer::restore_new(env_on(faulty), world.keyring(), confirmed())
                .await
                .unwrap_err();
        }
        service.fail_next(Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
        if resumed {
            let mut signer = reopened(&world, memory, &router, notes()).await;
            signer.resume().await.unwrap_err();
        } else {
            Signer::restore_new(env_on(memory), world.keyring(), confirmed())
                .await
                .unwrap_err();
        }
        let held = service.identity_doc().unwrap();
        assert!(held.listed_cert(&id).is_some(), "resumed {resumed}");
        assert!(service.app(&id).revoked_at.is_some(), "resumed {resumed}");
    }
}

#[tokio::test]
async fn test_provider_loss_restored_revokes_what_the_check_before_the_owed_version_finds() {
    // As above, but the older signed removal shows on the Homeserver only once the restore has
    // made its first commit: the check before the version naming the restored install finds
    // it. That version's delivery fails, and the app's revocation has reached the new service
    // all the same (Dispatch spec 12.6 step 1).
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let world = World::new();
    let (router, service, id) = recovered_but_unpublished(&world).await;
    let older = world.homeserver.file(IDENTITY_PATH).unwrap();
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap_err();
    world.homeserver.set(IDENTITY_PATH, older);
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let mut signer = reopened(&world, memory, &router, notes()).await;
    signer.resume().await.unwrap_err();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
    assert!(service.app(&id).revoked_at.is_some());
}

#[tokio::test]
async fn test_provider_loss_restored_revokes_before_the_backup_read_that_fails() {
    // As above, but the read of the backup that follows the removal's copy fails: the app's
    // revocation has reached the new service all the same (Dispatch spec 12.6 step 1).
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let world = World::new();
    let (router, service, id) = recovered_but_unpublished(&world).await;
    let older = world.homeserver.file(IDENTITY_PATH).unwrap();
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap_err();
    world.homeserver.set(IDENTITY_PATH, older);
    *world.homeserver.failing_read_path.lock().unwrap() =
        Some(pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned());
    let mut signer = reopened(&world, memory, &router, notes()).await;
    signer.resume().await.unwrap_err();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
    assert!(service.app(&id).revoked_at.is_some());
}

#[tokio::test]
async fn test_provider_loss_restored_under_an_alarm_revokes_what_a_copy_shows() {
    // A restore stopped after its first commit, then an alarm the Homeserver raises. While it
    // is held the install signs nothing, but reads the Homeserver's copy: a removal it shows
    // goes to the new service in that run, though nothing else can (Dispatch spec 12.6 step 1).
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let world = World::new();
    let (router, service, id) = recovered_but_unpublished(&world).await;
    let older = world.homeserver.file(IDENTITY_PATH).unwrap();
    world.homeserver.files.lock().unwrap().remove(IDENTITY_PATH);
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    world.homeserver.set(
        IDENTITY_PATH,
        serde_json::to_vec(another_body(&world, &taken).signed()).unwrap(),
    );
    let mut signer = reopened(&world, memory, &router, notes()).await;
    let error = signer.resume().await.unwrap_err();
    assert!(matches!(error, SignerError::Alarm(_)), "{error:?}");
    assert!(service.app(&id).revoked_at.is_none());
    world.homeserver.set(IDENTITY_PATH, older);
    signer.resume().await.unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), taken.hash());
    assert!(service.app(&id).revoked_at.is_some());
}

#[tokio::test]
async fn test_provider_loss_revokes_what_the_copy_shows_before_a_publication_that_waits() {
    // The new service took the recovery's version. The Homeserver's copy, about to be written
    // over, is then an older one that removes the app. The publication waits, for an alarm
    // the user hasn't cleared or for a backup whose write fails, and the app's revocation has
    // reached the new service all the same (Dispatch spec 12.6 step 1).
    for alarmed in [true, false] {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let (mut signer, service, router) =
            lost_with_an_app_in(&world, notes(), store.clone()).await;
        let lost = signer.identity_doc().unwrap().unwrap();
        let id = lost.body().apps[0].app_id;
        if alarmed {
            world.homeserver.set(
                IDENTITY_PATH,
                serde_json::to_vec(another_body(&world, &lost).signed()).unwrap(),
            );
        } else {
            *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
        }
        let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
        assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
        drop(signer);
        older_removal_on_the_homeserver(&world, &lost, id);
        let older = world.published().unwrap();
        *world.homeserver.failing_path.lock().unwrap() =
            (!alarmed).then(|| pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned());
        let mut signer = reopened(&world, store, &router, notes()).await;
        assert!(service.app(&id).revoked_at.is_none(), "alarmed {alarmed}");
        signer.resume().await.unwrap();
        assert_eq!(world.published().unwrap().hash(), older.hash());
        assert!(service.app(&id).revoked_at.is_some(), "alarmed {alarmed}");
    }
}

#[tokio::test]
async fn test_provider_loss_revokes_at_the_new_service_while_the_homeserver_read_fails() {
    // A revocation pending at the loss, and the recovery's version taken at the new service
    // with its answer lost. Resumed while the Homeserver's `identity.json` can't be read, the
    // install still revokes the app at the new service: whether that is owed is known from
    // its records, before any Homeserver read (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
    assert!(!revoked_at_the_new_service(&router.log()));
    *world.homeserver.failing_read_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    let _ = signer.resume().await;
    assert!(
        revoked_at_the_new_service(&router.log()),
        "{:?}",
        router.log()
    );
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_none());
}

#[tokio::test]
async fn test_provider_loss_declared_again_in_the_same_generation_revokes_at_the_second_service() {
    // The first service took the recovery's version, its answer lost; the first service is
    // lost too, and the loss declared again at a second one, in the same generation at a
    // higher version, its answer lost as well. Meanwhile the first service's version reached
    // the Homeserver. Resumed, the install sends the revocation pending since the loss to the
    // second service before the version naming it is published, though the Homeserver
    // already holds a copy of that generation (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, first, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    first.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = first.identity_doc().unwrap();
    router.remove(NEW_ORIGIN);
    let second = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    second.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let recovered = second.identity_doc().unwrap();
    assert_eq!(recovered.generation(), taken.generation());
    assert!(recovered.version() > taken.version());
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(taken.signed()).unwrap());
    let seen = log_at_publication(&world, &router);
    signer.resume().await.unwrap();
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    let sent = seen
        .lock()
        .unwrap()
        .clone()
        .expect("a version was published");
    assert!(
        sent.iter().any(|line| line.starts_with("POST")
            && line.contains(THIRD_ORIGIN)
            && line.contains("/revoke")),
        "{sent:?}"
    );
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_under_an_alarm_stays_named() {
    // The restore of a recovery's version the new service took stops after its first
    // commit, a revocation queued, and an alarm is raised before the install signs its own
    // version. Resumed while the alarm is held, the backup it was restored from, which names
    // the install that signed that version, doesn't mark this install as managed by that
    // one: once the user clears the alarm, it signs its own version (Dispatch spec 12.8,
    // wire 3.13).
    let world = World::new();
    let (mut signer, service, _) = stopped_before_its_own_version(&world).await;
    let restored = signer.identity_doc().unwrap().unwrap();
    assert_ne!(restored.body().signer, signer.install_id());
    let held = world.homeserver.file(IDENTITY_PATH).unwrap();
    let mut body = restored.body().clone();
    body.record_max_age = Some(11);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    signer.resume().await.unwrap_err();
    let alarm = Alert::Equivocation {
        source: pubky_dispatch_signer::Source::Homeserver,
        version: restored.version(),
    };
    assert!(signer.alerts().contains(&alarm), "{:?}", signer.alerts());
    world.homeserver.set(IDENTITY_PATH, held);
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
    assert_eq!(service.identity_doc().unwrap().hash(), own.hash());
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_revokes_without_being_managed_by_its_source() {
    // The restore of a recovery's version the new service took stops after its first
    // commit, a revocation queued. Before resuming, the user completes the removals: the
    // revocation goes to the new service, which signs nothing new, and the removal waits for
    // the install's own version, as a flow in progress: nothing is signed, no backup written,
    // and the backup it was restored from, which names the install that signed that version,
    // doesn't mark this install as managed by that one. Resumed, it signs its own version
    // (Dispatch spec 12.2, 12.8, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = stopped_before_its_own_version(&world).await;
    let before = left_as_found(&world, &service, &signer);
    assert_eq!(
        signer.complete_removals().await,
        Err(Refusal::FlowInProgress.into())
    );
    assert!(
        revoked_at_the_new_service(&router.log()),
        "{:?}",
        router.log()
    );
    assert_eq!(left_as_found(&world, &service, &signer), before);
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(service.identity_doc().unwrap().hash(), own.hash());
}

#[tokio::test]
async fn test_provider_loss_revokes_at_the_new_service_while_its_app_list_read_fails() {
    // As with a failed Homeserver read: resumed after the recovery's version was taken with
    // its answer lost, while the new service's `GET /apps` fails once, the install still
    // revokes the app there; that read is no condition of the revocation (Dispatch spec 12.6
    // step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(!revoked_at_the_new_service(&router.log()));
    service.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let _ = signer.resume().await;
    assert!(
        revoked_at_the_new_service(&router.log()),
        "{:?}",
        router.log()
    );
    signer.run_due().await.unwrap();
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_none());
}

/// The restore of [`recovered_but_unpublished`]'s version stopped after its first commit,
/// reopened: the install owes the version naming it, and the signer backup on the Homeserver
/// is the one it was restored from.
async fn stopped_before_its_own_version(
    world: &World,
) -> (Signer, Arc<ScriptedDispatch>, Arc<Router>) {
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let (router, service, _) = recovered_but_unpublished(world).await;
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap_err();
    let signer = reopened(world, memory, &router, notes()).await;
    (signer, service, router)
}

/// What an install that owes its own version leaves as it found: the signer backup, the
/// published copy, the service's copy, its own newest version and its status.
#[derive(Debug, PartialEq)]
struct Found {
    backup: Option<Vec<u8>>,
    published: Option<Vec<u8>>,
    held: Option<[u8; 32]>,
    newest: Option<[u8; 32]>,
    status: SignerStatus,
}

fn left_as_found(world: &World, service: &ScriptedDispatch, signer: &Signer) -> Found {
    Found {
        backup: world
            .homeserver
            .file(pubky_dispatch_core::records::SIGNER_BACKUP_PATH),
        published: world.homeserver.file(IDENTITY_PATH),
        held: service.identity_doc().map(|doc| doc.hash()),
        newest: signer.identity_doc().unwrap().map(|doc| doc.hash()),
        status: signer.status(),
    }
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_declares_no_loss_before_its_own_version() {
    // The restore of a recovery's version the new service took stops after its first
    // commit. A provider loss declared before resuming is refused as a flow in progress:
    // nothing is signed, and the backup it was restored from and the published copy stay.
    // Resumed, the install signs its own version at the new service (Dispatch spec 12.6 step
    // 1, 12.8, wire 3.13).
    let world = World::new();
    let (mut signer, service, router) = stopped_before_its_own_version(&world).await;
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let before = left_as_found(&world, &service, &signer);
    assert_eq!(
        signer
            .declare_provider_loss(THIRD_ORIGIN, confirmed())
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    assert_eq!(left_as_found(&world, &service, &signer), before);
    assert!(third.identity_doc().is_none());
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(service.identity_doc().unwrap().hash(), own.hash());
}

/// A provider loss declared with a revocation pending, its version never delivered, and the
/// install restored from the backup written meanwhile: the restored install is recovering
/// at the new service. Returns it and the router.
async fn restored_mid_recovery_with_a_revocation(world: &World) -> (Signer, Arc<Router>) {
    let (mut signer, service, router) = lost_with_an_app(world, notes()).await;
    signer
        .revoke(notes_app_id(), None, confirmed())
        .await
        .unwrap_err();
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    drop(signer);
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let restored = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(
        restored.status(),
        SignerStatus::Recovering {
            origin: NEW_ORIGIN.into()
        }
    );
    (restored, router)
}

/// Whether `sent` holds a revocation sent to the service at [`THIRD_ORIGIN`].
fn revoked_at_the_third_service(sent: &[String]) -> bool {
    sent.iter().any(|line| {
        line.starts_with("POST") && line.contains(THIRD_ORIGIN) && line.contains("/revoke")
    })
}

#[tokio::test]
async fn test_provider_loss_declared_again_under_a_homeserver_alarm_revokes_at_its_service() {
    // The restored install declares the loss again, at a third service, while the Homeserver
    // shows another body at its version: the alarm holds the publication, and the backup it
    // owes, built on another install's version, waits. The revocation pending since the loss
    // still goes to the third service once it took the version (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut restored, router) = restored_mid_recovery_with_a_revocation(&world).await;
    let mark = restored.identity_doc().unwrap().unwrap();
    let mut body = mark.body().clone();
    body.record_max_age = Some(11);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let _ = restored
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await;
    assert!(
        restored.alerts().iter().any(|alert| matches!(
            alert,
            Alert::Equivocation {
                source: pubky_dispatch_signer::Source::Homeserver,
                ..
            }
        )),
        "{:?}",
        restored.alerts()
    );
    let taken = third.identity_doc().unwrap();
    assert!(taken.listed_cert(&notes_app_id()).is_some());
    assert!(
        revoked_at_the_third_service(&router.log()),
        "{:?}",
        router.log()
    );
}

#[tokio::test]
async fn test_provider_loss_revokes_what_a_copy_raising_the_alarm_removes_first() {
    // The new service took the recovery's version, and its publication failed. The Homeserver
    // then shows another body at that version, which removes the app and raises the alarm. The
    // next run revokes the app at the new service before anything else, with the Homeserver
    // down (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, _router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    let taken = service.identity_doc().unwrap();
    assert!(taken.listed_cert(&id).is_some());
    let mut body = taken.body().clone();
    body.apps.retain(|app| app.app_id != id);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: id,
        distrust_from: START_MS - 3_600_000,
    });
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let raised = signer.resume().await;
    assert!(
        matches!(raised, Err(SignerError::Alarm(Alert::Equivocation { .. }))),
        "{raised:?}"
    );
    assert!(service.app(&id).revoked_at.is_none());
    *world.homeserver.down.lock().unwrap() = true;
    let _ = signer.resume().await;
    assert!(service.app(&id).revoked_at.is_some());
}

#[tokio::test]
async fn test_provider_loss_declared_again_revokes_before_its_backup_check_fails() {
    // The restored install declares the loss again, at a third service, whose answer is
    // lost; the signer backup is gone meanwhile. Resumed, the version is delivered, and the
    // backup it owes is checked against the service's copy, which the service has lost by
    // then: the check fails on that rollback, after the revocation pending since the loss
    // went to the third service (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut restored, router) = restored_mid_recovery_with_a_revocation(&world).await;
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    third.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    restored
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(third.identity_doc().is_none());
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    let rolled_back = Arc::clone(&third);
    *world.homeserver.after_get.lock().unwrap() = Some((
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || rolled_back.lose_identity()),
    ));
    let resumed = restored.resume().await;
    assert!(
        matches!(resumed, Err(SignerError::Alarm(Alert::Rollback { .. }))),
        "{resumed:?}"
    );
    assert!(
        revoked_at_the_third_service(&router.log()),
        "{:?}",
        router.log()
    );
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_revokes_again_where_the_service_forgot() {
    // The new service took the recovery's version and the revocation pending since the
    // loss, and the publication failed. The service then forgets the revocation. Restored in
    // place while its first `GET /apps` fails, the install keeps the earlier receipt; before
    // the recovery's generation is published, the service's own answer shows the app served,
    // and the revocation goes there again (Dispatch spec 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(service.app(&id).revoked_at.is_some());
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
    service.forget_removal(id);
    service.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let sent = router.log().len();
    let seen = log_at_publication(&world, &router);
    let _ = signer.restore(confirmed()).await;
    let _ = signer.resume().await;
    let at_publication = seen
        .lock()
        .unwrap()
        .clone()
        .expect("a version was published");
    assert!(
        revoked_at_the_new_service(&at_publication[sent..]),
        "{:?}",
        &at_publication[sent..]
    );
}

#[tokio::test]
async fn test_provider_loss_managed_by_another_install_resumes_quietly() {
    // The new service took the recovery's version, whose revocation it couldn't take and
    // whose publication failed; another install then takes over with a newer version, and
    // this one stops as managed by it, as that install's backup shows. Resumed, it sends nothing and reports nothing more:
    // it no longer signs (Dispatch spec 4.3, 12.6 step 1).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let id = notes_app_id();
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    service.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    let recovered = service.identity_doc().unwrap();
    assert!(recovered.listed_cert(&id).is_some());
    assert!(service.app(&id).revoked_at.is_none());
    // That install's backup, of the version after the recovery's, shows it took over.
    let other = world.other_install_version(&recovered, [9; 16]);
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        other,
        world.backup().account_created(),
        &[],
        &[world.dispatch.app(&id).cert.unwrap()],
        pubky_dispatch_core::records::Limits::default(),
        &[],
        Some(recovered.hash()),
    )
    .unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(
            &pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap(),
        )
        .unwrap(),
    );
    signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy { install: [9; 16] }
    );
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().hash(),
        recovered.hash()
    );
    let sent = router.log().len();
    assert_eq!(signer.resume().await, Ok(()));
    assert!(!revoked_at_the_new_service(&router.log()[sent..]));
}

/// As [`stopped_before_its_own_version`], with the store it reopens.
async fn stopped_before_its_own_version_with_store(
    world: &World,
) -> (Signer, Arc<MemoryStore>, Arc<ScriptedDispatch>, Arc<Router>) {
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let (router, service, _) = recovered_but_unpublished(world).await;
    let memory = Arc::new(MemoryStore::new());
    let faulty: Arc<dyn StateStore> =
        Arc::new(FaultStore::new(memory.clone(), StoreFault::StopAfter(1)));
    let mut env = world.env_with(faulty, notes());
    env.transport = router.clone();
    Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap_err();
    let signer = reopened(world, memory.clone(), &router, notes()).await;
    (signer, memory, service, router)
}

/// The provider loss with the key alone, surveyed and declared on `store` at the service at
/// [`THIRD_ORIGIN`]: the install is named there and, once the user cleared any alarm the
/// records held, signs on.
async fn recovered_with_the_key_at_the_third_service(
    world: &World,
    store: Arc<MemoryStore>,
    router: &Arc<Router>,
) {
    let third = service_on(world, router, THIRD_ORIGIN, 0x6e);
    let mut env = world.env_with(store.clone(), notes());
    env.transport = router.clone();
    let shown = Signer::survey_provider_loss_with_key(env, world.keyring(), THIRD_ORIGIN)
        .await
        .unwrap();
    let mut env = world.env_with(store, notes());
    env.transport = router.clone();
    let mut signer = Signer::declare_provider_loss_with_key(
        env,
        world.keyring(),
        pubky_dispatch_signer::KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(recovered.body().signer, signer.install_id());
    assert_eq!(recovered.inbox().url, THIRD_ORIGIN);
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    let alarms: Vec<Alert> = signer
        .alerts()
        .iter()
        .filter(|alert| matches!(alert, Alert::Equivocation { .. } | Alert::Rollback { .. }))
        .cloned()
        .collect();
    for alarm in &alarms {
        signer
            .clear_alert(&occurrence(&signer, alarm))
            .await
            .unwrap();
    }
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    let later = signer.set_record_max_age(Some(3_600)).await.unwrap();
    assert!(later.version() > recovered.version());
    assert_eq!(later.body().signer, signer.install_id());
    assert_eq!(third.identity_doc().unwrap().hash(), later.hash());
    assert_eq!(world.published().unwrap().hash(), later.hash());
}

/// Whether `sent`, from `from` on, holds a delivery to the service at [`NEW_ORIGIN`].
fn delivered_to_the_new_service(sent: &[String], from: usize) -> bool {
    sent.iter().skip(from).any(|line| {
        line.starts_with("PUT") && line.contains(NEW_ORIGIN) && line.ends_with("/identity")
    })
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_at_a_dead_service_recovers_with_the_key() {
    // The restore of a recovery's version the new service took stops after its first
    // commit, and that service is then gone for good. Routine calls wait for the install's
    // own version; `resume` signs it and fails to deliver it, and routine calls then wait
    // for that delivery. The holder of the identity key still gets out: a provider loss with
    // the key alone at a third service names this install there, and it signs on (Dispatch
    // spec 12.6, 12.8, wire 3.13).
    let world = World::new();
    let (mut signer, store, _, router) = stopped_before_its_own_version_with_store(&world).await;
    router.remove(NEW_ORIGIN);
    assert_eq!(
        signer
            .set_record_max_age(Some(60))
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    let sent = router.log().len();
    assert!(matches!(
        signer.resume().await,
        Err(SignerError::Dispatch(_))
    ));
    assert!(delivered_to_the_new_service(&router.log(), sent));
    assert_eq!(
        signer
            .set_record_max_age(Some(60))
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    drop(signer);
    recovered_with_the_key_at_the_third_service(&world, store, &router).await;
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_at_a_dead_service_declares_nothing_once_signed() {
    // As above. Once `resume` has signed the install's own version, which the dead service
    // never takes, that version's delivery is still pending: a plain provider loss is refused
    // as a flow in progress, with the backup it was restored from in place, and again with
    // that backup gone and the published copy unreadable, so no recovery is built on the
    // undelivered version and no backup is written. The provider loss with the key alone
    // still gets out (Dispatch spec 12.6, 12.8, wire 3.13).
    let world = World::new();
    let (mut signer, store, service, router) =
        stopped_before_its_own_version_with_store(&world).await;
    router.remove(NEW_ORIGIN);
    assert!(matches!(
        signer.resume().await,
        Err(SignerError::Dispatch(_))
    ));
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let found = left_as_found(&world, &service, &signer);
    assert_eq!(
        signer
            .declare_provider_loss(THIRD_ORIGIN, confirmed())
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    assert_eq!(left_as_found(&world, &service, &signer), found);
    world
        .homeserver
        .files
        .lock()
        .unwrap()
        .remove(pubky_dispatch_core::records::SIGNER_BACKUP_PATH);
    *world.homeserver.failing_read_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    assert_eq!(
        signer
            .declare_provider_loss(THIRD_ORIGIN, confirmed())
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    assert!(
        world
            .homeserver
            .file(pubky_dispatch_core::records::SIGNER_BACKUP_PATH)
            .is_none()
    );
    assert!(third.identity_doc().is_none());
    drop(signer);
    router.remove(THIRD_ORIGIN);
    drop(third);
    recovered_with_the_key_at_the_third_service(&world, store, &router).await;
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_unconfirmed_signs_once_its_revocation_confirms() {
    // The stopped restore of a recovery's version the new service took reads, before it
    // resumes, an answer leaving the service's copy out, and the user's clearing of that
    // alarm can't reach the service, so the service's copy stays unconfirmed. Resumed, the
    // install sends the revocation, whose verified answer confirms that copy again; with
    // nothing left holding its own version back, the same `resume` signs that version and
    // delivers it. It stays named, and no backup or publication of the source's version is
    // written first (Dispatch spec 12.6 step 1, 12.8, wire 3.13).
    let world = World::new();
    let (mut signer, store, service, router) =
        stopped_before_its_own_version_with_store(&world).await;
    let _ = store;
    service.fail_next(Fault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::Value::Null,
    });
    service.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let _ = signer.complete_removals().await;
    let rollback = signer
        .alerts()
        .iter()
        .find(|alert| matches!(alert, Alert::Rollback { .. }))
        .cloned()
        .expect("the copy left out raises an alarm");
    service.fail_next(Fault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    let _ = signer.clear_alert(&occurrence(&signer, &rollback)).await;
    assert_eq!(signer.status(), SignerStatus::Alarm);
    let found = left_as_found(&world, &service, &signer);
    let sent = router.log().len();
    let resumed = signer.resume().await;
    assert!(
        revoked_at_the_new_service(&router.log()[sent..]),
        "{:?}",
        &router.log()[sent..]
    );
    assert!(
        !matches!(signer.status(), SignerStatus::ManagedBy { .. }),
        "{resumed:?} {:?}",
        signer.status()
    );
    let own = signer.identity_doc().unwrap().unwrap();
    assert_eq!(own.body().signer, signer.install_id());
    assert_eq!(service.identity_doc().unwrap().hash(), own.hash());
    assert_eq!(world.backup().identity_doc().hash(), own.hash());
    assert_ne!(found.newest, Some(own.hash()));
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_provider_loss_restored_and_stopped_under_an_alarm_at_a_dead_service_recovers_with_the_key()
 {
    // The same stopped restore, its service gone for good, and an alarm held before the
    // install signs its own version: `resume` stops at the alarm, routine calls wait for
    // that version, and the survey in place is refused under the alarm. A provider loss with
    // the key alone at a third service still names this install there; once the user clears
    // the alarm, it signs on (Dispatch spec 12.6, 12.8, wire 3.13).
    let world = World::new();
    let (mut signer, store, _, router) = stopped_before_its_own_version_with_store(&world).await;
    let restored = signer.identity_doc().unwrap().unwrap();
    router.remove(NEW_ORIGIN);
    let mut body = restored.body().clone();
    body.record_max_age = Some(11);
    let other = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let resumed = signer.resume().await;
    assert!(matches!(resumed, Err(SignerError::Alarm(_))), "{resumed:?}");
    assert_eq!(signer.status(), SignerStatus::Alarm);
    assert_eq!(
        signer
            .set_record_max_age(Some(60))
            .await
            .map(|doc| doc.hash()),
        Err(Refusal::FlowInProgress.into())
    );
    let surveyed = signer.survey_key_recovery().await;
    assert!(
        matches!(surveyed, Err(SignerError::Alarm(_))),
        "{surveyed:?}"
    );
    drop(signer);
    recovered_with_the_key_at_the_third_service(&world, store, &router).await;
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_revokes_after_its_replay_while_the_backup_is_unreadable()
 {
    // As above, up to the in-place restore of the install's own mid-recovery backup, whose
    // replay at the new service fails. Resumed with the signer backup unreadable, the new
    // service takes the replay, the install's own recovery version, which settles the
    // restore as it did before; the revocation then reaches the new service before
    // anything else, the unreadable backup notwithstanding (Dispatch spec 12.6 step 1, wire
    // 3.13).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    world.approve(&mut signer, &app).await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    world.approve(&mut signer, &other).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let revoked_at = world.dispatch.app(&id).revoked_at.unwrap();
    assert_eq!(picked_distrust(&signer, id), None);
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert!(world.backup().identity_doc().body().recovery_from.is_some());
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.restore(confirmed()).await.unwrap();
    assert_eq!(picked_distrust(&signer, id), Some(revoked_at));
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: false,
    }));
    *world.homeserver.failing_read_path.lock().unwrap() =
        Some(pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned());
    let _ = signer.resume().await;
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    assert!(service.app(&id).revoked_at.is_some());
    let held = service.identity_doc().unwrap();
    assert!(held.body().recovery_from.is_some());
}

#[tokio::test]
async fn test_provider_loss_restored_from_a_mid_recovery_backup_ends_named_at_each_stop() {
    // The restore of a recovery's version the new service took, from another install's
    // backup, with a revocation pending, stopped after its first commit; then, for each stop
    // point, `resume` until it settles: owed, the own version's delivery unanswered, and its
    // answer lost. Each ends with the revocation at the new service, the install's own
    // version held there and in the backup, and the install named (Dispatch spec 12.6 step 1,
    // 12.8, wire 3.13).
    for stop in ["owed", "pending", "lost"] {
        let world = World::new();
        let (mut signer, _, service, _) = stopped_before_its_own_version_with_store(&world).await;
        match stop {
            "pending" => service.fail_next(Fault::Unreachable {
                path: "/identity".into(),
                after: 0,
            }),
            "lost" => service.fail_next(Fault::LoseAnswer {
                path: "/identity".into(),
            }),
            _ => {}
        }
        for _ in 0..3 {
            let _ = signer.resume().await;
        }
        assert_eq!(signer.status(), SignerStatus::Signing, "{stop}");
        let own = signer.identity_doc().unwrap().unwrap();
        assert_eq!(own.body().signer, signer.install_id(), "{stop}");
        assert_eq!(service.identity_doc().unwrap().hash(), own.hash(), "{stop}");
        assert_eq!(world.backup().identity_doc().hash(), own.hash(), "{stop}");
        assert!(service.app(&notes_app_id()).revoked_at.is_some(), "{stop}");
    }
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_from_its_own_recovery_signs_nothing_more() {
    // A recovery whose version the new service refused, its backup written. Restored in place
    // from that backup, the version is delivered again and the service takes it: that replay,
    // a recovery's version naming this install, settles the restore. The restore returns it
    // and signs no further version (Dispatch wire 3.13).
    let world = World::new();
    let (mut signer, service, _, _, refused) = refused_after_its_backup(&world).await;
    let restored = signer.restore(confirmed()).await.unwrap();
    assert_eq!(restored.hash(), refused.hash());
    assert_eq!(service.identity_doc().unwrap().hash(), refused.hash());
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().hash(),
        refused.hash()
    );
    assert_eq!(signer.status(), SignerStatus::Signing);
    signer.resume().await.unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), refused.hash());
    let next = signer.set_record_max_age(Some(60)).await.unwrap();
    assert!(next.version() > refused.version());
    assert_eq!(service.identity_doc().unwrap().hash(), next.hash());
}

#[tokio::test]
async fn test_provider_loss_declared_on_a_restored_installs_own_version_in_flight() {
    // The install restores its own backup in place, at the version the Dispatch holds, which
    // names it. The version it signs next can't be delivered, and the service is then gone for
    // good. A provider loss declared from the records at another service is built on that
    // signed version: this install is the signer, and that version carries what the records
    // hold (Dispatch spec 12.6 step 1, wire 3.13).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let held = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let (service, router) = new_service(&world);
    let mut signer = reopened(&world, store, &router, notes()).await;
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.restore(confirmed()).await.unwrap_err();
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), held.hash());
    router.remove(DISPATCH_ORIGIN);
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), held.generation() + 1);
    assert_eq!(recovered.body().recovery_from, Some(held.generation()));
    assert!(recovered.version() > held.version() + 1);
    assert_eq!(recovered.body().signer, signer.install_id());
    assert_eq!(recovered.body().apps, held.body().apps);
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.published().unwrap().hash(), recovered.hash());
    assert_eq!(world.backup().identity_doc().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
    // Nothing more is owed: a later change is signed and delivered there.
    signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(
        service.identity_doc().unwrap().body().record_max_age,
        Some(60)
    );
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_from_its_own_recovery_backs_up_what_it_kept() {
    // The new service refused the recovery's version once its backup was written; the user
    // then revoked the listed app with an earlier time, kept only in this install's records.
    // Restored in place, the replay wins and settles the restore. Before that version is
    // published, the backup is written with the revocation and its time, so a new install
    // restored from it keeps both, and the removal of an app no version since lists that an
    // older `identity.json` shows (Dispatch spec 12.2, wire 3.13).
    let world = World::new();
    let (mut signer, service, router, lost, _) = refused_after_its_backup(&world).await;
    let picked = world.clock.now_ms() - 5_000;
    signer
        .revoke(notes_app_id(), Some(picked), confirmed())
        .await
        .unwrap_err();
    // An older `identity.json` the identity key signed removes an app no version since lists.
    let unlisted = [0x0d; 16];
    let mut body = lost.body().clone();
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: unlisted,
        distrust_from: picked,
    });
    let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    signer.restore(confirmed()).await.unwrap();
    let backup = world.backup();
    assert!(backup.revoked_apps().contains(&notes_app_id()));
    assert!(backup.revoked_apps().contains(&unlisted));
    assert_eq!(
        backup
            .pending_distrust()
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from),
        Some(picked)
    );
    drop(signer);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut fresh = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let _ = fresh.resume().await;
    assert!(fresh.complete_removals().await.unwrap());
    let removed = service.identity_doc().unwrap().body().removed.clone();
    assert_eq!(
        removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from),
        Some(picked),
        "the time the user picked"
    );
    assert!(world.backup().revoked_apps().contains(&unlisted));
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_from_its_own_recovery_signs_an_earlier_time() {
    // The recovery's version removes the app from the time it was revoked; the new service
    // refused it once its backup was written. An older `identity.json` the identity key signed
    // removes the same app from an earlier time. Restored in place, the replay wins, but no
    // backup can carry that earlier time for an app the version already removes: the version
    // naming this install is signed next with it, and backed up (Dispatch spec 12.2, wire
    // 3.13).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let listed = world.approve(&mut signer, &app).await;
    let removing = signer
        .revoke(notes_app_id(), None, confirmed())
        .await
        .unwrap();
    let later = removing
        .body()
        .removed
        .iter()
        .find(|r| r.app_id == notes_app_id())
        .unwrap()
        .distrust_from;
    let earlier = later - 5_000;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let refused = world.backup().identity_doc().clone();
    assert!(
        refused
            .body()
            .removed
            .iter()
            .any(|r| r.app_id == notes_app_id())
    );
    let mut body = listed.body().clone();
    body.apps.retain(|a| a.app_id != notes_app_id());
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: notes_app_id(),
        distrust_from: earlier,
    });
    let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    let _ = signer.restore(confirmed()).await;
    let _ = signer.resume().await;
    let held = service.identity_doc().unwrap();
    let time = |doc: &pubky_dispatch_core::records::IdentityDoc| {
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from)
    };
    assert!(held.version() > refused.version());
    assert_eq!(time(&held), Some(earlier));
    assert_eq!(world.backup().identity_doc().hash(), held.hash());
    assert_eq!(world.published().unwrap().hash(), held.hash());
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_keeps_the_older_copy_while_its_earlier_time_is_refused()
 {
    // The same earlier time, the next version carrying it refused for good while the
    // recovery's version is confirmed in force. The backup can't carry that time, so the older
    // `identity.json` stays published, and no alert says it was given up; the next run signs
    // a version carrying it, with no app listed to remove, and that one is published
    // (Dispatch spec 12.2, wire 3.13).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let listed = world.approve(&mut signer, &app).await;
    let removing = signer
        .revoke(notes_app_id(), None, confirmed())
        .await
        .unwrap();
    let later = removing
        .body()
        .removed
        .iter()
        .find(|r| r.app_id == notes_app_id())
        .unwrap()
        .distrust_from;
    let earlier = later - 5_000;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let refused = world.backup().identity_doc().clone();
    assert!(
        refused
            .body()
            .removed
            .iter()
            .any(|r| r.app_id == notes_app_id())
    );
    let mut body = listed.body().clone();
    body.apps.retain(|a| a.app_id != notes_app_id());
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: notes_app_id(),
        distrust_from: earlier,
    });
    let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    let _ = signer.restore(confirmed()).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let _ = signer.resume().await;
    let _ = signer.resume().await;
    let _ = signer.resume().await;
    assert_eq!(service.identity_doc().unwrap().hash(), refused.hash());
    assert_eq!(world.published().unwrap().hash(), older.hash());
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::EarlierRemovalNotPublished { .. }))
    );
    assert!(refused.body().apps.is_empty());
    let time = |doc: &pubky_dispatch_core::records::IdentityDoc| {
        doc.body()
            .removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from)
    };
    let _ = signer.run_due().await;
    let _ = signer.resume().await;
    let held = service.identity_doc().unwrap();
    assert!(held.version() > refused.version());
    assert_eq!(time(&held), Some(earlier));
    assert_eq!(world.published().unwrap().hash(), held.hash());
}

/// The time `doc` removes the notes app from, if it does.
fn notes_removed_from(doc: &pubky_dispatch_core::records::IdentityDoc) -> Option<u64> {
    doc.body()
        .removed
        .iter()
        .find(|r| r.app_id == notes_app_id())
        .map(|r| r.distrust_from)
}

/// A provider loss of an identity that removed the notes app, whose recovery's version the
/// new service took and whose publication failed, its records in `store`: the signer, the
/// service, the router, that version, and the last one that listed the app.
async fn removed_then_recovered(
    world: &World,
    store: Arc<MemoryStore>,
) -> (
    Signer,
    Arc<ScriptedDispatch>,
    Arc<Router>,
    pubky_dispatch_core::records::IdentityDoc,
    pubky_dispatch_core::records::IdentityDoc,
) {
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let listed = world.approve(&mut signer, &app).await;
    signer
        .revoke(notes_app_id(), None, confirmed())
        .await
        .unwrap();
    drop(signer);
    let (service, router) = new_service(world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(world, store, &router, notes()).await;
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    let taken = service.identity_doc().unwrap();
    assert!(taken.body().recovery_from.is_some());
    (signer, service, router, taken, listed)
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_keeps_the_older_copy_once_the_service_took_it() {
    // The new service took the recovery's version, which removes the app, before the restore;
    // only its publication failed. An older `identity.json` the identity key signed removes
    // the app from an earlier time. Restored in place, the next version carrying that time is
    // refused for good. The older copy stays published, as when the restore's own replay is
    // what the service takes, and no alert says the time was given up; the version the next
    // run signs carries it, and is published (Dispatch wire 3.13).
    let world = World::new();
    let (mut signer, service, _, taken, listed) =
        removed_then_recovered(&world, Arc::new(MemoryStore::new())).await;
    let time = notes_removed_from;
    let earlier = time(&taken).unwrap() - 5_000;
    let mut body = listed.body().clone();
    body.apps.retain(|a| a.app_id != notes_app_id());
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: notes_app_id(),
        distrust_from: earlier,
    });
    let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.restore(confirmed()).await.unwrap_err();
    let _ = signer.resume().await;
    assert_eq!(service.identity_doc().unwrap().hash(), taken.hash());
    assert_eq!(world.published().unwrap().hash(), older.hash());
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::EarlierRemovalNotPublished { .. }))
    );
    signer.run_due().await.unwrap();
    signer.resume().await.unwrap();
    let held = service.identity_doc().unwrap();
    assert!(held.version() > taken.version());
    assert_eq!(time(&held), Some(earlier));
    assert_eq!(world.published().unwrap().hash(), held.hash());
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_publishes_an_earlier_time_found_last() {
    // The new service took the recovery's version, which removes the app from T2, before the
    // restore in place; the backup's write then fails, so nothing is published. An older
    // `identity.json` the identity key signed, removing the app from T1, before T2, shows only
    // now. The next run doesn't publish T2 over it: it signs the version that carries T1, and
    // publishes that one, also when it is stopped at any of its commits first (Dispatch wire
    // 3.13).
    use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, StateStore};
    let mut stopped = 0;
    for stop in std::iter::once(None).chain((0..12).map(Some)) {
        let world = World::new();
        let store = Arc::new(MemoryStore::new());
        let (mut signer, service, router, taken, listed) =
            removed_then_recovered(&world, store.clone()).await;
        *world.homeserver.failing_path.lock().unwrap() =
            Some(pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned());
        signer.restore(confirmed()).await.unwrap();
        assert_eq!(service.identity_doc().unwrap().hash(), taken.hash());
        assert_ne!(world.published().unwrap().hash(), taken.hash());
        *world.homeserver.failing_path.lock().unwrap() = None;
        let earlier = notes_removed_from(&taken).unwrap() - 5_000;
        let mut body = listed.body().clone();
        body.apps.retain(|a| a.app_id != notes_app_id());
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: notes_app_id(),
            distrust_from: earlier,
        });
        let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
        if let Some(commits) = stop {
            drop(signer);
            let faulty: Arc<dyn StateStore> = Arc::new(FaultStore::new(
                store.clone(),
                StoreFault::StopAfter(commits),
            ));
            let mut env = world.env_with(faulty, notes());
            env.transport = router.clone();
            let mut stopping = Signer::open(env, world.keyring()).await.unwrap();
            stopped += usize::from(stopping.resume().await.is_err());
            let published = world.published().unwrap();
            assert_eq!(notes_removed_from(&published), Some(earlier), "{stop:?}");
            drop(stopping);
            signer = reopened(&world, store, &router, notes()).await;
            signer.run_due().await.unwrap();
        }
        signer.resume().await.unwrap();
        let held = service.identity_doc().unwrap();
        assert!(held.version() > taken.version(), "{stop:?}");
        assert_eq!(notes_removed_from(&held), Some(earlier), "{stop:?}");
        assert_eq!(world.published().unwrap().hash(), held.hash(), "{stop:?}");
        assert_eq!(world.backup().identity_doc().hash(), held.hash());
        assert_eq!(signer.status(), SignerStatus::Signing);
    }
    assert!((3..12).contains(&stopped), "{stopped} stops");
}

#[tokio::test]
async fn test_provider_loss_declared_again_keeps_what_a_backup_of_the_same_version_adds() {
    // Restored in place from its recovery's backup, the replay is refused. The backup is then
    // found holding the same version with a revocation and an earlier time the records lack.
    // Declared again elsewhere, the recovery keeps both: its backup lists them, and the
    // version removing the app carries that time (Dispatch spec 12.6 step 1, 12.8).
    let world = World::new();
    let (mut signer, service, router, _, refused) = refused_after_its_backup(&world).await;
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.restore(confirmed()).await.unwrap();
    let picked = world.clock.now_ms() - 5_000;
    let held = world.backup();
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        refused.clone(),
        held.account_created(),
        &[notes_app_id()],
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        held.prev(),
    )
    .unwrap()
    .with_pending_distrust(&[pubky_dispatch_core::records::RemovedApp {
        app_id: notes_app_id(),
        distrust_from: picked,
    }]);
    let sealed = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(&sealed).unwrap(),
    );
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    let backup = world.backup();
    assert!(backup.revoked_apps().contains(&notes_app_id()));
    let _ = signer.complete_removals().await;
    let removed = third.identity_doc().unwrap().body().removed.clone();
    assert_eq!(
        removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from),
        Some(picked),
        "the time the backup held"
    );
}

#[tokio::test]
async fn test_provider_loss_restored_in_place_from_its_own_recovery_publishes_after_its_backup() {
    // The same settled replay, its backup write failing: the older `identity.json` stays
    // published while the backup is owed, across a reopen, so the removals it shows aren't
    // overwritten. Once the write goes through, the backup and the published version both
    // hold them, and a new install restored from them does too (Dispatch wire 3.13).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, router) = lost_with_an_app_in(&world, notes(), store.clone()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    service.fail_next(Fault::Error {
        path: "/identity".into(),
        code: pubky_dispatch_core::http::ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let picked = world.clock.now_ms() - 5_000;
    signer
        .revoke(notes_app_id(), Some(picked), confirmed())
        .await
        .unwrap_err();
    let unlisted = [0x0d; 16];
    let mut body = lost.body().clone();
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: unlisted,
        distrust_from: picked,
    });
    let older = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(older.signed()).unwrap());
    *world.homeserver.failing_path.lock().unwrap() =
        Some(pubky_dispatch_core::records::SIGNER_BACKUP_PATH.into());
    let _ = signer.restore(confirmed()).await;
    let _ = signer.resume().await;
    assert_eq!(world.published().unwrap().hash(), older.hash());
    drop(signer);
    let mut signer = reopened(&world, store, &router, notes()).await;
    let _ = signer.resume().await;
    assert_eq!(world.published().unwrap().hash(), older.hash());
    *world.homeserver.failing_path.lock().unwrap() = None;
    let _ = signer.resume().await;
    let _ = signer.resume().await;
    let backup = world.backup();
    assert!(backup.revoked_apps().contains(&notes_app_id()));
    assert!(backup.revoked_apps().contains(&unlisted));
    assert_eq!(
        world.published().unwrap().hash(),
        backup.identity_doc().hash()
    );
    drop(signer);
    let mut env = world.env_with(Arc::new(MemoryStore::new()), notes());
    env.transport = router.clone();
    let mut fresh = Signer::restore_new(env, world.keyring(), confirmed())
        .await
        .unwrap();
    let _ = fresh.resume().await;
    assert!(fresh.complete_removals().await.unwrap());
    let removed = service.identity_doc().unwrap().body().removed.clone();
    assert_eq!(
        removed
            .iter()
            .find(|r| r.app_id == notes_app_id())
            .map(|r| r.distrust_from),
        Some(picked)
    );
    assert!(world.backup().revoked_apps().contains(&unlisted));
}

#[tokio::test]
async fn test_provider_loss_resumed_replay_of_its_own_recovery_keeps_what_the_backup_adds() {
    // Restored in place from its recovery's backup, the replay goes unanswered. The backup is
    // then found holding the same version with a revocation the records lack. Resumed, the
    // replay wins; the backup written after it keeps that revocation, and so do the records:
    // the app is revoked at the new service before the version is published (Dispatch spec
    // 12.6 step 1, 12.8; wire 3.13).
    let world = World::new();
    let (mut signer, service, router, _, refused) = refused_after_its_backup(&world).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let _ = signer.restore(confirmed()).await;
    let held = world.backup();
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        refused.clone(),
        held.account_created(),
        &[notes_app_id()],
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        held.prev(),
    )
    .unwrap();
    let sealed = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(&sealed).unwrap(),
    );
    let seen = log_at_publication(&world, &router);
    let _ = signer.resume().await;
    let _ = signer.resume().await;
    assert!(world.backup().revoked_apps().contains(&notes_app_id()));
    let sent = seen.lock().unwrap().clone().expect("published");
    assert!(
        revoked_at_the_new_service(&sent),
        "revoked at the new service before publication"
    );
    assert!(service.app(&notes_app_id()).revoked_at.is_some());
}

#[tokio::test]
async fn test_provider_loss_declared_again_over_an_enrollment_keeps_a_tombstone_the_backup_adds() {
    // A declaration's enrollment goes unanswered, its flow left in place, refusing the App ID
    // of an app removed before the loss. The backup is then found holding the same version
    // with one more removed App ID. Declared again elsewhere, the new enrollment refuses both,
    // and nothing is saved against the one it replaces (Dispatch spec 12.6 step 1, 12.8).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let gone = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [8; 32],
    );
    world.approve(&mut signer, &gone).await;
    signer
        .revoke(gone.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let added = [0x0b; 16];
    let held = world.backup();
    let mut revoked = held.revoked_apps().to_vec();
    revoked.push(added);
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        held.identity_doc().clone(),
        held.account_created(),
        &revoked,
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        held.prev(),
    )
    .unwrap();
    let sealed = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(&sealed).unwrap(),
    );
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    // Stopped after the backup is read: the App ID it adds waits for the enrollment that
    // replaces this one, its tombstone and its record's deletion check alike.
    *world.homeserver.failing_read_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    let state: serde_json::Value = serde_json::from_slice(
        &pubky_dispatch_client::store::StateStore::get(
            &*store,
            &pubky_dispatch_signer::state::signer_namespace(&world.key.public()),
            b"state",
        )
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    for member in ["tombstones", "deletion_checks"] {
        let ids: Vec<[u8; 16]> = serde_json::from_value(state[member].clone()).unwrap();
        assert!(!ids.contains(&added), "{member}");
    }
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    assert!(world.backup().revoked_apps().contains(&added));
    assert!(
        world
            .backup()
            .revoked_apps()
            .contains(&gone.keys.app_id_bytes())
    );
}

/// What a full enrollment needs: the store, the router, the service of the declaration in
/// place, the App IDs the records hold and those the backup adds.
struct FullEnrollment {
    store: Arc<MemoryStore>,
    router: Arc<Router>,
    service: Arc<ScriptedDispatch>,
    records: Vec<[u8; 16]>,
    added: Vec<[u8; 16]>,
}

/// The most removed App IDs one enrollment refusing them fits under the `POST /enroll`
/// cap, for `policy` (Dispatch wire 3.7). Each App ID adds about the same bytes to the
/// enrollment, so two measures place the count, and a few more settle it against the real
/// cap on both sides; it is measured once and shared.
fn most_an_enrollment_refuses(policy: &pubky_dispatch_core::records::IdentityPolicy) -> usize {
    static MOST: std::sync::OnceLock<(pubky_dispatch_core::records::IdentityPolicy, usize)> =
        std::sync::OnceLock::new();
    let len = |count: usize| {
        pubky_dispatch_core::records::Enrollment::max_request_len(
            policy,
            None,
            &filler_ids(0xa0, count),
        )
        .unwrap()
    };
    let (measured, most) = *MOST.get_or_init(|| {
        let cap = pubky_dispatch_core::http::body_cap("POST", "/v1/enroll").unwrap();
        let (one, two) = (len(1), len(2));
        let mut most = 1 + (cap - one) / (two - one);
        while len(most) > cap {
            most -= 1;
        }
        while len(most + 1) <= cap {
            most += 1;
        }
        (*policy, most)
    });
    assert_eq!(&measured, policy);
    most
}

/// `count` App IDs, none listed, told apart by `tag`.
fn filler_ids(tag: u128, count: usize) -> Vec<[u8; 16]> {
    (0..count as u128)
        .map(|i| (tag << 120 | i).to_be_bytes())
        .collect()
}

/// Add `ids` to the tombstones in the records of `store`.
fn tombstones_added(world: &World, store: &MemoryStore, ids: &[[u8; 16]]) {
    use pubky_dispatch_client::store::{StateStore, WriteBatch};
    let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
    let mut records: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    let mut tombstones: Vec<[u8; 16]> =
        serde_json::from_value(records["tombstones"].clone()).unwrap();
    tombstones.extend_from_slice(ids);
    records["tombstones"] = serde_json::to_value(tombstones).unwrap();
    let mut batch = WriteBatch::new();
    batch
        .put(&ns, b"state", serde_json::to_vec(&records).unwrap())
        .unwrap();
    store.commit(batch).unwrap();
}

/// The stored records and flow of `store`.
fn stored_records(world: &World, store: &MemoryStore) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    use pubky_dispatch_client::store::StateStore;
    let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
    (
        store.get(&ns, b"state").unwrap(),
        store.get(&ns, b"flow").unwrap(),
    )
}

/// The records hold as many unlisted removed App IDs as one enrollment can refuse, a
/// provider loss is declared, and the backup then shows one more: the records' set fits
/// `POST /enroll`, with the backup's it doesn't. `refused` makes the service refuse the recovery's
/// version for good; otherwise its enrollment goes unanswered, the flow left in place.
async fn full_enrollment_declared(world: &World, refused: bool) -> (Signer, FullEnrollment) {
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    drop(signer);
    let held = world.backup();
    let each = most_an_enrollment_refuses(&held.identity_doc().body().policy);
    let (records, added) = (filler_ids(0xa0, each), filler_ids(0xb0, 1));
    tombstones_added(world, &store, &records);
    let (service, router) = new_service(world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(world, store.clone(), &router, notes()).await;
    service.fail_next(if refused {
        Fault::Error {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        }
    } else {
        Fault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        }
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let mut revoked = held.revoked_apps().to_vec();
    revoked.extend_from_slice(&added);
    let sealed = pubky_dispatch_core::records::SignerBackup::seal(
        &world.key,
        &pubky_dispatch_core::records::SignerRecords::new(
            pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
            held.identity_doc().clone(),
            held.account_created(),
            &revoked,
            held.certs(),
            *held.limits(),
            held.bundle_parts(),
            held.prev(),
        )
        .unwrap(),
    )
    .unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(&sealed).unwrap(),
    );
    (
        signer,
        FullEnrollment {
            store,
            router,
            service,
            records,
            added,
        },
    )
}

/// The recovery landed at `service`, refusing the records' App IDs and not the backup's,
/// which the records hold apart from their tombstones and the backup written afterwards
/// revokes.
fn recovered_without_what_the_backup_added(
    world: &World,
    signer: &Signer,
    service: &ScriptedDispatch,
    full: &FullEnrollment,
) {
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
    let kept = service.kept_app_ids();
    assert!(kept.contains(&full.records[0]));
    assert!(!kept.contains(&full.added[0]));
    let backup = world.backup();
    assert!(backup.revoked_apps().contains(&full.records[0]));
    assert!(backup.revoked_apps().contains(&full.added[0]));
    let (state, _) = stored_records(world, &full.store);
    let state: serde_json::Value = serde_json::from_slice(&state.unwrap()).unwrap();
    let tombstones: Vec<[u8; 16]> = serde_json::from_value(state["tombstones"].clone()).unwrap();
    assert!(!tombstones.contains(&full.added[0]));
    let withheld: Vec<[u8; 16]> =
        serde_json::from_value(state["withheld_removals"].clone()).unwrap();
    assert_eq!(withheld, full.added);
}

#[tokio::test]
async fn test_provider_loss_declared_again_leaves_out_what_its_backup_adds_beyond_the_cap() {
    // Declared again over the enrollment in place, the declaration goes ahead as one that
    // read no backup: its enrollment refuses the records' App IDs, and the one that replaces
    // it, interrupted, completes after a reopen (Dispatch spec 12.6 step 1; wire 3.7).
    let world = World::new();
    let (mut signer, full) = full_enrollment_declared(&world, false).await;
    let third = service_on(&world, &full.router, THIRD_ORIGIN, 0x6e);
    third.fail_next(Fault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(
        signer.status(),
        SignerStatus::Recovering {
            origin: THIRD_ORIGIN.into()
        }
    );
    drop(signer);
    let mut signer = reopened(&world, full.store.clone(), &full.router, notes()).await;
    signer.resume().await.unwrap();
    recovered_without_what_the_backup_added(&world, &signer, &third, &full);
    assert!(full.service.identity_doc().is_none());
}

#[tokio::test]
async fn test_provider_loss_at_a_dead_service_moves_on_past_what_its_backup_adds() {
    // The service the enrollment in place names is gone for good. Declared at another, the
    // recovery lands there, without the App IDs the backup added beyond the cap (Dispatch
    // spec 12.6 step 1; wire 3.7).
    let world = World::new();
    let (mut signer, full) = full_enrollment_declared(&world, false).await;
    full.router.remove(NEW_ORIGIN);
    let third = service_on(&world, &full.router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    recovered_without_what_the_backup_added(&world, &signer, &third, &full);
}

#[tokio::test]
async fn test_provider_loss_refused_moves_on_past_what_its_backup_adds() {
    // The service refused the recovery's version for good, and the recovery waits to be
    // declared again. A backup read meanwhile adds no tombstone the next enrollment may not
    // carry, and the declaration at another service lands there without those the backup
    // added beyond the cap, which the records keep apart (Dispatch spec 12.6 step 1; wire
    // 3.7).
    let world = World::new();
    let (mut signer, full) = full_enrollment_declared(&world, true).await;
    assert_eq!(
        signer.status(),
        SignerStatus::RecoveryRefused {
            origin: NEW_ORIGIN.into()
        }
    );
    signer.resume().await.unwrap();
    let third = service_on(&world, &full.router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    recovered_without_what_the_backup_added(&world, &signer, &third, &full);
}

#[tokio::test]
async fn test_provider_loss_with_the_key_at_a_dead_service_past_what_its_backup_adds() {
    // The same records, with the service the enrollment in place names gone for good: a
    // provider loss declared with the identity key alone at another service lands there
    // (Dispatch spec 12.6, 12.8).
    let world = World::new();
    let (signer, full) = full_enrollment_declared(&world, false).await;
    drop(signer);
    full.router.remove(NEW_ORIGIN);
    let third = service_on(&world, &full.router, THIRD_ORIGIN, 0x6e);
    let env = || {
        let mut env = world.env_with(full.store.clone(), notes());
        env.transport = full.router.clone();
        env
    };
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), THIRD_ORIGIN)
        .await
        .unwrap();
    let declared = Signer::declare_provider_loss_with_key(
        env(),
        world.keyring(),
        pubky_dispatch_signer::KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await;
    let signer = declared.unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    assert!(third.kept_app_ids().contains(&full.records[0]));
}

#[tokio::test]
async fn test_provider_loss_over_records_too_large_by_themselves_is_refused() {
    // Records holding more unlisted removed App IDs than one enrollment can refuse: the
    // declaration is refused for size before anything is committed (Dispatch spec 12.6
    // step 1; wire 3.7).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    drop(signer);
    let policy = world.backup().identity_doc().body().policy;
    tombstones_added(
        &world,
        &store,
        &filler_ids(0xa0, most_an_enrollment_refuses(&policy) + 1),
    );
    let (_, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    let before = stored_records(&world, &store);
    let refused = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    assert!(
        matches!(
            refused,
            Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(stored_records(&world, &store), before);
    assert!(before.1.is_none());
}

#[tokio::test]
async fn test_provider_loss_declared_again_over_an_enrollment_keeps_what_each_backup_read_adds() {
    // As above, but the declaration reads the backup twice, and each read shows another
    // removed App ID the other lacks. What a verified backup gave the records stays: the new
    // enrollment and the backup written after it hold both (Dispatch spec 12.6 step 1, 12.8;
    // wire 3.13).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(
        world.env_with(store.clone(), notes()),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    let gone = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [8; 32],
    );
    world.approve(&mut signer, &gone).await;
    signer
        .revoke(gone.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    drop(signer);
    let (service, router) = new_service(&world);
    router.remove(DISPATCH_ORIGIN);
    let mut signer = reopened(&world, store, &router, notes()).await;
    service.fail_next(Fault::Unreachable {
        path: "/enroll".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let held = world.backup();
    let sealed_with = |extra: [u8; 16]| {
        let mut revoked = held.revoked_apps().to_vec();
        revoked.push(extra);
        let records = pubky_dispatch_core::records::SignerRecords::new(
            pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
            held.identity_doc().clone(),
            held.account_created(),
            &revoked,
            held.certs(),
            *held.limits(),
            held.bundle_parts(),
            held.prev(),
        )
        .unwrap();
        let sealed =
            pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
        serde_json::to_vec(&sealed).unwrap()
    };
    let (first, second) = ([0x0b; 16], [0x0c; 16]);
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        sealed_with(first),
    );
    let (homeserver, then) = (Arc::clone(&world.homeserver), sealed_with(second));
    *world.homeserver.after_get.lock().unwrap() = Some((
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || homeserver.set(pubky_dispatch_core::records::SIGNER_BACKUP_PATH, then)),
    ));
    let third = service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    assert!(world.backup().revoked_apps().contains(&first));
    assert!(world.backup().revoked_apps().contains(&second));
    assert!(third.kept_app_ids().contains(&first));
    assert!(third.kept_app_ids().contains(&second));
    assert!(
        world
            .backup()
            .revoked_apps()
            .contains(&gone.keys.app_id_bytes())
    );
}

#[tokio::test]
async fn test_provider_loss_declared_again_where_it_was_taken_keeps_what_the_backup_adds() {
    // A service took the recovery's version but its answer was lost; a declaration elsewhere
    // goes unanswered, its enrollment left in place. The backup then holds the same version
    // with one more removed App ID, and the user declares again at the service that took it:
    // the recovery is the one delivered there, and the App ID the backup added stays in the
    // records and in the backup written after, though a later read of the backup shows the
    // older one again (Dispatch spec 12.6 step 1, 12.8; wire 3.13).
    let world = World::new();
    let (mut signer, service, _) = lost_with_an_app(&world, notes()).await;
    service.fail_next(Fault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let taken = service.identity_doc().unwrap();
    signer
        .declare_provider_loss("https://unanswered.example", confirmed())
        .await
        .unwrap_err();
    let added = [0x0b; 16];
    let held = world.backup();
    let original = world
        .homeserver
        .file(pubky_dispatch_core::records::SIGNER_BACKUP_PATH)
        .unwrap();
    let mut revoked = held.revoked_apps().to_vec();
    revoked.push(added);
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        held.identity_doc().clone(),
        held.account_created(),
        &revoked,
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        held.prev(),
    )
    .unwrap();
    let sealed = pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap();
    world.homeserver.set(
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH,
        serde_json::to_vec(&sealed).unwrap(),
    );
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            homeserver.set(pubky_dispatch_core::records::SIGNER_BACKUP_PATH, original)
        }),
    ));
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.hash(), taken.hash());
    assert_eq!(world.backup().identity_doc().hash(), taken.hash());
    assert!(world.backup().revoked_apps().contains(&added));
}

/// The backup of the records `held` hold, revoking `extra` too.
fn backup_revoking(
    world: &World,
    held: &pubky_dispatch_core::records::SignerRecords,
    extra: [u8; 16],
) -> Vec<u8> {
    let mut revoked = held.revoked_apps().to_vec();
    revoked.push(extra);
    let records = pubky_dispatch_core::records::SignerRecords::new(
        pubky_dispatch_core::keys::IdentityKey::from_secret(SECRET),
        held.identity_doc().clone(),
        held.account_created(),
        &revoked,
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        held.prev(),
    )
    .unwrap();
    serde_json::to_vec(
        &pubky_dispatch_core::records::SignerBackup::seal(&world.key, &records).unwrap(),
    )
    .unwrap()
}

/// A recovery's first declaration stopped by `fault` at the new service; declared again at
/// a third, the first backup read shows the removed App ID `a`, which the recovery in
/// progress can't refuse, and the second read fails; after a reopen, declared there again
/// over a backup of the same version showing `b` instead. Returns the third service and the
/// two App IDs, once the last declaration completed.
async fn declared_again_after_a_failed_read(
    world: &World,
    fault: Fault,
) -> (Arc<ScriptedDispatch>, Arc<MemoryStore>, [u8; 16], [u8; 16]) {
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, router) = lost_with_an_app_in(world, notes(), store.clone()).await;
    service.fail_next(fault);
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let held = world.backup();
    let (a, b) = ([0x0b; 16], [0x0c; 16]);
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_revoking(world, &held, a));
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            *homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        }),
    ));
    let third = service_on(world, &router, THIRD_ORIGIN, 0x6e);
    let failed = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await;
    assert!(
        matches!(failed, Err(SignerError::Homeserver(_))),
        "{failed:?}"
    );
    drop(signer);
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, backup_revoking(world, &held, b));
    let mut signer = reopened(world, store.clone(), &router, notes()).await;
    let recovered = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(third.identity_doc().unwrap().hash(), recovered.hash());
    (third, store, a, b)
}

/// The service, the backup written after the recovery and the records' tombstones all keep
/// `a` and `b`, which the declaration carried: none is held apart any more.
fn keeps_both(
    world: &World,
    (third, store, a, b): (Arc<ScriptedDispatch>, Arc<MemoryStore>, [u8; 16], [u8; 16]),
) {
    let (state, _) = stored_records(world, &store);
    let state: serde_json::Value = serde_json::from_slice(&state.unwrap()).unwrap();
    let tombstones: Vec<[u8; 16]> = serde_json::from_value(state["tombstones"].clone()).unwrap();
    assert!(tombstones.contains(&a) && tombstones.contains(&b));
    assert_eq!(state["withheld_removals"], serde_json::json!([]));
    assert!(third.kept_app_ids().contains(&a));
    assert!(third.kept_app_ids().contains(&b));
    assert!(world.backup().revoked_apps().contains(&a));
    assert!(world.backup().revoked_apps().contains(&b));
}

#[tokio::test]
async fn test_provider_loss_held_apart_removal_outlives_a_failed_read_while_enrolling() {
    // The enrollment goes unanswered. What the first backup read of the next declaration
    // shows outlives the failure of its second read: the declaration after a reopen, over a
    // backup showing another App ID instead, refuses both (Dispatch spec 12.6 step 1, 12.8;
    // wire 3.13).
    let world = World::new();
    let held = declared_again_after_a_failed_read(
        &world,
        Fault::Unreachable {
            path: "/enroll".into(),
            after: 0,
        },
    )
    .await;
    keeps_both(&world, held);
}

#[tokio::test]
async fn test_provider_loss_held_apart_removal_outlives_a_failed_read_after_a_refusal() {
    // As above, once the service refused the recovery's version for good
    // ([`SignerStatus::RecoveryRefused`]).
    let world = World::new();
    let held = declared_again_after_a_failed_read(
        &world,
        Fault::Error {
            path: "/identity".into(),
            code: pubky_dispatch_core::http::ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        },
    )
    .await;
    keeps_both(&world, held);
}

#[tokio::test]
async fn test_provider_loss_held_apart_removal_outlives_a_failed_read_in_delivery() {
    // As above, while the recovery's version is in flight to the new service, its delivery
    // unanswered, and the user declares again at another.
    let world = World::new();
    let held = declared_again_after_a_failed_read(
        &world,
        Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        },
    )
    .await;
    keeps_both(&world, held);
}

/// The fourth service a provider loss goes to.
const FOURTH_ORIGIN: &str = "https://fourth.example";

/// [`full_enrollment_declared`], the recovery then landed at a third service: its records
/// hold more removed App IDs than one enrollment refusing them can carry. That service is
/// then lost too.
async fn over_the_cap_after_a_recovery(world: &World) -> (Signer, FullEnrollment) {
    let (mut signer, full) = full_enrollment_declared(world, false).await;
    full.router.remove(NEW_ORIGIN);
    let third = service_on(world, &full.router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    recovered_without_what_the_backup_added(world, &signer, &third, &full);
    full.router.remove(THIRD_ORIGIN);
    (signer, full)
}

#[tokio::test]
async fn test_provider_loss_over_the_cap_after_a_recovery_declared_again() {
    // A provider loss declared again once that recovery landed: with the App IDs held apart
    // its enrollment can't carry them, so it lands without them, and they stay held apart
    // and revoked in the backup, which is written and reads back at that size (Dispatch spec
    // 12.6 step 1, 12.8; wire 3.13).
    let world = World::new();
    let (mut signer, full) = over_the_cap_after_a_recovery(&world).await;
    let fourth = service_on(&world, &full.router, FOURTH_ORIGIN, 0x7e);
    let recovered = signer
        .declare_provider_loss(FOURTH_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(fourth.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.backup().identity_doc().hash(), recovered.hash());
    assert!(fourth.kept_app_ids().contains(&full.records[0]));
    assert!(!fourth.kept_app_ids().contains(&full.added[0]));
    let revoked = world.backup().revoked_apps().to_vec();
    assert!(
        full.records
            .iter()
            .chain(&full.added)
            .all(|app| revoked.contains(app))
    );
    let (state, _) = stored_records(&world, &full.store);
    let state: serde_json::Value = serde_json::from_slice(&state.unwrap()).unwrap();
    let withheld: Vec<[u8; 16]> =
        serde_json::from_value(state["withheld_removals"].clone()).unwrap();
    assert_eq!(withheld, full.added);
}

#[tokio::test]
async fn test_provider_loss_over_the_cap_after_a_recovery_with_the_key() {
    // The same records, declared lost with the identity key alone (Dispatch spec 12.6, 12.8).
    let world = World::new();
    let (signer, full) = over_the_cap_after_a_recovery(&world).await;
    drop(signer);
    let fourth = service_on(&world, &full.router, FOURTH_ORIGIN, 0x7e);
    let env = || {
        let mut env = world.env_with(full.store.clone(), notes());
        env.transport = full.router.clone();
        env
    };
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), FOURTH_ORIGIN)
        .await
        .unwrap();
    let signer = Signer::declare_provider_loss_with_key(
        env(),
        world.keyring(),
        pubky_dispatch_signer::KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(fourth.identity_doc().unwrap().hash(), recovered.hash());
}

#[tokio::test]
async fn test_provider_loss_with_the_key_after_restoring_a_backup_past_the_cap() {
    // The recovery lands through the fallback, and its backup revokes the App IDs held
    // apart too. A new install restored from that backup takes them all as tombstones,
    // more than one enrollment can carry: a provider loss declared there is refused for
    // size, as over any records that don't fit by themselves, while one declared with the
    // identity key alone lands, keeping what fits, and the signer goes on (Dispatch spec
    // 12.6, 12.8; wire 3.7, 3.13).
    let world = World::new();
    let (mut signer, full) = full_enrollment_declared(&world, false).await;
    full.router.remove(NEW_ORIGIN);
    let third = service_on(&world, &full.router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap();
    recovered_without_what_the_backup_added(&world, &signer, &third, &full);
    drop(signer);
    let store = Arc::new(MemoryStore::new());
    let env = || {
        let mut env = world.env_with(store.clone(), notes());
        env.transport = full.router.clone();
        env
    };
    let mut signer = Signer::restore_new(env(), world.keyring(), confirmed())
        .await
        .unwrap();
    full.router.remove(THIRD_ORIGIN);
    let fourth = service_on(&world, &full.router, FOURTH_ORIGIN, 0x7e);
    let refused = signer
        .declare_provider_loss(FOURTH_ORIGIN, confirmed())
        .await;
    assert!(
        matches!(
            refused,
            Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
        ),
        "{refused:?}"
    );
    drop(signer);
    let shown = Signer::survey_provider_loss_with_key(env(), world.keyring(), FOURTH_ORIGIN)
        .await
        .unwrap();
    let mut signer = Signer::declare_provider_loss_with_key(
        env(),
        world.keyring(),
        pubky_dispatch_signer::KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    )
    .await
    .unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(fourth.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(signer.status(), SignerStatus::Signing);
    let kept = fourth.kept_app_ids();
    assert!(kept.contains(&full.records[0]));
    assert!(kept.len() < full.records.len() + full.added.len());
    signs_again(&world, &mut signer, &fourth).await;
}

/// The App IDs in the stored records of `store`: its tombstones and those it holds apart.
fn kept_removals(world: &World, store: &MemoryStore) -> (Vec<[u8; 16]>, Vec<[u8; 16]>) {
    let (state, _) = stored_records(world, store);
    let state: serde_json::Value = serde_json::from_slice(&state.unwrap()).unwrap();
    (
        serde_json::from_value(state["tombstones"].clone()).unwrap(),
        serde_json::from_value(state["withheld_removals"].clone()).unwrap(),
    )
}

/// Once the backup has been read `reads` times, the Homeserver holds one of the same version
/// that also revokes the removed App ID returned, which no version lists.
fn revoked_after_reads(world: &World, reads: usize) -> [u8; 16] {
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    let added = [0x0d; 16];
    let revoking = backup_revoking(world, &world.backup(), added);
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        reads,
        Box::new(move || homeserver.set(SIGNER_BACKUP_PATH, revoking)),
    ));
    added
}

/// A provider loss declared at the new service of [`lost_with_an_app_in`] whose backup
/// shows a removed App ID only once the declaration has read it: the check before the
/// recovery's backup is written is the first to see it, and the recovery, whose enrollment
/// can't refuse it any more, holds it apart. Returns the signer, the service, the store and
/// that App ID.
async fn recovered_holding_apart(
    world: &World,
) -> (Signer, Arc<ScriptedDispatch>, Arc<MemoryStore>, [u8; 16]) {
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, _) = lost_with_an_app_in(world, notes(), store.clone()).await;
    // The declaration reads the backup twice before it enrolls.
    let added = revoked_after_reads(world, 2);
    let recovered = signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert!(!service.kept_app_ids().contains(&added));
    assert_eq!(signer.status(), SignerStatus::Signing);
    (signer, service, store, added)
}

#[tokio::test]
async fn test_provider_loss_backup_revokes_what_its_own_check_held_apart() {
    // The backup of the recovery's version, sealed before the check that reads the one there,
    // is sealed again once that check holds a removed App ID apart, and the backup written
    // revokes it (Dispatch spec 12.8; wire 3.13).
    let world = World::new();
    let (signer, _, store, added) = recovered_holding_apart(&world).await;
    let backup = world.backup();
    assert_eq!(
        backup.identity_doc().hash(),
        signer.identity_doc().unwrap().unwrap().hash()
    );
    assert!(backup.revoked_apps().contains(&added));
    let (tombstones, withheld) = kept_removals(&world, &store);
    assert!(!tombstones.contains(&added));
    assert_eq!(withheld, [added]);
}

#[tokio::test]
async fn test_provider_loss_backup_sealed_again_is_retried_byte_for_byte() {
    // The backup sealed again once the check before its write holds a removed App ID apart
    // is kept before it is written: the Homeserver takes it and the answer is lost, and the
    // retry after reopening writes the same bytes (Dispatch spec 12.8; wire 2.1, 3.13).
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, router) = lost_with_an_app_in(&world, notes(), store.clone()).await;
    let added = revoked_after_reads(&world, 2);
    *world.homeserver.losing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let failed = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    assert!(
        matches!(failed, Err(SignerError::Homeserver(_))),
        "{failed:?}"
    );
    let sent = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    assert!(world.backup().revoked_apps().contains(&added));
    drop(signer);
    *world.homeserver.losing_path.lock().unwrap() = None;
    let mut signer = reopened(&world, store.clone(), &router, notes()).await;
    signer.resume().await.unwrap();
    assert_eq!(world.homeserver.file(SIGNER_BACKUP_PATH).unwrap(), sent);
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    assert_eq!(world.backup().identity_doc().hash(), recovered.hash());
    assert_eq!(kept_removals(&world, &store).1, [added]);
}

#[tokio::test]
async fn test_provider_loss_held_apart_stays_apart_once_signing_again() {
    // Once the recovery has ended, the check before an ordinary version's backup reads the
    // install's own backup, which revokes the App ID held apart: it stays apart, never also
    // a tombstone, and every backup revokes it (Dispatch spec 12.6 step 1, 12.8; wire 3.13).
    let world = World::new();
    let (mut signer, service, store, added) = recovered_holding_apart(&world).await;
    signs_again(&world, &mut signer, &service).await;
    signs_again(&world, &mut signer, &service).await;
    let (tombstones, withheld) = kept_removals(&world, &store);
    assert!(!tombstones.contains(&added));
    assert_eq!(withheld, [added]);
    assert!(world.backup().revoked_apps().contains(&added));
}

#[tokio::test]
async fn test_provider_loss_backup_retried_revokes_what_was_held_apart_meanwhile() {
    // The write of the recovery's backup fails. Before it is retried, a declaration at
    // another service reads a backup showing a removed App ID, holds it apart, and stops at
    // its next read. The retry seals the backup again, and the one written revokes it
    // (Dispatch spec 12.8; wire 3.13).
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, router) = lost_with_an_app_in(&world, notes(), store.clone()).await;
    *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
    let failed = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    assert!(
        matches!(failed, Err(SignerError::Homeserver(_))),
        "{failed:?}"
    );
    *world.homeserver.failing_path.lock().unwrap() = None;
    let added = [0x0d; 16];
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_revoking(&world, &world.backup(), added),
    );
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            *homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        }),
    ));
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    let failed = signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await;
    assert!(
        matches!(failed, Err(SignerError::Homeserver(_))),
        "{failed:?}"
    );
    assert_eq!(kept_removals(&world, &store).1, [added]);
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    let backup = world.backup();
    assert_eq!(backup.identity_doc().hash(), recovered.hash());
    assert!(backup.revoked_apps().contains(&added));
}

#[tokio::test]
async fn test_provider_loss_held_apart_after_its_backup_was_written_is_written_again() {
    // The recovery's backup is written and its delivery goes unanswered. A declaration at
    // another service reads, once, a backup showing a removed App ID, holds it apart, and
    // stops at its next read; the Homeserver then holds the recovery's backup again, which
    // doesn't revoke it. Once the delivery lands, a backup revoking it is written (Dispatch
    // spec 12.8; wire 3.13).
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, router) = lost_with_an_app_in(&world, notes(), store.clone()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let written = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let added = [0x0d; 16];
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_revoking(&world, &world.backup(), added),
    );
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            *homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        }),
    ));
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(kept_removals(&world, &store).1, [added]);
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    world.homeserver.set(SIGNER_BACKUP_PATH, written);
    assert!(!world.backup().revoked_apps().contains(&added));
    signer.resume().await.unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    let backup = world.backup();
    assert_eq!(backup.identity_doc().hash(), recovered.hash());
    assert!(backup.revoked_apps().contains(&added));
}

#[tokio::test]
async fn test_provider_loss_held_apart_once_its_backup_was_written_stays_revoked() {
    // The recovery's backup is written and its delivery goes unanswered. A declaration at
    // another service reads a backup there showing a removed App ID, holds it apart, and
    // stops at its next read; the delivery then lands. The backup that showed it stays,
    // and the next one written revokes it too (Dispatch spec 12.8; wire 3.13).
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let (mut signer, service, router) = lost_with_an_app_in(&world, notes(), store.clone()).await;
    service.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer
        .declare_provider_loss(NEW_ORIGIN, confirmed())
        .await
        .unwrap_err();
    let added = [0x0d; 16];
    world.homeserver.set(
        SIGNER_BACKUP_PATH,
        backup_revoking(&world, &world.backup(), added),
    );
    let homeserver = Arc::clone(&world.homeserver);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            *homeserver.failing_read_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.to_owned());
        }),
    ));
    service_on(&world, &router, THIRD_ORIGIN, 0x6e);
    signer
        .declare_provider_loss(THIRD_ORIGIN, confirmed())
        .await
        .unwrap_err();
    assert_eq!(kept_removals(&world, &store).1, [added]);
    *world.homeserver.failing_read_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    let recovered = signer.identity_doc().unwrap().unwrap();
    assert_eq!(service.identity_doc().unwrap().hash(), recovered.hash());
    let backup = world.backup();
    assert_eq!(backup.identity_doc().hash(), recovered.hash());
    assert!(backup.revoked_apps().contains(&added));
    signs_again(&world, &mut signer, &service).await;
    assert!(world.backup().revoked_apps().contains(&added));
}

#[tokio::test]
async fn test_provider_loss_publication_revokes_what_the_copy_it_writes_over_removes() {
    // The new service took the recovery's version, whose publication failed. An older signed
    // copy on the Homeserver then removes the app the version lists. The publication keeps
    // that removal, and the app's revocation goes to the new service before the version is
    // published (Dispatch spec 12.6 step 1, 12.8).
    let world = World::new();
    let (mut signer, service, router) = lost_with_an_app(&world, notes()).await;
    let lost = signer.identity_doc().unwrap().unwrap();
    let id = lost.body().apps[0].app_id;
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    let _ = signer.declare_provider_loss(NEW_ORIGIN, confirmed()).await;
    *world.homeserver.failing_path.lock().unwrap() = None;
    assert!(service.identity_doc().unwrap().listed_cert(&id).is_some());
    older_removal_on_the_homeserver(&world, &lost, id);
    let seen = log_at_publication(&world, &router);
    let _ = signer.resume().await;
    let sent = seen
        .lock()
        .unwrap()
        .clone()
        .expect("a version was published");
    assert!(revoked_at_the_new_service(&sent), "{sent:?}");
}
