//! Renewals and reductions against the scripted Dispatch (Dispatch spec 3.2; Dispatch wire 3.5,
//! 3.8): the stored certificate and key bundles, the renewing version, a reduction's closing
//! at the Dispatch's time, a rotation's bundles for the current apps only, the epoch a given-up
//! rotation sent completed before the next, the closing owed after a crash or without a service
//! time, a cooperative renewal closed once the app's record carries the new certificate, and
//! the renewal of every certificate past half its lifetime. The clock moves between steps, so
//! every cutoff is checked against the Dispatch's time.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use pubky_dispatch_client::clock::Clock;

use common::*;
use pubky_dispatch_client::store::{Fault, FaultStore, MemoryStore, StateStore, WriteBatch};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault as DispatchFault};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, CLOCK_TOLERANCE_MS, IDENTITY_PATH, IdentityDoc,
    KeyBundleContents, Limits, SIGNER_BACKUP_PATH, SignerBackup, SignerRecords,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    Alert, CertChange, Protocol, Protocols, RecordsDiscarded, Refusal, RenewalSkip, ScopeDef,
    Signer, SignerEnv, SignerError, SignerStatus, UserConfirmed,
};

const DAY_MS: u64 = 86_400_000;

fn scopes(list: &[&str]) -> Option<Vec<String>> {
    Some(list.iter().map(|s| (*s).to_owned()).collect())
}

fn reduce(list: &[&str]) -> CertChange {
    CertChange {
        scopes: scopes(list),
        expires_at: None,
    }
}

/// The open and closed renewals of `app` in `doc`.
fn renewals(doc: &IdentityDoc, app: &[u8; 16]) -> Vec<Option<u64>> {
    doc.body()
        .renewed
        .iter()
        .filter(|r| &r.app_id == app)
        .map(|r| r.until)
        .collect()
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

/// Whether `app` holds the key of `scope` at `epoch`, and it is the identity's: from the
/// keys its approval gave it, or from `parts`, its bundle parts at the Dispatch. An incremental
/// part starts after the epochs the app holds (`keys_through`), so it may replace a part
/// whose keys the app has from its approval (Dispatch wire 3.5 "Incremental bundles").
fn app_holds(
    world: &World,
    app: &App,
    parts: &[KeyBundleContents],
    epoch: u64,
    scope: &str,
) -> bool {
    let approved = world
        .approval_keys
        .lock()
        .unwrap()
        .get(&app.keys.app_id_bytes())
        .and_then(|keys| keys.get(epoch, scope))
        == Some(world.key.scope_key(epoch, scope));
    approved || holds(world, parts, epoch, scope)
}

/// Whether `parts` give the key of `scope` at `epoch`, and it is the identity's.
fn holds(world: &World, parts: &[KeyBundleContents], epoch: u64, scope: &str) -> bool {
    parts
        .iter()
        .any(|p| p.keys.get(epoch, scope) == Some(world.key.scope_key(epoch, scope)))
}

fn two_apps(scopes_a: &[&str], scopes_b: &[&str]) -> (App, App) {
    (
        App::with_keys(
            AppKeys::from_secrets([3; 32], [4; 32]),
            scopes_a,
            None,
            [9; 32],
        ),
        App::with_keys(
            AppKeys::from_secrets([5; 32], [6; 32]),
            scopes_b,
            None,
            [10; 32],
        ),
    )
}

#[tokio::test]
async fn test_renewal_extending_the_expiry_stores_the_cert_and_bundle_and_stays_open() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let approved = world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let old = approved.listed_cert(&id).unwrap();
    world.clock.advance_ms(DAY_MS);
    let later = START_MS + 400 * DAY_MS;
    let doc = signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(later),
            },
        )
        .await
        .unwrap();
    // The renewing version lists the new certificate and keeps the earlier one open:
    // extending the expiry isn't a reduction.
    let new = doc.listed_cert(&id).unwrap();
    assert_ne!(new, old);
    assert_eq!(doc.body().renewed[0].cert, old);
    assert_eq!(renewals(&doc, &id), [None]);
    assert_eq!(doc.data_epoch(), 1);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        doc.signed()
    );
    // The Dispatch holds the renewed certificate and a full bundle made for it.
    assert_eq!(world.dispatch.app(&id).renewed.unwrap().hash(), new);
    let parts = opened(&world, &app);
    assert!(parts.iter().all(|p| p.cert == new));
    assert!(holds(&world, &parts, 1, "notes"));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_cooperative_closes_at_the_time_the_dispatch_took_the_new_record() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    let doc = signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * DAY_MS),
            },
        )
        .await
        .unwrap();
    // Before the app delivers its record, nothing closes.
    assert!(signer.complete_renewals().await.unwrap().is_empty());
    // An hour later the app delivers its record carrying the new certificate (Dispatch wire 3.8
    // step 3), and the close is that time plus the tolerance, whatever the clock says later.
    world.clock.advance_ms(3_600_000);
    let record_at = START_MS + DAY_MS + 3_600_000;
    let new = world.dispatch.app(&id).renewed.unwrap();
    let record =
        AppRecord::sign(&app.keys, AppRecordBody::new(&new, Vec::new(), record_at)).unwrap();
    world
        .dispatch
        .app_op(
            &app.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    world.clock.advance_ms(DAY_MS);
    assert_eq!(signer.complete_renewals().await.unwrap(), [id]);
    let closed = signer.identity_doc().unwrap().unwrap();
    assert_eq!(closed.version(), doc.version() + 1);
    assert_eq!(
        renewals(&closed, &id),
        [Some(record_at + CLOCK_TOLERANCE_MS)]
    );
}

#[tokio::test]
async fn test_renewal_a_reduction_closes_at_the_renewing_deliverys_time() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    let delivered = START_MS + DAY_MS;
    // Removing `notes_tags`, a scope without keys, is a reduction that rotates nothing.
    let renewing = signer.renew(id, reduce(&["notes"])).await.unwrap();
    assert_eq!(renewing.data_epoch(), 1);
    let closed = signer.identity_doc().unwrap().unwrap();
    assert_eq!(closed.version(), renewing.version() + 1);
    assert_eq!(
        renewals(&closed, &id),
        [Some(delivered + CLOCK_TOLERANCE_MS)]
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        closed.signed()
    );
    assert_eq!(world.published().unwrap().signed(), closed.signed());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_a_failing_publication_doesnt_hold_back_a_reductions_closing() {
    // The Homeserver refuses `identity.json` writes: the closing still reaches the Dispatch,
    // which cuts the earlier certificate off; only publication waits (Dispatch wire 3.8).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    let error = signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    let held = world.dispatch.identity_doc().unwrap();
    assert_eq!(
        renewals(&held, &id),
        [Some(START_MS + DAY_MS + CLOCK_TOLERANCE_MS)]
    );
    // Once the Homeserver takes writes again, the closing version is published.
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert_eq!(world.published().unwrap().signed(), held.signed());
}

#[tokio::test]
async fn test_renewal_a_failing_publication_doesnt_hold_back_a_cooperative_closing() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * DAY_MS),
    };
    signer.renew(id, change).await.unwrap_err();
    world.clock.advance_ms(3_600_000);
    let new = world.dispatch.app(&id).renewed.unwrap();
    let record_at = START_MS + 3_600_000;
    let record =
        AppRecord::sign(&app.keys, AppRecordBody::new(&new, Vec::new(), record_at)).unwrap();
    world
        .dispatch
        .app_op(
            &app.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    // The renewing version still isn't published, yet the closing goes to the Dispatch.
    let error = signer.run_due().await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    assert_eq!(
        renewals(&world.dispatch.identity_doc().unwrap(), &id),
        [Some(record_at + CLOCK_TOLERANCE_MS)]
    );
}

#[tokio::test]
async fn test_renewal_removing_a_keyed_scope_rotates_and_only_keepers_get_its_new_key() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (reduced, keeper) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &reduced).await;
    world.approve(&mut signer, &keeper).await;
    let id = reduced.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    let renewing = signer.renew(id, reduce(&["notes_sync"])).await.unwrap();
    // The renewing version raises the data epoch (Dispatch wire 3.8 "A removed scope's keys
    // rotate"), and the reduction closes at once.
    assert_eq!(renewing.data_epoch(), 2);
    let closed = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        renewals(&closed, &id),
        [Some(START_MS + DAY_MS + CLOCK_TOLERANCE_MS)]
    );
    // The reduced app's full bundle runs through epoch 2 with the scope it keeps, and holds
    // no key of the removed one, at any epoch.
    let parts = opened(&world, &reduced);
    assert!(holds(&world, &parts, 1, "notes_sync") && holds(&world, &parts, 2, "notes_sync"));
    assert!(parts.iter().all(|p| p.keys.max_epoch("notes").is_none()));
    // The app that keeps `notes` gets its key for epoch 2.
    let kept = opened(&world, &keeper);
    assert!(holds(&world, &kept, 2, "notes"));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_a_given_up_rotation_is_completed_before_the_next() {
    // A rotation stores the other app's bundle for epoch 2, then its delivery is refused, so
    // epoch 2's keys went out with no version raising it. The next rotation first completes
    // epoch 2 for every app holding its scopes, the given-up one included, then rotates to 3
    // (Dispatch spec 3.2, 3.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let a_id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .renew(a_id, reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    let before = signer.identity_doc().unwrap().unwrap();
    let listed = before.listed_cert(&a_id).unwrap();
    assert_eq!(before.data_epoch(), 1);
    assert!(holds(&world, &opened(&world, &b), 2, "notes"));
    // The given-up renewal's full bundle, made for a certificate never listed, replaced `a`'s.
    assert!(opened(&world, &a).iter().all(|p| p.cert != listed));

    let renewing = signer
        .renew(b.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    assert_eq!(renewing.data_epoch(), 3);
    // The version before it raised `data_epoch` to 2 and changed nothing else.
    let completed = world
        .sent_docs()
        .into_iter()
        .find(|d| d.version() + 1 == renewing.version())
        .unwrap();
    assert_eq!(completed.data_epoch(), 2);
    assert_eq!(completed.body().apps, before.body().apps);
    assert_eq!(completed.body().renewed, before.body().renewed);
    // `a` holds `notes` through epoch 3 again, in parts made for its listed certificate.
    let parts = opened(&world, &a);
    assert!(parts.iter().all(|p| p.cert == listed));
    assert!((1..=3).all(|epoch| app_holds(&world, &a, &parts, epoch, "notes")));
}

#[tokio::test]
async fn test_renewal_full_bundle_request_replaces_a_part_for_another_certificate() {
    // A given-up renewal stored `a`'s full bundle for a certificate never listed. A range only
    // such a part covers counts as missing: asked for its full bundle, `a` gets parts for every
    // epoch, each made for its listed certificate (Dispatch wire 3.5 "Full bundles on request").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let a_id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .renew(a_id, reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    let newest = signer.identity_doc().unwrap().unwrap();
    let listed = newest.listed_cert(&a_id).unwrap();
    assert!(opened(&world, &a).iter().all(|p| p.cert != listed));

    world.dispatch.request_full_bundle(a_id);
    assert_eq!(signer.serve_full_bundles().await.unwrap(), [a_id]);
    let fresh: Vec<_> = opened(&world, &a)
        .into_iter()
        .filter(|p| p.cert == listed)
        .collect();
    for epoch in 1..=newest.data_epoch() {
        assert!(holds(&world, &fresh, epoch, "notes"), "epoch {epoch}");
    }
    assert!(
        opened(&world, &a).iter().all(|p| p.cert == listed),
        "the part for the other certificate is replaced"
    );
    assert!(world.dispatch.app(&a_id).full_requested.is_none());
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_renewal_a_given_up_epoch_reaches_its_app_after_a_renewal_in_between() {
    // A rotation is given up after its batches, leaving `a`'s parts made for a certificate
    // never listed. A renewal that doesn't rotate comes in between, and the Dispatch shows
    // `keys_through(a) = 2`, counting parts `a` skipped. The part record stays, so the next
    // rotation's completion still gives `a` a full bundle for its listed certificate
    // (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let (a_id, b_id) = (a.keys.app_id_bytes(), b.keys.app_id_bytes());
    let listed = signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .listed_cert(&a_id)
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer
        .renew(a_id, reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    signer
        .renew(
            b_id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * DAY_MS),
            },
        )
        .await
        .unwrap();
    signer.renew(b_id, reduce(&["notes_sync"])).await.unwrap();
    let parts = opened(&world, &a);
    assert!(parts.iter().all(|p| p.cert == listed));
    assert!((1..=3).all(|epoch| app_holds(&world, &a, &parts, epoch, "notes")));
}

#[tokio::test]
async fn test_renewal_brings_back_an_app_whose_certificate_expired() {
    // The app's certificate expired, so the Dispatch refuses its requests. The renewal's
    // batch is taken all the same; the app is refused until the renewing version is
    // delivered, then it works again (Dispatch wire 3.8 "An expired certificate").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(366 * DAY_MS);
    // An app request: its record, carrying the certificate the Dispatch checks it against.
    let app_put = |cert: &pubky_dispatch_core::records::AppCert, at: u64| OpKind::AppPut {
        record: AppRecord::sign(&app.keys, AppRecordBody::new(cert, Vec::new(), at))
            .unwrap()
            .signed()
            .clone(),
    };
    let now = START_MS + 366 * DAY_MS;
    let old = world.dispatch.app(&id).cert.unwrap();
    let error = world
        .dispatch
        .app_op(&app.keys, app_put(&old, now))
        .unwrap_err();
    assert!(format!("{error:?}").contains("cert_expired"), "{error:?}");
    // Step 1 alone: the certificate and the bundle are stored, the delivery doesn't arrive.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.renew(id, CertChange::default()).await.unwrap_err();
    let new = world.dispatch.app(&id).renewed.unwrap();
    assert!(opened(&world, &app).iter().any(|p| p.cert == new.hash()));
    let error = world
        .dispatch
        .app_op(&app.keys, app_put(&new, now))
        .unwrap_err();
    assert!(format!("{error:?}").contains("cert_expired"), "{error:?}");
    // Delivered, the renewed certificate is the one checked: the app works again.
    signer.resume().await.unwrap();
    world
        .dispatch
        .app_op(&app.keys, app_put(&new, now))
        .unwrap();
    assert!(holds(&world, &opened(&world, &app), 1, "notes"));
}

#[tokio::test]
async fn test_renewal_a_refused_batch_keeps_the_parts_stored_before_it() {
    // A rotation in two batches: the first stores `a`'s full bundle for its new certificate,
    // and the second is refused. The signer records what the first stored, so the next
    // rotation gives `a` a full bundle for its listed certificate (Dispatch wire 3.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    // Six more apps holding `notes`: nine operations, two batches.
    for n in 0..6u8 {
        let more = App::with_keys(
            AppKeys::from_secrets([20 + 2 * n; 32], [21 + 2 * n; 32]),
            &["notes"],
            None,
            [40 + n; 32],
        );
        world.approve(&mut signer, &more).await;
    }
    let a_id = a.keys.app_id_bytes();
    let listed = signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .listed_cert(&a_id)
        .unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 1,
    });
    signer
        .renew(a_id, reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    assert_eq!(signer.identity_doc().unwrap().unwrap().data_epoch(), 1);
    assert!(opened(&world, &a).iter().all(|p| p.cert != listed));

    signer
        .renew(b.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    let parts = opened(&world, &a);
    assert!(parts.iter().all(|p| p.cert == listed));
    assert!((1..=3).all(|epoch| app_holds(&world, &a, &parts, epoch, "notes")));
}

#[tokio::test]
async fn test_renewal_of_an_app_that_hasnt_joined_is_refused_up_front() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    signer.approve(review).await.unwrap();
    let error = signer
        .renew(app.keys.app_id_bytes(), CertChange::default())
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::Refused(Refusal::NotJoined));
    // Nothing is left in progress.
    signer.set_record_max_age(Some(86_400)).await.unwrap();
}

#[tokio::test]
async fn test_renewal_a_refused_batch_ends_the_renewal() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    for code in [ErrorCode::Conflict, ErrorCode::NotFound] {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/ops".into(),
            code,
            current: serde_json::Value::Null,
        });
        let error = signer
            .renew(app.keys.app_id_bytes(), CertChange::default())
            .await
            .unwrap_err();
        assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
        // The signer isn't stuck with the renewal in progress.
        signer.set_record_max_age(Some(86_400)).await.unwrap();
    }
}

#[tokio::test]
async fn test_renewal_sends_no_batch_once_another_install_signs() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let before = world.dispatch.bundle_parts_of(&b.keys.app_id_bytes()).len();
    let newest = signer.identity_doc().unwrap().unwrap();
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&newest, [7; 16]))
        .unwrap();
    let error = signer
        .renew(a.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    assert!(world.dispatch.app(&a.keys.app_id_bytes()).renewed.is_none());
    assert_eq!(
        world.dispatch.bundle_parts_of(&b.keys.app_id_bytes()).len(),
        before
    );
}

#[tokio::test]
async fn test_renewal_a_resumed_batch_waits_for_the_signer_check() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id, CertChange::default()).await.unwrap_err();
    // Meanwhile another install takes over; the resumed batch isn't sent.
    let newest = signer.identity_doc().unwrap().unwrap();
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&newest, [7; 16]))
        .unwrap();
    let error = signer.resume().await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    assert!(world.dispatch.app(&id).renewed.is_none());
}

#[tokio::test]
async fn test_renewal_a_resumed_batch_waits_for_the_backup_check() {
    // The Dispatch still holds this install's version, but another install's backup on the
    // Homeserver took over: the resumed batch isn't sent (Dispatch wire 3.13).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id, CertChange::default()).await.unwrap_err();
    let newest = signer.identity_doc().unwrap().unwrap();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        world.other_install_version(&newest, [7; 16]),
        world.backup().account_created(),
        &[],
        &[world.dispatch.app(&id).cert.unwrap()],
        Limits::default(),
        &[],
        Some(newest.hash()),
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    let error = signer.resume().await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    assert!(world.dispatch.app(&id).renewed.is_none());
}

#[tokio::test]
async fn test_renewal_a_rotation_skips_an_app_whose_certificate_expired() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    signer
        .renew(
            b.keys.app_id_bytes(),
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 3_600_000),
            },
        )
        .await
        .unwrap();
    world.clock.advance_ms(2 * 3_600_000);
    let renewing = signer
        .renew(a.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    assert_eq!(renewing.data_epoch(), 2);
    assert!(!holds(&world, &opened(&world, &b), 2, "notes"));
}

#[tokio::test]
async fn test_renewal_a_rotation_skips_apps_the_dispatch_doesnt_serve_and_catches_them_up() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, late) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    // `late` is approved but hasn't joined: the rotation doesn't send it a part, so its
    // `403 not_current` can't block the reduction.
    let review = signer.review(&late.request, &late.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let renewing = signer
        .renew(a.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    assert_eq!(renewing.data_epoch(), 2);
    assert!(
        world
            .dispatch
            .bundle_parts_of(&late.keys.app_id_bytes())
            .is_empty()
    );
    // It joins, and the next rotation's bundle starts after what it holds: epochs 2 and 3.
    world.join(&late, &approved);
    let other = App::with_keys(
        AppKeys::from_secrets([7; 32], [8; 32]),
        &["notes", "notes_sync"],
        None,
        [11; 32],
    );
    world.approve(&mut signer, &other).await;
    signer
        .renew(other.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    let parts = opened(&world, &late);
    assert!(holds(&world, &parts, 2, "notes") && holds(&world, &parts, 3, "notes"));
}

/// A second protocol, `chat`, with one keyed scope.
struct Chat;

impl Protocol for Chat {
    fn name(&self) -> &str {
        "chat"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![ScopeDef::keyed("chat")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        Vec::new()
    }
}

/// A signer for `world` on `store` whose protocols own `notes` and `chat`, enrolled.
async fn notes_and_chat(world: &World, store: Arc<MemoryStore>) -> Signer {
    let both = Protocols::new(vec![Arc::new(Notes), Arc::new(Chat)]).unwrap();
    let mut signer = Signer::create(
        world.env_with(store, both),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    signer
}

#[tokio::test]
async fn test_renewal_a_rotation_skips_an_app_with_a_scope_no_protocol_owns_and_catches_it_up() {
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = notes_and_chat(&world, store.clone()).await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["chat"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    drop(signer);
    // Reopened with `notes` only: the rotation can't judge `b`'s `chat` keys, so `b` gets no
    // part, with an alert naming it and the scope (design note, decision 2).
    let notes_only = Protocols::new(vec![Arc::new(Notes)]).unwrap();
    let mut signer = Signer::open(world.env_with(store.clone(), notes_only), world.keyring())
        .await
        .unwrap();
    let renewing = signer
        .renew(a.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    assert_eq!(renewing.data_epoch(), 2);
    assert!(signer.alerts().contains(&Alert::RotationSkipped {
        app_id: b.keys.app_id_bytes(),
        scopes: vec!["chat".into()],
    }));
    assert!(!holds(&world, &opened(&world, &b), 2, "chat"));
    drop(signer);
    // With `chat` owned again, the next rotation's bundle for `b` starts after what it
    // holds: epochs 2 and 3.
    let both = Protocols::new(vec![Arc::new(Notes), Arc::new(Chat)]).unwrap();
    let mut signer = Signer::open(world.env_with(store, both), world.keyring())
        .await
        .unwrap();
    let other = App::with_keys(
        AppKeys::from_secrets([7; 32], [8; 32]),
        &["notes", "notes_sync"],
        None,
        [11; 32],
    );
    world.approve(&mut signer, &other).await;
    signer
        .renew(other.keys.app_id_bytes(), reduce(&["notes_sync"]))
        .await
        .unwrap();
    let parts = opened(&world, &b);
    assert!(holds(&world, &parts, 2, "chat") && holds(&world, &parts, 3, "chat"));
}

#[tokio::test]
async fn test_renewal_removing_a_scope_no_protocol_owns_rotates() {
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = notes_and_chat(&world, store.clone()).await;
    let (mixed, chatter) = two_apps(&["notes", "chat"], &["chat"]);
    world.approve(&mut signer, &mixed).await;
    world.approve(&mut signer, &chatter).await;
    drop(signer);
    // Reopened with `chat` only, `notes` has no owner: removing it rotates, as its keys can't
    // be judged, and keeping it is refused (design note, decision 2).
    let chat_only = Protocols::new(vec![Arc::new(Chat)]).unwrap();
    let mut signer = Signer::open(world.env_with(store, chat_only), world.keyring())
        .await
        .unwrap();
    let id = mixed.keys.app_id_bytes();
    let error = signer.renew(id, CertChange::default()).await.unwrap_err();
    assert_eq!(
        error,
        SignerError::Refused(Refusal::UnknownScopes {
            scopes: vec!["notes".into()]
        })
    );
    let renewing = signer.renew(id, reduce(&["chat"])).await.unwrap();
    assert_eq!(renewing.data_epoch(), 2);
    let parts = opened(&world, &mixed);
    assert!(holds(&world, &parts, 2, "chat"));
    assert!(parts.iter().all(|p| p.keys.max_epoch("notes").is_none()));
    assert!(holds(&world, &opened(&world, &chatter), 2, "chat"));
}

/// Advance the account's committed time with the app's ordinary renewed record.
fn write_after_renewal(world: &World, app: &App) -> u64 {
    world.clock.advance_ms(3_600_000);
    let record_at = world.clock.now_ms();
    let cert = world
        .dispatch
        .app(&app.keys.app_id_bytes())
        .renewed
        .unwrap();
    let record =
        AppRecord::sign(&app.keys, AppRecordBody::new(&cert, Vec::new(), record_at)).unwrap();
    world
        .dispatch
        .app_op(
            &app.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    record_at
}

#[tokio::test]
async fn test_renewal_a_lost_renewing_answer_closes_at_the_dispatchs_time_for_it() {
    // The Dispatch takes the renewing version and its answer is lost. A day later the signer
    // delivers it again: the retry's proof carries the first day's time, which is the cutoff
    // (Dispatch wire 3.8, 7.4.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let read_at = write_after_renewal(&world, &app);
    assert!(read_at > START_MS + DAY_MS);
    assert_eq!(
        world
            .signer_client(Some(START_MS))
            .apps()
            .await
            .unwrap()
            .server_time,
        read_at
    );
    signer.resume().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        renewals(&doc, &id),
        [Some(START_MS + DAY_MS + CLOCK_TOLERANCE_MS)]
    );
}

#[tokio::test]
async fn test_renewal_proofless_retry_closes_at_the_verified_account_read_after_reopen() {
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    let prior = world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let old = prior.listed_cert(&id).unwrap();
    world.clock.advance_ms(DAY_MS);
    let renewing_at = world.clock.now_ms();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    assert_eq!(renewals(&renewing, &id), [None]);
    world.dispatch.forget_delivery_proof();

    let record_at = write_after_renewal(&world, &app);
    let answer = world.signer_client(Some(START_MS)).apps().await.unwrap();
    assert_eq!(answer.identity.as_ref(), Some(renewing.signed()));
    assert_eq!(answer.server_time, record_at);
    let device = Arc::new(pubky_dispatch_client::clock::TestClock::new(
        record_at + 60_000,
    ));
    assert!(renewing_at < record_at && record_at < device.now_ms());

    // Lose the first account read. Both exact delivery retries (the pending send
    // and its one proof retry) finish; a later run retries only the read.
    let before = world.sent_docs().len();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer.resume().await.unwrap_err();
    let retried = world.sent_docs();
    assert_eq!(retried.len(), before + 2);
    assert!(
        retried[before..]
            .iter()
            .all(|doc| doc.signed() == renewing.signed())
    );
    let alert = Alert::ReductionNotClosed { apps: vec![id] };
    assert!(signer.alerts().contains(&alert));
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        renewing.signed()
    );
    world.dispatch.fail_next(DispatchFault::Head {
        path: "/apps".into(),
        at: None,
        forked: false,
    });
    assert!(matches!(
        signer.resume().await.unwrap_err(),
        SignerError::InvalidData(_)
    ));
    assert_eq!(world.sent_docs().len(), retried.len());
    assert!(signer.alerts().contains(&alert));
    drop(signer);

    let mut env = world.env(memory.clone());
    env.clock = device;
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.resume().await.unwrap_err();
    let closing = world.dispatch.identity_doc().unwrap();
    let until = record_at + CLOCK_TOLERANCE_MS;
    assert_eq!(closing.version(), renewing.version() + 1);
    assert_eq!(renewals(&closing, &id), [Some(until)]);
    let sent = world.sent_docs();
    assert_eq!(sent.len(), retried.len() + 1);
    assert_eq!(sent.last().unwrap().signed(), closing.signed());
    drop(signer);

    let mut signer = Signer::open(world.env(memory), world.keyring())
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        closing.signed()
    );
    assert_eq!(world.published().unwrap().signed(), closing.signed());
    assert_eq!(world.sent_docs().last().unwrap().signed(), closing.signed());
    assert!(!signer.alerts().contains(&alert));
    assert!(closing.counts_at(&id, &old, record_at - 1));
    assert!(!closing.counts_at(&id, &old, record_at));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_an_owed_closing_isnt_signed_while_the_records_are_behind() {
    // A reduction's closing is owed with no flow in progress, as after a refused closing
    // delivery. Then the Dispatch shows a newer version of this install's own: the records are
    // behind, and the owed closing isn't signed either (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, memory) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    assert_eq!(renewals(&renewing, &id), [None]);
    let mut body = renewing.body().clone();
    body.version = 9;
    world
        .dispatch
        .deliver_identity(&IdentityDoc::sign(&world.key, body).unwrap())
        .unwrap();
    let behind = SignerError::Refused(Refusal::RecordsBehind { version: 9 });
    assert_eq!(
        signer.set_record_max_age(Some(60)).await.unwrap_err(),
        behind
    );
    let sent = world.sent_docs().len();
    let backup = world.backup().identity_doc().signed().clone();
    assert_eq!(signer.resume().await.unwrap_err(), behind);
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(world.backup().identity_doc().signed(), &backup);
    // No closing version was signed, nor left as a flow to deliver.
    let ns = format!(
        "signer/{}",
        pubky_dispatch_core::enc::zbase32_encode(&world.key.public())
    );
    assert!(memory.get(&ns, b"flow").unwrap().is_none());
    let state: serde_json::Value =
        serde_json::from_slice(&memory.get(&ns, b"state").unwrap().unwrap()).unwrap();
    assert_eq!(state["signed_through"], 9);
}

#[tokio::test]
async fn test_renewal_an_owed_closing_waits_for_a_held_alarm_to_be_cleared() {
    // A reduction's closing is owed with no flow in progress, as after a refused closing
    // delivery. The Homeserver then shows another body at the renewing version: an alarm.
    // While it is held nothing is signed, the closing included, and the user is told the
    // reduction stays open. Once the alarm is cleared, the closing goes out and is published
    // over the other body.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    let mut body = renewing.body().clone();
    body.record_max_age = Some(7);
    let other = IdentityDoc::sign(&world.key, body).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
    let SignerError::Alarm(alarm) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    // Held: nothing new is signed or sent, however often it resumes.
    let sent = world.sent_docs().len();
    for _ in 0..2 {
        assert_eq!(
            signer.resume().await.unwrap_err(),
            SignerError::Alarm(alarm.clone())
        );
    }
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(
        renewals(&world.dispatch.identity_doc().unwrap(), &id),
        [None]
    );
    assert_eq!(world.published().unwrap().signed(), other.signed());
    assert_eq!(signer.status(), pubky_dispatch_signer::SignerStatus::Alarm);
    let open = Alert::ReductionNotClosed { apps: vec![id] };
    assert!(signer.alerts().contains(&open));
    // Cleared: the Dispatch is confirmed, the closing is delivered, and it is published.
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    let closed = world.dispatch.identity_doc().unwrap();
    assert!(renewals(&closed, &id)[0].is_some());
    assert_eq!(world.published().unwrap().signed(), closed.signed());
    assert!(!signer.alerts().contains(&open));
    assert_eq!(
        signer.status(),
        pubky_dispatch_signer::SignerStatus::Signing
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_an_owed_closing_isnt_signed_through_a_rollback_alarm() {
    // A closing is owed with no flow, and the Dispatch then goes back a version: an alarm.
    // However often it resumes, no closing is signed while the alarm is held.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let before = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.resume().await.unwrap_err();
    world.dispatch.deliver_identity(&before).unwrap();
    let SignerError::Alarm(_) = signer.set_record_max_age(Some(60)).await.unwrap_err() else {
        panic!("no alarm")
    };
    let sent = world.sent_docs().len();
    for _ in 0..3 {
        signer.resume().await.unwrap_err();
    }
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(signer.status(), pubky_dispatch_signer::SignerStatus::Alarm);
}

#[tokio::test]
async fn test_renewal_refuses_an_app_that_isnt_listed() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let error = signer
        .renew([1; 16], CertChange::default())
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::Refused(Refusal::NotListed));
}

#[tokio::test]
async fn test_renewal_refuses_a_new_scope_no_protocol_owns() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let error = signer
        .renew(app.keys.app_id_bytes(), reduce(&["photos"]))
        .await
        .unwrap_err();
    assert!(
        matches!(error, SignerError::Refused(Refusal::UnknownScopes { .. })),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_renewal_a_reductions_closing_survives_a_crash_at_every_commit() {
    // Under each fault the renewal is asked once, the clock moves on, and the store is
    // reopened as a restarted process finds it: whatever it held, the reduction ends closed
    // at the Dispatch's time for the renewing delivery, and no version goes out with two bodies
    // (Dispatch wire 3.8 "A closing delivery owed").
    for n in 1..=12 {
        for fault in [Fault::StopBefore(n), Fault::StopAfter(n)] {
            let world = World::new();
            let memory = Arc::new(MemoryStore::new());
            let mut signer =
                Signer::create(world.env(memory.clone()), world.keyring(), DISPATCH_ORIGIN)
                    .await
                    .unwrap();
            signer.resume().await.unwrap();
            let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
            world.approve(&mut signer, &app).await;
            let id = app.keys.app_id_bytes();
            world.clock.advance_ms(DAY_MS);
            let faulty: Arc<dyn StateStore> = Arc::new(FaultStore::new(memory.clone(), fault));
            drop(signer);
            let mut signer = Signer::open(world.env(faulty), world.keyring())
                .await
                .unwrap();
            let _ = signer.renew(id, reduce(&["notes"])).await;
            // Whether the Dispatch took the renewing version before the crash, a day in.
            let took = world
                .dispatch
                .identity_doc()
                .is_some_and(|d| !renewals(&d, &id).is_empty());
            world.clock.advance_ms(DAY_MS);
            drop(signer);
            let mut restarted = Signer::open(world.env(memory), world.keyring())
                .await
                .unwrap();
            restarted
                .run_due()
                .await
                .unwrap_or_else(|e| panic!("{fault:?}: {e:?}"));
            let doc = restarted.identity_doc().unwrap().unwrap();
            let state = renewals(&doc, &id);
            // The renewal closed at the Dispatch's time for its renewing delivery: a day in when
            // the Dispatch took it before the crash, else two days in, when the restart
            // delivered it, unless the crash came before the renewal was kept.
            let day = |days: u64| Some(START_MS + days * DAY_MS + CLOCK_TOLERANCE_MS);
            if took {
                assert_eq!(state, [day(1)], "{fault:?}");
            } else {
                assert!(
                    state.is_empty() || state == [day(2)],
                    "{fault:?}: {state:?}"
                );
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
async fn test_renewal_an_added_scope_survives_the_next_rotation_unfetched() {
    // A renewal adds `notes_sync` to `a`, storing a full bundle with its earlier keys, which
    // `a` hasn't fetched when the next rotation comes: `keys_through(a)` doesn't vouch for
    // them. The rotation's part starts after the parts stored for `a`'s listed certificate,
    // so it replaces none of them, and `a` still gets every epoch of `notes_sync` (Dispatch
    // wire 3.5 "Incremental bundles").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = |n: u8| {
        App::with_keys(
            AppKeys::from_secrets([n; 32], [n + 1; 32]),
            &["notes"],
            None,
            [n + 2; 32],
        )
    };
    let (a, b, c) = (app(3), app(13), app(23));
    for each in [&a, &b, &c] {
        world.approve(&mut signer, each).await;
    }
    let a_id = a.keys.app_id_bytes();
    let confirmed = pubky_dispatch_signer::UserConfirmed::shown_and_confirmed;
    signer
        .revoke(b.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let widening = CertChange {
        scopes: scopes(&["notes", "notes_sync"]),
        expires_at: None,
    };
    signer.renew(a_id, widening).await.unwrap();
    signer
        .revoke(c.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.data_epoch(), 3);
    let parts = opened(&world, &a);
    let mut ranges: Vec<(u64, u64)> = parts
        .iter()
        .map(|p| (p.first_epoch, p.last_epoch))
        .collect();
    ranges.sort_unstable();
    assert_eq!(ranges, [(1, 2), (3, 3)]);
    for scope in ["notes", "notes_sync"] {
        assert!(
            (1..=3).all(|epoch| app_holds(&world, &a, &parts, epoch, scope)),
            "{scope}"
        );
    }
}

#[tokio::test]
async fn test_renewal_a_part_the_dispatch_no_longer_holds_is_sent_again() {
    // The signer stored `a`'s part for epoch 2, which a faulty Dispatch then lost. At the next
    // rotation that part doesn't count as stored, since `bundle_ranges` no longer shows it:
    // `a`'s part starts after `keys_through`, and `a` gets epoch 2 again.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = |n: u8| {
        App::with_keys(
            AppKeys::from_secrets([n; 32], [n + 1; 32]),
            &["notes"],
            None,
            [n + 2; 32],
        )
    };
    let (a, b, c) = (app(3), app(13), app(23));
    for each in [&a, &b, &c] {
        world.approve(&mut signer, each).await;
    }
    let a_id = a.keys.app_id_bytes();
    let confirmed = pubky_dispatch_signer::UserConfirmed::shown_and_confirmed;
    signer
        .revoke(b.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    assert!(holds(&world, &opened(&world, &a), 2, "notes"));
    world.dispatch.forget_bundle_parts(&a_id);
    signer
        .revoke(c.keys.app_id_bytes(), None, confirmed())
        .await
        .unwrap();
    let parts = opened(&world, &a);
    assert!((1..=3).all(|epoch| app_holds(&world, &a, &parts, epoch, "notes")));
}

/// The certificate `doc` lists for `app`, among those the signer holds.
fn listed_cert(signer: &Signer, doc: &IdentityDoc, app: &[u8; 16]) -> AppCert {
    let hash = doc.listed_cert(app).unwrap();
    signer
        .certificates()
        .unwrap()
        .into_iter()
        .find(|c| c.hash() == hash)
        .unwrap()
}

/// The default certificate lifetime, 365 days (Dispatch wire 3.1).
const LIFETIME_MS: u64 = 365 * DAY_MS;

#[tokio::test]
async fn test_renewal_on_expiry_renews_each_app_past_half_its_lifetime() {
    // Both apps' certificates were issued at the start, for a year. Until half of that has
    // passed, a run renews nothing; then one run renews each, in a version of its own, with a
    // year from then, and the next run renews nothing again (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let ids = [a.keys.app_id_bytes(), b.keys.app_id_bytes()];
    world.clock.advance_ms(LIFETIME_MS / 2 - DAY_MS);
    let before = world.sent_docs().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), before, "not due yet");

    world.clock.advance_ms(2 * DAY_MS);
    signer.run_due().await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(world.sent_docs().len(), before + 2, "one version for each");
    let now = world.clock.now_ms();
    for id in &ids {
        assert_eq!(renewals(&newest, id), [None], "open until the app takes it");
        let cert = listed_cert(&signer, &newest, id);
        assert_eq!(cert.expires_at(), cert.issued_at() + LIFETIME_MS);
        assert!(cert.issued_at() >= now);
    }
    let sent = world.sent_docs().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), sent, "renewed once");
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_on_expiry_brings_back_an_app_whose_certificate_lapsed() {
    // The signer was offline past the certificate's expiry. The app is still current in spec
    // 3.4's sense, so the next run renews it, and the Dispatch takes the renewal although the
    // certificate it replaces has expired; once the app's record carries the new certificate,
    // the renewal closes (Dispatch wire 3.8 "An expired certificate").
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(LIFETIME_MS + 30 * DAY_MS);
    signer.run_due().await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &id), [None]);
    let cert = listed_cert(&signer, &newest, &id);
    assert!(cert.expires_at() > world.clock.now_ms());
    assert!(world.dispatch.applied().iter().any(|op| matches!(
        &op.body().kind,
        OpKind::CertPut { target_app_id, .. } if *target_app_id == id
    )));
    assert!(holds(&world, &opened(&world, &a), 1, "notes"));

    // The app takes it and delivers its record carrying it.
    let record = AppRecord::sign(
        &a.keys,
        AppRecordBody::new(&cert, Vec::new(), world.clock.now_ms()),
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
    signer.run_due().await.unwrap();
    let closed = signer.identity_doc().unwrap().unwrap();
    assert!(renewals(&closed, &id).iter().all(Option::is_some));
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_on_expiry_leaves_removed_and_unjoined_apps_and_renews_open_ones() {
    // Past half their lifetime: `a`'s revocation couldn't reach the Dispatch yet, `c` was
    // approved but never joined, and `e` has left, its removal not done yet: none of these is
    // renewed. `b` has a renewal its app hasn't taken, and is renewed again all the same, so
    // an app that stays away never lapses (Dispatch spec 3.2); `d` is renewed too.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes"], &["notes"]);
    let c = App::with_keys(
        AppKeys::from_secrets([7; 32], [8; 32]),
        &["notes"],
        None,
        [11; 32],
    );
    let d = App::with_keys(
        AppKeys::from_secrets([12; 32], [13; 32]),
        &["notes"],
        None,
        [14; 32],
    );
    let e = App::with_keys(
        AppKeys::from_secrets([15; 32], [16; 32]),
        &["notes"],
        None,
        [17; 32],
    );
    world.approve(&mut signer, &e).await;
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    world.approve(&mut signer, &d).await;
    let review = signer.review(&c.request, &c.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let [a_id, b_id, c_id, d_id] = [&a, &b, &c, &d].map(|app| app.keys.app_id_bytes());
    signer
        .renew(
            b_id,
            CertChange {
                scopes: scopes(&["notes", "notes_tags"]),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/revoke".into(),
        code: ErrorCode::Unavailable,
        current: serde_json::Value::Null,
    });
    signer
        .revoke(
            a_id,
            None,
            pubky_dispatch_signer::UserConfirmed::shown_and_confirmed(),
        )
        .await
        .unwrap_err();
    let e_id = e.keys.app_id_bytes();
    world.dispatch.leave(e_id).unwrap();
    let before = signer.identity_doc().unwrap().unwrap();
    assert!(before.listed_cert(&a_id).is_some(), "still listed");
    assert!(before.listed_cert(&e_id).is_some(), "still listed");
    // The soonest to expire first: `b`'s certificate, renewed since, expires after `d`'s.
    assert_eq!(signer.renew_expiring().await.unwrap(), [d_id, b_id]);
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &a_id), Vec::<Option<u64>>::new());
    assert_eq!(
        renewals(&newest, &b_id),
        [None, None],
        "renewed again while open"
    );
    assert_eq!(renewals(&newest, &c_id), Vec::<Option<u64>>::new());
    assert_eq!(renewals(&newest, &d_id), [None]);
    assert_eq!(renewals(&newest, &e_id), Vec::<Option<u64>>::new());
}

#[tokio::test]
async fn test_renewal_on_expiry_skips_a_scope_no_protocol_owns_and_tells_the_user() {
    // `b` holds `chat`, which no protocol registered now owns, so a renewal can't keep it:
    // `b` is skipped with an alert naming it and the scope, and `a` is renewed all the same
    // (design note, decision 2).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = notes_and_chat(&world, store.clone()).await;
    let (a, b) = two_apps(&["notes"], &["chat"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    drop(signer);
    let notes_only = Protocols::new(vec![Arc::new(Notes)]).unwrap();
    let mut signer = Signer::open(world.env_with(store, notes_only), world.keyring())
        .await
        .unwrap();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    signer.run_due().await.unwrap();
    let skipped = Alert::RenewalSkipped {
        app_id: b.keys.app_id_bytes(),
        reason: RenewalSkip::UnownedScopes {
            scopes: vec!["chat".into()],
        },
    };
    assert!(signer.alerts().contains(&skipped));
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &a.keys.app_id_bytes()), [None]);
    assert!(renewals(&newest, &b.keys.app_id_bytes()).is_empty());
    let sent = world.sent_docs().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), sent);
    assert_eq!(
        signer.alerts().iter().filter(|al| **al == skipped).count(),
        1
    );
}

#[tokio::test]
async fn test_renewal_on_expiry_cut_short_is_finished_then_the_rest_renewed() {
    // The first app's renewing version couldn't reach the Dispatch. The next run finishes that
    // renewal, sending the same bytes, then renews the other app: each once.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.run_due().await.unwrap_err();
    signer.run_due().await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &a.keys.app_id_bytes()), [None]);
    assert_eq!(renewals(&newest, &b.keys.app_id_bytes()), [None]);
    world.assert_no_version_sent_twice();
}

/// A signer for `world` on `store` whose device clock reads `device_ms`, while the Dispatch keeps
/// `world`'s clock.
async fn with_device_clock(world: &World, store: Arc<MemoryStore>, device_ms: u64) -> Signer {
    let env = SignerEnv {
        store: pubky_dispatch_client::store::StoreHandle::inline(store),
        clock: Arc::new(pubky_dispatch_client::clock::TestClock::new(device_ms)),
        transport: world.transport.clone(),
        homeserver: world.homeserver.clone(),
        protocols: Protocols::new(vec![Arc::new(Notes)]).unwrap(),
    };
    Signer::open(env, world.keyring()).await.unwrap()
}

#[tokio::test]
async fn test_renewal_on_expiry_waits_while_the_device_clock_is_off() {
    // Half the lifetime is judged on the Dispatch's signed time, and a certificate is stamped
    // with the device clock. A device clock far ahead of the Dispatch's time, or behind it,
    // renews nothing by itself and tells the user, and the user's own renewals and approvals
    // are refused; once the clocks agree, the renewal goes out (Dispatch spec 3.2, 10.1).
    for ahead in [true, false] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let (a, b) = two_apps(&["notes"], &["notes"]);
        world.approve(&mut signer, &a).await;
        drop(signer);
        let id = a.keys.app_id_bytes();
        let device = if ahead {
            // Not due by the Dispatch's time.
            world.clock.advance_ms(DAY_MS);
            world.clock.now_ms() + LIFETIME_MS / 2 + DAY_MS
        } else {
            // Due by the Dispatch's time.
            world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
            world.clock.now_ms() - CLOCK_TOLERANCE_MS - 1
        };
        let mut signer = with_device_clock(&world, store.clone(), device).await;
        let sent = world.sent_docs().len();
        signer.run_due().await.unwrap();
        assert_eq!(world.sent_docs().len(), sent, "ahead: {ahead}");
        assert!(signer.alerts().contains(&Alert::ClockOff), "ahead: {ahead}");
        let off =
            |error: SignerError| matches!(error, SignerError::Refused(Refusal::ClockOff { .. }));
        assert!(off(signer
            .renew(id, CertChange::default())
            .await
            .unwrap_err()));
        let review = signer.review(&b.request, &b.auth).unwrap();
        assert!(off(signer.approve(review).await.unwrap_err()));
        assert_eq!(world.sent_docs().len(), sent);

        drop(signer);
        let mut signer = with_device_clock(&world, store, world.clock.now_ms()).await;
        signer.run_due().await.unwrap();
        let newest = signer.identity_doc().unwrap().unwrap();
        assert_eq!(
            renewals(&newest, &id).len(),
            usize::from(!ahead),
            "ahead: {ahead}"
        );
        // The clocks agree again: the alert clears itself.
        assert!(
            !signer.alerts().contains(&Alert::ClockOff),
            "ahead: {ahead}"
        );
    }
}

#[tokio::test]
async fn test_renewal_stops_after_two_untaken_and_starts_again_on_the_users_renewal() {
    // The app never takes its renewals. It is renewed at half its lifetime, twice, and then
    // not again by itself: the user is told, and the app would lapse at its expiry. The
    // user renews it: the count starts again. Once it comes back with the newest certificate,
    // every open renewal closes (Dispatch spec 3.1, 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for round in 1..=2 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
        let newest = signer.identity_doc().unwrap().unwrap();
        assert_eq!(renewals(&newest, &id), vec![None; round]);
    }
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    signer.run_due().await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &id), vec![None; 2], "not renewed again");
    let cert = listed_cert(&signer, &newest, &id);
    assert!(signer.alerts().contains(&Alert::RenewalsStopped {
        app_id: id,
        expires_at: cert.expires_at(),
    }));
    // The user renews it: the alert goes, and automatic renewals start again.
    signer.renew(id, CertChange::default()).await.unwrap();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RenewalsStopped { .. }))
    );
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    signer.run_due().await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &id), vec![None; 4]);
    let cert = listed_cert(&signer, &newest, &id);
    let record = AppRecord::sign(
        &a.keys,
        AppRecordBody::new(&cert, Vec::new(), world.clock.now_ms()),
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
    signer.run_due().await.unwrap();
    let closed = signer.identity_doc().unwrap().unwrap();
    let entries = renewals(&closed, &id);
    assert!(
        !entries.is_empty() && entries.iter().all(Option::is_some),
        "{entries:?}"
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_record_carrying_the_newest_certificate_starts_the_count_again() {
    // The app takes up its first two renewals, then stays away. A record carrying the newest
    // certificate starts the count again each time, so it is renewed twice more after it
    // stops coming back, and only then stopped (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for round in 1..=5 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
        let newest = signer.identity_doc().unwrap().unwrap();
        let entries = renewals(&newest, &id).len();
        let stopped = signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RenewalsStopped { .. }));
        if round <= 4 {
            assert_eq!(entries, round, "renewed at round {round}");
            assert!(!stopped, "round {round}");
        } else {
            assert_eq!(entries, 4, "not renewed at round {round}");
            assert!(stopped);
        }
        // Back with the newest certificate after the first two renewals only.
        if round <= 2 {
            let cert = listed_cert(&signer, &newest, &id);
            let record = AppRecord::sign(
                &a.keys,
                AppRecordBody::new(&cert, Vec::new(), world.clock.now_ms()),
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
        }
    }
}

#[tokio::test]
async fn test_renewal_approved_again_starts_the_count_again() {
    // An app stopped for its untaken renewals asks again with the same keys, and the user
    // approves it: a renewal the user asked for, so the alert goes at once (Dispatch spec 3.1,
    // wire 3.9).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for _ in 0..3 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    assert!(
        signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RenewalsStopped { app_id, .. } if *app_id == id))
    );
    let again = App::with_keys(a.keys.clone(), &["notes"], None, [21; 32]);
    let review = signer.review(&again.request, &again.auth).unwrap();
    assert!(review.renews);
    signer.approve(review).await.unwrap();
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RenewalsStopped { .. }))
    );
}

#[tokio::test]
async fn test_renewal_keeps_a_short_lifetime_the_user_chose() {
    // The user renewed the app for 30 days. Past half of that, the automatic renewal gives it
    // 30 days again, from then, not the default year (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let month = 30 * DAY_MS;
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(world.clock.now_ms() + month),
            },
        )
        .await
        .unwrap();
    let chosen = listed_cert(&signer, &signer.identity_doc().unwrap().unwrap(), &id);
    let lifetime = chosen.expires_at() - chosen.issued_at();
    assert!(lifetime <= month && lifetime > month - DAY_MS);
    world.clock.advance_ms(16 * DAY_MS);
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
    let newest = signer.identity_doc().unwrap().unwrap();
    let cert = listed_cert(&signer, &newest, &id);
    assert_eq!(cert.expires_at() - cert.issued_at(), lifetime);
    assert_eq!(cert.issued_at(), world.clock.now_ms());
}

fn renewals_stopped(signer: &Signer) -> bool {
    signer
        .alerts()
        .iter()
        .any(|alert| matches!(alert, Alert::RenewalsStopped { .. }))
}

#[tokio::test]
async fn test_renewal_count_holds_when_the_publication_fails() {
    // The Homeserver refuses `identity.json`: each automatic renewal is delivered, and its
    // publication fails, so the run fails after the renewing version is committed. The app
    // never takes a renewal: it is renewed twice, and then stopped all the same (Dispatch spec
    // 3.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    for _ in 1..=4 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        let _ = signer.run_due().await;
    }
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &id).len(), 2);
    assert!(renewals_stopped(&signer));
}

#[tokio::test]
async fn test_renewal_users_renewal_whose_publication_fails_starts_the_count_again() {
    // Stopped after two untaken renewals. The user renews while the Homeserver refuses
    // `identity.json`: delivered, its publication failed. It is the user's renewal all the
    // same: the alert goes, and the app is renewed at its next half lifetime (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for _ in 1..=3 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    assert!(renewals_stopped(&signer));
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    signer.renew(id, CertChange::default()).await.unwrap_err();
    assert!(!renewals_stopped(&signer));
    *world.homeserver.failing_path.lock().unwrap() = None;
    let before = renewals(&signer.identity_doc().unwrap().unwrap(), &id).len();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    signer.run_due().await.unwrap();
    let after = renewals(&signer.identity_doc().unwrap().unwrap(), &id).len();
    assert_eq!(after, before + 1);
    assert!(!renewals_stopped(&signer));
}

/// The untaken renewals stored for `app`, as the signer committed them.
fn untaken_stored(store: &MemoryStore, signer: &Signer, app: &[u8; 16]) -> usize {
    let ns = pubky_dispatch_signer::state::signer_namespace(&signer.identity());
    let state: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    let app = serde_json::to_value(app).unwrap();
    state["untaken_renewals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry[0] == app)
        .count()
}

#[tokio::test]
async fn test_renewal_finished_by_resume_counts_once() {
    // Twice, an automatic renewal's publication fails and the next `resume` finishes it: each
    // counts once, so the third due renewal is stopped (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for round in 1..=2 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
        signer.renew_expiring().await.unwrap_err();
        *world.homeserver.failing_path.lock().unwrap() = None;
        signer.resume().await.unwrap();
        assert_eq!(untaken_stored(&store, &signer, &id), round);
    }
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    assert!(signer.renew_expiring().await.unwrap().is_empty());
    assert!(renewals_stopped(&signer));
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &id).len(), 2);
}

#[tokio::test]
async fn test_renewal_interrupted_before_its_delivery_counts_once() {
    // The Dispatch can't be reached for the renewing version's delivery, and the signer stops
    // there, as after a crash. Reopened, it delivers the version: one renewal, counted once,
    // so the next one is renewed too, and only the third is stopped (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.renew_expiring().await.unwrap_err();
    assert_eq!(untaken_stored(&store, &signer, &id), 1);
    drop(signer);
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert_eq!(untaken_stored(&store, &signer, &id), 1);
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    assert!(signer.renew_expiring().await.unwrap().is_empty());
    assert!(renewals_stopped(&signer));
}

#[tokio::test]
async fn test_renewal_given_up_isnt_counted() {
    // The Dispatch refuses an automatic renewal's version (`400`): the renewal is given up, its
    // certificate dropped, and it doesn't count. Two delivered renewals later the app is
    // stopped (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    signer.renew_expiring().await.unwrap_err();
    assert_eq!(untaken_stored(&store, &signer, &id), 0);
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    assert!(signer.renew_expiring().await.unwrap().is_empty());
    assert!(renewals_stopped(&signer));
}

#[tokio::test]
async fn test_renewal_users_renewal_finished_by_resume_starts_the_count_again() {
    // Stopped after two untaken renewals. The user's renewal fails at its publication and the
    // next `resume` finishes it: the count started again with it (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for _ in 1..=3 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    assert!(renewals_stopped(&signer));
    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
    signer.renew(id, CertChange::default()).await.unwrap_err();
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert!(!renewals_stopped(&signer));
    assert_eq!(untaken_stored(&store, &signer, &id), 0);
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
}

#[tokio::test]
async fn test_renewal_count_and_alert_go_with_a_removed_app() {
    // Stopped after two untaken renewals; the user revokes the app. Once the version that
    // removes it is delivered, its alert and its count go too (Dispatch spec 3.1, 12.2).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for _ in 1..=3 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    assert!(renewals_stopped(&signer));
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(!renewals_stopped(&signer));
    assert_eq!(untaken_stored(&store, &signer, &id), 0);
}

#[tokio::test]
async fn test_renewal_keeps_a_lifetime_of_minutes_exactly() {
    // A lifetime of 2 minutes the user chose. The automatic renewal's check of this install
    // takes 3 minutes: the expiry still comes from the time the certificate is issued at, so
    // the lifetime stays 2 minutes, and the next run renews it again (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let minutes = 2 * 60_000;
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(world.clock.now_ms() + minutes),
            },
        )
        .await
        .unwrap();
    let chosen = listed_cert(&signer, &signer.identity_doc().unwrap().unwrap(), &id);
    let lifetime = chosen.expires_at() - chosen.issued_at();
    world.clock.advance_ms(90_000);
    // The backup's second read, in the check before the renewal, takes 3 minutes.
    let clock = Arc::clone(&world.clock);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        2,
        Box::new(move || clock.advance_ms(3 * 60_000)),
    ));
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
    let cert = listed_cert(&signer, &signer.identity_doc().unwrap().unwrap(), &id);
    assert_eq!(cert.expires_at() - cert.issued_at(), lifetime);
    world.clock.advance_ms(90_000);
    signer.run_due().await.unwrap();
    let again = listed_cert(&signer, &signer.identity_doc().unwrap().unwrap(), &id);
    assert_ne!(again.hash(), cert.hash());
    assert_eq!(again.expires_at() - again.issued_at(), lifetime);
}

#[tokio::test]
async fn test_renewal_record_back_in_the_run_it_falls_due_renews_at_a_count_of_two() {
    // Two automatic renewals untaken; the app's record then carries the newest certificate,
    // and the next renewal falls due in the same run: the record counts first, so it is
    // renewed, not stopped (Dispatch spec 3.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    for _ in 1..=2 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    let newest = signer.identity_doc().unwrap().unwrap();
    let cert = listed_cert(&signer, &newest, &id);
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    let record = AppRecord::sign(
        &a.keys,
        AppRecordBody::new(&cert, Vec::new(), world.clock.now_ms()),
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
    assert_eq!(signer.renew_expiring().await.unwrap(), [id]);
    assert!(!renewals_stopped(&signer));
    let newest = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&newest, &id).len(), 3);
}

#[tokio::test]
async fn test_renewal_on_expiry_never_changes_what_a_certificate_grants() {
    // The protocol's table now gives `notes` more Dispatch permissions, or fewer. A renewal the
    // user didn't ask for never changes what the certificate grants: the app is skipped, with
    // an alert naming both sets, and the user renews it by hand.
    for now in [
        vec![Permission::ClaimsRead, Permission::ClaimsWrite],
        vec![Permission::ClaimsRead, Permission::ReplyAdd],
        Vec::new(),
    ] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let (a, _) = two_apps(&["notes"], &["notes"]);
        world.approve(&mut signer, &a).await;
        drop(signer);
        let updated = Protocols::new(vec![Arc::new(NotesGiving(now.clone()))]).unwrap();
        let mut signer = Signer::open(world.env_with(store, updated), world.keyring())
            .await
            .unwrap();
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        let sent = world.sent_docs().len();
        signer.run_due().await.unwrap();
        assert_eq!(world.sent_docs().len(), sent, "{now:?}");
        let skipped = Alert::RenewalSkipped {
            app_id: a.keys.app_id_bytes(),
            reason: RenewalSkip::PermissionsChanged {
                held: vec!["claims.read".into()],
                now: now.iter().map(ToString::to_string).collect(),
            },
        };
        assert!(signer.alerts().contains(&skipped), "{:?}", signer.alerts());
    }
}

#[tokio::test]
async fn test_renewal_on_expiry_judges_half_the_lifetime_on_the_dispatchs_time() {
    // Just past half the lifetime by the Dispatch's time, with the device clock 4 minutes
    // behind it, within the tolerance, and so not yet past half by its own reading: the
    // certificate is renewed (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    drop(signer);
    let id = a.keys.app_id_bytes();
    let newest = world.dispatch.identity_doc().unwrap();
    let issued = {
        let signer = with_device_clock(&world, store.clone(), world.clock.now_ms()).await;
        listed_cert(&signer, &newest, &id).issued_at()
    };
    world.clock.set_ms(issued + LIFETIME_MS / 2 + 60_000);
    let mut signer = with_device_clock(&world, store, world.clock.now_ms() - 4 * 60_000).await;
    signer.run_due().await.unwrap();
    let renewed = signer.identity_doc().unwrap().unwrap();
    assert_eq!(renewals(&renewed, &id), [None]);
}

/// The test protocol's scopes, refusing `notes` by its own rule: as after an update.
struct NotesRefusing;

impl Protocol for NotesRefusing {
    fn name(&self) -> &str {
        Notes.name()
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        Notes.scopes()
    }
    fn check_scopes(&self, scopes: &[&str]) -> Result<(), String> {
        if scopes.contains(&"notes") {
            return Err("notes now needs notes_sync".into());
        }
        Ok(())
    }
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
        Notes.permissions(scopes)
    }
}

#[tokio::test]
async fn test_renewal_on_expiry_tells_of_scopes_a_rule_now_refuses() {
    // The protocol's own rule now refuses the certificate's scopes: a renewal keeping them
    // would be refused, so the run skips the app and says why, instead of letting it lapse
    // unnoticed.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    drop(signer);
    let updated = Protocols::new(vec![Arc::new(NotesRefusing)]).unwrap();
    let mut signer = Signer::open(world.env_with(store, updated), world.keyring())
        .await
        .unwrap();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    let sent = world.sent_docs().len();
    signer.run_due().await.unwrap();
    assert_eq!(world.sent_docs().len(), sent);
    assert!(
        signer.alerts().iter().any(|alert| matches!(
            alert,
            Alert::RenewalSkipped {
                app_id,
                reason: RenewalSkip::ScopesRefused { protocol, reason },
            } if *app_id == a.keys.app_id_bytes()
                && protocol.as_deref() == Some("notes")
                && reason == "notes now needs notes_sync"
        )),
        "{:?}",
        signer.alerts()
    );
}

#[tokio::test]
async fn test_renewal_by_the_user_applies_the_protocols_table_now() {
    // The user renews with the scopes unchanged after the protocol's table changed: the new
    // certificate carries the permissions the table gives now, wider or narrower. A narrower
    // one is a reduction, which closes at once (Dispatch wire 3.8).
    for now in [
        vec![Permission::ClaimsRead, Permission::ClaimsWrite],
        vec![Permission::ClaimsRead, Permission::ReplyAdd],
        Vec::new(),
    ] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let (a, _) = two_apps(&["notes"], &["notes"]);
        world.approve(&mut signer, &a).await;
        drop(signer);
        let id = a.keys.app_id_bytes();
        let updated = Protocols::new(vec![Arc::new(NotesGiving(now.clone()))]).unwrap();
        let mut signer = Signer::open(world.env_with(store, updated), world.keyring())
            .await
            .unwrap();
        signer.renew(id, CertChange::default()).await.unwrap();
        let newest = signer.identity_doc().unwrap().unwrap();
        let cert = listed_cert(&signer, &newest, &id);
        assert_eq!(cert.permissions(), now.as_slice());
        let closed = renewals(&newest, &id).iter().all(Option::is_some);
        assert_eq!(closed, now.is_empty(), "{now:?}");
    }
}

async fn approve_apps_for_two_batches(world: &World, signer: &mut Signer) -> [u8; 16] {
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
    world.approve(signer, &a).await;
    world.approve(signer, &b).await;
    // Six more apps holding `notes`: nine operations, two batches.
    for n in 0..6u8 {
        let more = App::with_keys(
            AppKeys::from_secrets([20 + 2 * n; 32], [21 + 2 * n; 32]),
            &["notes"],
            None,
            [40 + n; 32],
        );
        world.approve(signer, &more).await;
    }
    a.keys.app_id_bytes()
}

#[tokio::test]
async fn test_renewal_each_batch_checked_against_another_install() {
    // A renewal in two batches: another install delivering right after the check before the
    // first stops the second, which this install no longer signs for (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = approve_apps_for_two_batches(&world, &mut signer).await;
    let before = sent(&world, "POST", "/ops");
    let other = world.other_install_version(&signer.identity_doc().unwrap().unwrap(), [9; 16]);
    let dispatch = Arc::clone(&world.dispatch);
    // The signer backup's second read is the check before the first batch; the first is the
    // signing gate's.
    *world.homeserver.after_get.lock().unwrap() = Some((
        pubky_dispatch_core::records::SIGNER_BACKUP_PATH.to_owned(),
        2,
        Box::new(move || dispatch.deliver_identity(&other).unwrap()),
    ));
    let error = signer
        .renew(app, reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [9; 16] });
    assert_eq!(
        sent(&world, "POST", "/ops"),
        before + 1,
        "the second batch isn't sent"
    );
}

#[tokio::test]
async fn test_renewal_binding_repair_retries_only_the_unanswered_batch() {
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = approve_apps_for_two_batches(&world, &mut signer).await;
    let batches_since = |since: usize| {
        world.transport.requests()[since..]
            .iter()
            .filter(|r| r.method == "POST" && r.path_and_query.ends_with("/ops"))
            .map(|r| r.body.clone())
            .collect::<Vec<_>>()
    };
    let start = world.transport.requests().len();
    world.dispatch.fail_next(DispatchFault::Unanswered {
        path: "/ops".into(),
        after: 1,
    });
    assert!(matches!(
        signer.renew(app, reduce(&["notes_sync"])).await,
        Err(SignerError::Dispatch(
            pubky_dispatch_client::ClientError::Transport(_)
        ))
    ));
    let install = signer.install_id();
    drop(signer);
    let attempted = batches_since(start);
    assert_eq!(attempted.len(), 2);
    assert_ne!(attempted[0], attempted[1]);
    let ns = signer_namespace(&world.key.public());
    let flow: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"flow").unwrap().unwrap()).unwrap();
    assert_eq!(flow["Renew"]["sent"], 1);
    let mut state: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    assert!(state["newest"]["account"].is_object());
    state["newest"]["account"] = serde_json::Value::Null;
    let mut damage = WriteBatch::new();
    damage
        .put(&ns, b"state", serde_json::to_vec(&state).unwrap())
        .unwrap();
    store.commit(damage).unwrap();

    let restart = world.transport.requests().len();
    let signer = Box::pin(Signer::restore_over_unusable(
        world.env(store),
        world.keyring(),
        RecordsDiscarded::shown_and_confirmed(),
    ))
    .await
    .unwrap();
    assert_eq!(signer.install_id(), install);
    assert_eq!(batches_since(restart), attempted[1..]);
    world.assert_no_version_sent_twice();
}

/// How many requests `world`'s Dispatch got for `method` `path` (a suffix) so far.
fn sent(world: &World, method: &str, path: &str) -> usize {
    world
        .transport
        .requests()
        .iter()
        .filter(|r| r.method == method && r.path_and_query.ends_with(path))
        .count()
}

#[tokio::test]
async fn test_run_due_with_nothing_due_reads_the_dispatch_once_a_step() {
    // Nothing due: each step that checks this install still signs reads `GET /apps` once,
    // and takes the apps it goes by from that same answer; closing renewals reads nothing
    // with none open (design note, section 4.5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let before = sent(&world, "GET", "/apps");
    signer.run_due().await.unwrap();
    // Removals, full bundles, renewals past half their lifetime, publication.
    assert_eq!(sent(&world, "GET", "/apps") - before, 4);
}

#[tokio::test]
async fn test_run_due_open_renewal_reads_the_dispatch_for_it() {
    // A cooperative renewal open: closing it reads the Dispatch, once, and closes it at the
    // time the Dispatch took the app's record (Dispatch wire 3.8 step 4).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let change = CertChange {
        scopes: None,
        expires_at: Some(START_MS + 400 * DAY_MS),
    };
    signer.renew(id, change).await.unwrap();
    world.clock.advance_ms(3_600_000);
    let new = world.dispatch.app(&id).renewed.unwrap();
    let record_at = START_MS + 3_600_000;
    let record =
        AppRecord::sign(&app.keys, AppRecordBody::new(&new, Vec::new(), record_at)).unwrap();
    world
        .dispatch
        .app_op(
            &app.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    let before = sent(&world, "GET", "/apps");
    signer.run_due().await.unwrap();
    assert_eq!(
        renewals(&signer.identity_doc().unwrap().unwrap(), &id),
        [Some(record_at + CLOCK_TOLERANCE_MS)]
    );
    // The four of a run with nothing due, the closing's read, and its delivery's check
    // before it publishes.
    assert_eq!(sent(&world, "GET", "/apps") - before, 6);
}

#[tokio::test]
async fn test_approval_reads_the_dispatch_once_before_its_delivery() {
    // The approval's copy check and its clock check are one read; its publication checks
    // again after the delivery (Dispatch spec 4.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let before = world.transport.requests().len();
    world
        .approve(&mut signer, &App::new(&["notes"], None, [9; 32]))
        .await;
    let sent: Vec<_> = world.transport.requests()[before..]
        .iter()
        .map(|r| {
            (
                r.method.clone(),
                r.path_and_query.ends_with("/apps"),
                r.path_and_query.ends_with("/identity"),
            )
        })
        .collect();
    let delivery = sent
        .iter()
        .position(|(method, _, identity)| method == "PUT" && *identity)
        .expect("a delivery");
    let reads = |requests: &[(String, bool, bool)]| {
        requests
            .iter()
            .filter(|(method, apps, _)| method == "GET" && *apps)
            .count()
    };
    assert_eq!(reads(&sent[..delivery]), 1);
    assert_eq!(reads(&sent[delivery..]), 1);
}

#[tokio::test]
async fn test_run_due_step_reads_the_dispatch_again_after_delivering_an_owed_closing() {
    // A crash leaves a reduction's closing owed with no flow in progress. The next step's
    // check delivers it first; the apps the step then goes by are read after that delivery,
    // not taken from the read before it (Dispatch wire 3.8 "A closing delivery owed").
    let mut found = false;
    for n in 1..=12 {
        let world = World::new();
        let memory = Arc::new(MemoryStore::new());
        let mut signer =
            Signer::create(world.env(memory.clone()), world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap();
        signer.resume().await.unwrap();
        let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
        world.approve(&mut signer, &app).await;
        let id = app.keys.app_id_bytes();
        world.clock.advance_ms(DAY_MS);
        let faulty: Arc<dyn StateStore> =
            Arc::new(FaultStore::new(memory.clone(), Fault::StopAfter(n)));
        drop(signer);
        let mut signer = Signer::open(world.env(faulty), world.keyring())
            .await
            .unwrap();
        let _ = signer.renew(id, reduce(&["notes"])).await;
        drop(signer);
        let mut restarted = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        let open = |doc: Option<IdentityDoc>| doc.is_some_and(|d| renewals(&d, &id) == [None]);
        if !open(world.dispatch.identity_doc()) {
            continue;
        }
        let before = world.transport.requests().len();
        // Only where the step itself delivers the closing.
        if restarted.serve_full_bundles().await.is_err() || open(world.dispatch.identity_doc()) {
            continue;
        }
        found = true;
        let requests = world.transport.requests()[before..].to_vec();
        let closing = requests
            .iter()
            .rposition(|r| r.method == "PUT" && r.path_and_query.ends_with("/identity"))
            .expect("the closing's delivery");
        let reads = requests[closing..]
            .iter()
            .filter(|r| r.method == "GET" && r.path_and_query.ends_with("/apps"))
            .count();
        // The publication's check, then the step's own read.
        assert_eq!(reads, 2, "StopAfter({n})");
    }
    assert!(found, "a crash that leaves the closing owed");
}

#[tokio::test]
async fn test_renewal_clock_off_isnt_cleared_by_a_slow_backup_read() {
    // The device clock is 5.5 minutes behind the Dispatch: the renewals are skipped with
    // `ClockOff`. At the next check the signer backup read takes 60 s; the device clock when
    // the Dispatch's answer came is still off, so the alert stays (Dispatch spec 10.1).
    use pubky_dispatch_client::clock::TestClock;
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    world
        .approve(&mut signer, &App::new(&["notes"], None, [9; 32]))
        .await;
    drop(signer);
    let device = Arc::new(TestClock::new(world.clock.now_ms() - 330_000));
    let mut env = world.env(store);
    env.clock = device.clone();
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    signer.renew_expiring().await.unwrap();
    assert!(signer.alerts().contains(&Alert::ClockOff));
    let dispatch_clock = Arc::clone(&world.clock);
    let device_clock = Arc::clone(&device);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            dispatch_clock.advance_ms(60_000);
            device_clock.advance_ms(60_000);
        }),
    ));
    signer.renew_expiring().await.unwrap();
    assert!(signer.alerts().contains(&Alert::ClockOff));
}

#[tokio::test]
async fn test_full_bundle_request_of_an_app_with_a_scope_no_protocol_owns_is_skipped() {
    // `b`'s certificate holds `chat`, which no registered protocol owns once the signer is
    // reopened with `notes` alone: its full bundle isn't stored, with an alert naming the
    // scope, and its request stays (design note, decision 2).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let mut signer = notes_and_chat(&world, store.clone()).await;
    let (a, b) = two_apps(&["notes"], &["chat"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    drop(signer);
    let notes_only = Protocols::new(vec![Arc::new(Notes)]).unwrap();
    let mut signer = Signer::open(world.env_with(store, notes_only), world.keyring())
        .await
        .unwrap();
    let b_id = b.keys.app_id_bytes();
    world.dispatch.request_full_bundle(b_id);
    assert!(signer.serve_full_bundles().await.unwrap().is_empty());
    assert!(signer.alerts().contains(&Alert::RotationSkipped {
        app_id: b_id,
        scopes: vec!["chat".into()],
    }));
    assert!(world.dispatch.bundle_parts_of(&b_id).is_empty());
    assert!(world.dispatch.app(&b_id).full_requested.is_some());
}

#[tokio::test]
async fn test_renewal_stopped_warns_of_the_open_attempts_it_would_orphan() {
    // Renewals stopped for an app that still owns open attempts: the user is told how many,
    // since they are orphaned at its expiry. The count follows the Dispatch at each run, and the
    // warning goes once it owns none, or once the user renews it (Dispatch spec 3.2, 10.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.open_attempt([1; 32], [1; 16], id).unwrap();
    world.dispatch.open_attempt([2; 32], [2; 16], id).unwrap();
    for _ in 0..3 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    let newest = signer.identity_doc().unwrap().unwrap();
    let expires_at = listed_cert(&signer, &newest, &id).expires_at();
    let warning = |open_attempts| Alert::LapsingWithOpenAttempts {
        app_id: id,
        expires_at,
        open_attempts,
    };
    assert!(
        signer.alerts().contains(&warning(2)),
        "{:?}",
        signer.alerts()
    );
    let place = signer.alerts().iter().position(|a| *a == warning(2));
    world.dispatch.fail_attempt([1; 32], [1; 16], id);
    signer.run_due().await.unwrap();
    assert!(signer.alerts().contains(&warning(1)));
    assert!(!signer.alerts().contains(&warning(2)));
    assert_eq!(
        signer.alerts().iter().position(|a| *a == warning(1)),
        place,
        "brought up to date in place"
    );
    world.dispatch.fail_attempt([2; 32], [2; 16], id);
    signer.run_due().await.unwrap();
    let lapsing = |signer: &Signer| {
        signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::LapsingWithOpenAttempts { .. }))
    };
    assert!(!lapsing(&signer), "none left");
    // Open again, then the user renews it: the warning goes with the stop.
    world.dispatch.open_attempt([3; 32], [3; 16], id).unwrap();
    signer.run_due().await.unwrap();
    assert!(lapsing(&signer));
    signer.renew(id, CertChange::default()).await.unwrap();
    assert!(!lapsing(&signer));
}

#[tokio::test]
async fn test_renewal_stopped_without_open_attempts_warns_of_none() {
    // No open attempts: the stop alone (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    for _ in 0..3 {
        world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
        signer.run_due().await.unwrap();
    }
    assert!(
        signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::RenewalsStopped { .. }))
    );
    assert!(
        !signer
            .alerts()
            .iter()
            .any(|alert| matches!(alert, Alert::LapsingWithOpenAttempts { .. }))
    );
}

#[tokio::test]
async fn test_rotation_given_up_by_a_departure_between_its_batches_is_completed() {
    // A reduction rotates for nine apps, so its operations span two batches. The first is
    // stored, the connection is cut on the second, and an app whose part is in the second
    // leaves meanwhile: the batch sent again is refused `403 not_current` (Dispatch wire 6.2
    // `key_bundle.put`), and the rotation is given up with epoch 2's keys sent to some apps.
    // The next run removes the departed app: it completes epoch 2 first, for every current
    // app holding each keyed scope, the app whose reduction was given up included, then
    // rotates to epoch 3 (Dispatch spec 3.2, 3.5, 12.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let a_id = a.keys.app_id_bytes();
    let mut apps = vec![a, b];
    for n in 0..7u8 {
        let more = App::with_keys(
            AppKeys::from_secrets([20 + 2 * n; 32], [21 + 2 * n; 32]),
            &["notes"],
            None,
            [40 + n; 32],
        );
        world.approve(&mut signer, &more).await;
        apps.push(more);
    }
    let before = signer.identity_doc().unwrap().unwrap();
    assert_eq!(before.data_epoch(), 1);
    let listed = before.listed_cert(&a_id).unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 1,
    });
    // `notes` has keys, so removing it rotates.
    signer
        .renew(a_id, reduce(&["notes_sync"]))
        .await
        .unwrap_err();
    // The first batch gave epoch 2's keys to some apps; the app left is in the second.
    let unsent: Vec<&App> = apps[1..]
        .iter()
        .filter(|app| !holds(&world, &opened(&world, app), 2, "notes"))
        .collect();
    assert!(
        unsent.len() < apps.len() - 1,
        "the first batch stored parts"
    );
    let leaving = unsent.first().expect("an app in the second batch");
    let leaving_id = leaving.keys.app_id_bytes();
    world.dispatch.leave(leaving_id).unwrap();
    let error = signer.resume().await.unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Dispatch(pubky_dispatch_client::ClientError::Dispatch {
                status: 403,
                code: ErrorCode::NotCurrent,
                ..
            })
        ),
        "{error:?}"
    );
    let given_up = signer.identity_doc().unwrap().unwrap();
    assert_eq!(given_up.hash(), before.hash(), "nothing delivered");
    // The user is told the reduction didn't happen (Dispatch spec 3.2).
    assert_eq!(refused_renewals(&signer), [(a_id, true)]);
    assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
    let delivered = world.sent_docs().len();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(
        doc.data_epoch(),
        3,
        "epoch 2 completed, then the removal's rotation"
    );
    let epochs: Vec<u64> = world.sent_docs()[delivered..]
        .iter()
        .map(IdentityDoc::data_epoch)
        .collect();
    assert_eq!(epochs, [2, 3], "the completion in a version of its own");
    assert!(doc.listed_cert(&leaving_id).is_none());
    assert!(doc.body().removed.iter().any(|r| r.app_id == leaving_id));
    // The reduction was given up: `a` keeps its certificate and both scopes.
    assert_eq!(doc.listed_cert(&a_id), Some(listed));
    // Every app still listed holds each of its keyed scopes' keys through the current epoch.
    for app in apps
        .iter()
        .filter(|app| app.keys.app_id_bytes() != leaving_id)
    {
        let parts = opened(&world, app);
        let scopes: &[&str] = if app.keys.app_id_bytes() == a_id {
            &["notes", "notes_sync"]
        } else {
            &["notes"]
        };
        for epoch in 1..=3 {
            for scope in scopes {
                assert!(
                    app_holds(&world, app, &parts, epoch, scope),
                    "{scope} at {epoch}"
                );
            }
        }
    }
    // The departed app gets nothing past the epoch it left at.
    assert!(!holds(&world, &opened(&world, leaving), 3, "notes"));
    // Neither version renewed `a`, so the alert stays.
    assert_eq!(refused_renewals(&signer), [(a_id, true)]);
}

/// The `RenewalRefused` alerts `signer` holds, as `(app_id, reduction)`.
fn refused_renewals(signer: &Signer) -> Vec<([u8; 16], bool)> {
    signer
        .alerts()
        .iter()
        .filter_map(|alert| match alert {
            Alert::RenewalRefused {
                app_id, reduction, ..
            } => Some((*app_id, *reduction)),
            _ => None,
        })
        .collect()
}

/// `fault` answering the next request to `path` with a definite refusal: a `409` to a batch
/// or a `400` to a delivery.
fn refusal(path: &str) -> DispatchFault {
    DispatchFault::Error {
        path: path.into(),
        code: if path == "/ops" {
            ErrorCode::Conflict
        } else {
            ErrorCode::BadRequest
        },
        current: serde_json::Value::Null,
    }
}

#[tokio::test]
async fn test_renewal_refused_tells_the_user_whichever_call_meets_it() {
    // A reduction and a plain renewal, each refused for good at its batch or at its delivery,
    // on the renewal's own call, or on a later `resume` or `run_due` after the first call was
    // cut off. The renewal didn't happen: the app keeps the listed certificate, and
    // `RenewalRefused` says so, a reduction's naming it one (Dispatch spec 3.2).
    for reduction in [true, false] {
        for path in ["/ops", "/identity"] {
            for when in ["renew", "resume", "run_due"] {
                let case = format!("{reduction} {path} {when}");
                let world = World::new();
                let (mut signer, _) = world.enrolled().await;
                // `b` stays as it is: the alert names only the app renewed.
                let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
                world.approve(&mut signer, &a).await;
                world.approve(&mut signer, &b).await;
                let id = a.keys.app_id_bytes();
                let before = signer.identity_doc().unwrap().unwrap();
                let change = if reduction {
                    reduce(&["notes_sync"])
                } else {
                    CertChange {
                        scopes: None,
                        expires_at: Some(START_MS + 400 * DAY_MS),
                    }
                };
                if when != "renew" {
                    world.dispatch.fail_next(DispatchFault::Unreachable {
                        path: path.into(),
                        after: 0,
                    });
                    signer.renew(id, change).await.unwrap_err();
                    assert!(refused_renewals(&signer).is_empty(), "{case}: cut off only");
                    world.dispatch.fail_next(refusal(path));
                    match when {
                        "resume" => signer.resume().await.unwrap_err(),
                        _ => signer.run_due().await.unwrap_err(),
                    };
                } else {
                    world.dispatch.fail_next(refusal(path));
                    signer.renew(id, change).await.unwrap_err();
                }
                assert_eq!(refused_renewals(&signer), [(id, reduction)], "{case}");
                assert!(
                    signer.alerts().contains(&Alert::RenewalRefused {
                        app_id: id,
                        reduction,
                        by_user: true,
                    }),
                    "{case}: the user's"
                );
                let doc = signer.identity_doc().unwrap().unwrap();
                assert_eq!(doc.hash(), before.hash(), "{case}");
                assert_eq!(world.dispatch.identity_doc().unwrap().hash(), before.hash());
                // No flow is left in progress.
                signer.set_record_max_age(Some(86_400)).await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn test_renewal_refused_alert_goes_once_the_app_is_renewed_or_removed() {
    // The alert stays through other apps' renewals and runs, a later refused renewal the user
    // asked for adding to it, and goes once the app's listed certificate holds none of the
    // scopes the user asked to remove, or the app is removed. One the user cleared isn't raised again by
    // the runs after (Dispatch spec 3.2).
    for ending in ["renewed", "removed", "cleared"] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
        world.approve(&mut signer, &a).await;
        world.approve(&mut signer, &b).await;
        let (a_id, b_id) = (a.keys.app_id_bytes(), b.keys.app_id_bytes());
        world.dispatch.fail_next(refusal("/ops"));
        signer
            .renew(a_id, reduce(&["notes_sync"]))
            .await
            .unwrap_err();
        // A second refused renewal the user asked for adds to what the first asked: the
        // alert stays a reduction's, in its place.
        world.dispatch.fail_next(refusal("/identity"));
        signer
            .renew(
                a_id,
                CertChange {
                    scopes: None,
                    expires_at: Some(START_MS + 400 * DAY_MS),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            refused_renewals(&signer),
            [(a_id, true)],
            "{ending}: merged"
        );
        let held = Alert::RenewalRefused {
            app_id: a_id,
            reduction: true,
            by_user: true,
        };
        signer
            .renew(
                b_id,
                CertChange {
                    scopes: None,
                    expires_at: Some(START_MS + 400 * DAY_MS),
                },
            )
            .await
            .unwrap();
        signer.run_due().await.unwrap();
        assert_eq!(refused_renewals(&signer), [(a_id, true)], "{ending}: kept");
        // A renewal issued after the certificate the refused delivery stored with `cert.put`.
        world.clock.advance_ms(1_000);
        match ending {
            "renewed" => {
                let doc = signer.renew(a_id, reduce(&["notes_sync"])).await.unwrap();
                assert!(doc.listed_cert(&a_id).is_some());
            }
            "removed" => {
                signer
                    .revoke(a_id, None, UserConfirmed::shown_and_confirmed())
                    .await
                    .unwrap();
            }
            _ => signer
                .clear_alert(&occurrence(&signer, &held))
                .await
                .unwrap(),
        }
        assert!(refused_renewals(&signer).is_empty(), "{ending}");
        signer.run_due().await.unwrap();
        assert!(
            refused_renewals(&signer).is_empty(),
            "{ending}: not raised again"
        );
    }
}

#[tokio::test]
async fn test_renewal_refused_automatic_renewal_tells_the_user_and_is_tried_again() {
    // An automatic renewal refused for good at its delivery raises the alert too, as no
    // reduction; the next run renews the app by itself, and the alert goes (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(LIFETIME_MS / 2 + DAY_MS);
    let before = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(refusal("/identity"));
    signer.run_due().await.unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, false)]);
    assert!(signer.alerts().contains(&Alert::RenewalRefused {
        app_id: id,
        reduction: false,
        by_user: false,
    }));
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().hash(),
        before.hash()
    );
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_ne!(doc.listed_cert(&id), before.listed_cert(&id), "renewed");
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_refused_survives_a_crash_before_its_commit() {
    // The refusal comes and the process stops before the commit that ends the flow: the
    // restarted signer sends the batch again, byte for byte, meets the same refusal, and
    // tells the user then (Dispatch spec 3.2).
    for n in 1..=3 {
        let world = World::new();
        let memory = Arc::new(MemoryStore::new());
        let mut signer =
            Signer::create(world.env(memory.clone()), world.keyring(), DISPATCH_ORIGIN)
                .await
                .unwrap();
        signer.resume().await.unwrap();
        let app = App::with_keys(
            AppKeys::from_secrets([3; 32], [4; 32]),
            &["notes", "notes_sync"],
            None,
            [9; 32],
        );
        world.approve(&mut signer, &app).await;
        let id = app.keys.app_id_bytes();
        let before = signer.identity_doc().unwrap().unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
        signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
        drop(signer);
        let faulty: Arc<dyn StateStore> =
            Arc::new(FaultStore::new(memory.clone(), Fault::StopBefore(n)));
        let mut signer = Signer::open(world.env(faulty), world.keyring())
            .await
            .unwrap();
        world.dispatch.fail_next(refusal("/ops"));
        let _ = signer.resume().await;
        drop(signer);
        let mut restarted = Signer::open(world.env(memory), world.keyring())
            .await
            .unwrap();
        // When the flow is still there, its batch meets the same refusal again.
        if restarted.set_record_max_age(Some(3_600)).await == Err(Refusal::FlowInProgress.into()) {
            world.dispatch.fail_next(refusal("/ops"));
            restarted.resume().await.unwrap_err();
        }
        assert_eq!(refused_renewals(&restarted), [(id, true)], "{n}");
        assert!(
            restarted.alerts().contains(&Alert::RenewalRefused {
                app_id: id,
                reduction: true,
                by_user: true,
            }),
            "{n}: the user's, across the restart"
        );
        let doc = restarted.identity_doc().unwrap().unwrap();
        assert_eq!(
            doc.listed_cert(&id),
            before.listed_cert(&id),
            "{n}: not reduced"
        );
        restarted.set_record_max_age(Some(86_400)).await.unwrap();
        // What the user asked was kept across the restart: another request removing `notes`
        // ends the alert.
        world.clock.advance_ms(1_000);
        restarted
            .renew(id, reduce(&["notes_sync", "notes_tags"]))
            .await
            .unwrap();
        assert!(refused_renewals(&restarted).is_empty(), "{n}: met");
    }
}

#[tokio::test]
async fn test_renewal_refused_reduction_isnt_cleared_by_an_automatic_renewal() {
    // The user's reduction is cut off and a background run meets its refusal. The next
    // automatic renewal keeps the app's scopes, the one the user removed included, so the
    // alert stays; the user's reduction, once delivered, clears it (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let listed = signer.identity_doc().unwrap().unwrap().listed_cert(&id);
    world.clock.advance_ms(LIFETIME_MS / 2 - DAY_MS);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
    world.dispatch.fail_next(refusal("/ops"));
    signer.run_due().await.unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    world.clock.advance_ms(2 * DAY_MS);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_ne!(doc.listed_cert(&id), listed, "renewed automatically");
    assert!(
        listed_cert(&signer, &doc, &id)
            .scopes()
            .iter()
            .any(|s| s == "notes"),
        "the scope the user removed is still held"
    );
    assert_eq!(refused_renewals(&signer), [(id, true)], "still told");
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap();
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_refused_by_a_stale_identity_tells_the_user() {
    // A `409 stale_identity` whose copy is the version the delivery builds on, or doesn't
    // verify, ends the reduction without it: the user is told, whichever call met it
    // (Dispatch spec 3.2, Dispatch wire 7.4.2).
    for when in ["renew", "resume", "run_due"] {
        for copy in ["mark", "unverifiable"] {
            let case = format!("{when} {copy}");
            let world = World::new();
            let (mut signer, _) = world.enrolled().await;
            let first = signer.identity_doc().unwrap().unwrap();
            let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
            world.approve(&mut signer, &a).await;
            let id = a.keys.app_id_bytes();
            let before = signer.identity_doc().unwrap().unwrap();
            let current = if copy == "mark" {
                serde_json::json!({ "identity": before.signed() })
            } else {
                let mut forged = before.signed().clone();
                forged.sig.clone_from(&first.signed().sig);
                serde_json::json!({ "identity": forged })
            };
            let stale = DispatchFault::Error {
                path: "/identity".into(),
                code: ErrorCode::StaleIdentity,
                current,
            };
            if when == "renew" {
                world.dispatch.fail_next(stale);
                signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
            } else {
                world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/identity".into(),
                    after: 0,
                });
                signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
                world.dispatch.fail_next(stale);
                match when {
                    "resume" => signer.resume().await.unwrap_err(),
                    _ => signer.run_due().await.unwrap_err(),
                };
            }
            assert_eq!(refused_renewals(&signer), [(id, true)], "{case}");
            assert_eq!(
                signer.identity_doc().unwrap().unwrap().listed_cert(&id),
                before.listed_cert(&id),
                "{case}: not reduced"
            );
        }
    }
}

#[tokio::test]
async fn test_renewal_refused_again_keeps_the_alerts_place() {
    // A second refused renewal for an app keeps its alert where it is, after which the other
    // app's still comes. It asks a later expiry than the first's earlier one, so the newer
    // request stands, and the alert is no reduction's any more (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let (a_id, b_id) = (a.keys.app_id_bytes(), b.keys.app_id_bytes());
    // An earlier expiry is a reduction that rotates nothing.
    let shorter = || CertChange {
        scopes: None,
        expires_at: Some(START_MS + 30 * DAY_MS),
    };
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(a_id, shorter()).await.unwrap_err();
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(b_id, shorter()).await.unwrap_err();
    assert_eq!(refused_renewals(&signer), [(a_id, true), (b_id, true)]);
    world.dispatch.fail_next(refusal("/identity"));
    signer
        .renew(
            a_id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * DAY_MS),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(refused_renewals(&signer), [(a_id, false), (b_id, true)]);
}

#[tokio::test]
async fn test_renewal_ended_by_an_alarm_tells_the_user() {
    // The resumed reduction's check finds an older copy at the Dispatch: the rollback alarm
    // ends the flow, the reduction with it, and the user is told it didn't happen, beside
    // the alarm, and still once the alarm is cleared (Dispatch spec 3.2, 4.3).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let older = signer.identity_doc().unwrap().unwrap();
    world.approve(&mut signer, &b).await;
    let id = a.keys.app_id_bytes();
    let before = signer.identity_doc().unwrap().unwrap();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
    world.dispatch.fail_next(DispatchFault::Replace {
        path: "/apps".into(),
        member: "identity".into(),
        value: serde_json::to_value(older.signed()).unwrap(),
    });
    let SignerError::Alarm(alarm) = signer.resume().await.unwrap_err() else {
        panic!("no alarm")
    };
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    signer
        .clear_alert(&occurrence(&signer, &alarm))
        .await
        .unwrap();
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.listed_cert(&id), before.listed_cert(&id), "not reduced");
    assert_eq!(refused_renewals(&signer), [(id, true)]);
}

#[tokio::test]
async fn test_renewal_not_made_after_its_epoch_completion_is_cut_off_tells_the_user() {
    // A reduction of `a` was refused at its delivery after sending epoch 2's keys. The user's
    // reduction of `b` completes epoch 2 first, and that is cut off: the reduction of `b` is
    // never signed, and no later call makes it, so the user is told at once. A later run
    // finishes the completion, or meets its refusal, and the alert stays (Dispatch spec 3.2,
    // 3.5).
    for later in ["completes", "refused"] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (a, b) = two_apps(&["notes", "notes_sync"], &["notes", "notes_sync"]);
        world.approve(&mut signer, &a).await;
        world.approve(&mut signer, &b).await;
        let (a_id, b_id) = (a.keys.app_id_bytes(), b.keys.app_id_bytes());
        world.dispatch.fail_next(refusal("/identity"));
        signer
            .renew(a_id, reduce(&["notes_sync"]))
            .await
            .unwrap_err();
        let before = signer.identity_doc().unwrap().unwrap();
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
        signer
            .renew(b_id, reduce(&["notes_sync"]))
            .await
            .unwrap_err();
        assert_eq!(
            refused_renewals(&signer),
            [(a_id, true), (b_id, true)],
            "{later}"
        );
        if later == "refused" {
            world.dispatch.fail_next(refusal("/ops"));
        }
        let _ = signer.resume().await;
        signer.set_record_max_age(Some(86_400)).await.unwrap();
        let doc = signer.identity_doc().unwrap().unwrap();
        assert_eq!(doc.listed_cert(&b_id), before.listed_cert(&b_id), "{later}");
        assert_eq!(
            refused_renewals(&signer),
            [(a_id, true), (b_id, true)],
            "{later}"
        );
    }
}

#[tokio::test]
async fn test_renewal_of_an_app_revoked_meanwhile_isnt_told_as_refused() {
    // The app is revoked while its reduction is in progress: the Dispatch refuses the
    // reduction's `cert.put` for an app it cut off, and the removal tells of it, not a
    // refused renewal (Dispatch spec 3.2, 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
    let _ = signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await;
    let _ = signer.resume().await;
    assert!(refused_renewals(&signer).is_empty());
    signer.run_due().await.unwrap();
    assert!(refused_renewals(&signer).is_empty());
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&id).is_none(), "removed");
}

#[tokio::test]
async fn test_renewal_refused_automatic_refusal_leaves_the_users_alert() {
    // The user's reduction is refused. The next run's automatic renewal is refused too, and
    // leaves the user's alert as it is; the one after goes through, keeping `notes`, and the
    // alert stays, since the app still holds the scope the user asked to remove (Dispatch spec
    // 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let users = Alert::RenewalRefused {
        app_id: id,
        reduction: true,
        by_user: true,
    };
    world.clock.advance_ms(LIFETIME_MS / 2 - DAY_MS);
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
    assert_eq!(signer.alerts(), std::slice::from_ref(&users));
    world.clock.advance_ms(2 * DAY_MS);
    world.dispatch.fail_next(refusal("/identity"));
    signer.run_due().await.unwrap_err();
    assert_eq!(
        signer.alerts(),
        std::slice::from_ref(&users),
        "the user's wins"
    );
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert!(
        listed_cert(&signer, &doc, &id)
            .scopes()
            .iter()
            .any(|s| s == "notes")
    );
    assert!(signer.alerts().contains(&users), "notes still held");
}

#[tokio::test]
async fn test_renewal_refused_reduction_stays_through_the_users_renewal_that_keeps_the_scope() {
    // A later renewal the user asks for that only extends the expiry keeps `notes`, which the
    // refused reduction asked to remove: the alert stays (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap_err();
    world.clock.advance_ms(1_000);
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
    assert_eq!(refused_renewals(&signer), [(id, true)]);
}

#[tokio::test]
async fn test_renewal_refused_reduction_is_judged_by_the_listed_certificate() {
    // The refused reduction asked to remove `notes`. A later request removing `notes_tags`
    // only leaves `notes` held, and the alert stays; another that removes `notes`, whatever
    // else it asks, ends it (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync", "notes_tags"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(id, reduce(&["notes_sync", "notes_tags"]))
        .await
        .unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    world.clock.advance_ms(1_000);
    signer
        .renew(id, reduce(&["notes", "notes_sync"]))
        .await
        .unwrap();
    assert_eq!(refused_renewals(&signer), [(id, true)], "notes still held");
    world.clock.advance_ms(1_000);
    signer.renew(id, reduce(&["notes_sync"])).await.unwrap();
    assert!(refused_renewals(&signer).is_empty(), "notes removed");
}

#[tokio::test]
async fn test_renewal_refused_plain_renewal_is_met_by_what_it_asked() {
    // The user's renewal adding `notes_tags` is refused. An automatic renewal, which doesn't
    // add it, leaves the alert; a certificate holding it ends it (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(LIFETIME_MS / 2 - DAY_MS);
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(id, reduce(&["notes", "notes_tags"]))
        .await
        .unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, false)]);
    world.clock.advance_ms(2 * DAY_MS);
    signer.run_due().await.unwrap();
    assert_eq!(refused_renewals(&signer), [(id, false)], "not added");
    world.clock.advance_ms(1_000);
    signer
        .renew(id, reduce(&["notes", "notes_tags"]))
        .await
        .unwrap();
    assert!(refused_renewals(&signer).is_empty(), "added");
}

#[tokio::test]
async fn test_renewal_refused_earlier_expiry_stays_until_the_certificate_expires_by_then() {
    // The user's reduction to an earlier expiry is refused. A later renewal the user asks for
    // that keeps the later expiry leaves the alert; one expiring by the time asked ends it
    // (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let by = START_MS + 30 * DAY_MS;
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(by),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    world.clock.advance_ms(1_000);
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 200 * DAY_MS),
            },
        )
        .await
        .unwrap();
    assert_eq!(refused_renewals(&signer), [(id, true)], "expires later");
    world.clock.advance_ms(1_000);
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(by - DAY_MS),
            },
        )
        .await
        .unwrap();
    assert!(refused_renewals(&signer).is_empty(), "expires by then");
}

#[tokio::test]
async fn test_renewal_refused_plain_renewal_ends_at_the_users_next_renewal() {
    // The user's renewal adding `notes_tags` is refused. A later renewal the user asks for
    // that doesn't add it is the user's newest choice, and ends the alert (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(id, reduce(&["notes", "notes_tags"]))
        .await
        .unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, false)]);
    world.clock.advance_ms(1_000);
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
    assert!(refused_renewals(&signer).is_empty());
}

/// The test protocol whose scopes now give no Dispatch permission: renewing under it removes
/// `notes`'s `claims.read` only.
struct NotesWithoutPermissions;

impl Protocol for NotesWithoutPermissions {
    fn name(&self) -> &str {
        Notes.name()
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        Notes.scopes()
    }
    fn check_scopes(&self, scopes: &[&str]) -> Result<(), String> {
        Notes.check_scopes(scopes)
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        Vec::new()
    }
}

#[tokio::test]
async fn test_renewal_refused_permission_only_reduction_is_a_reduction() {
    // The protocols now give `notes` no `claims.read`, and the user renews keeping the scopes
    // and the expiry, which removes that permission only: a reduction (Dispatch wire 3.8
    // "Reductions"). Refused, its alert stays through a version that keeps the permission,
    // and goes once a certificate without it is listed (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let expires = world.dispatch.app(&id).cert.expect("joined").expires_at();
    drop(signer);
    let protocols = Protocols::new(vec![Arc::new(NotesWithoutPermissions)]).unwrap();
    let mut signer = Signer::open(world.env_with(store, protocols), world.keyring())
        .await
        .unwrap();
    let same = || CertChange {
        scopes: None,
        expires_at: Some(expires),
    };
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, same()).await.unwrap_err();
    assert!(signer.alerts().contains(&Alert::RenewalRefused {
        app_id: id,
        reduction: true,
        by_user: true,
    }));
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    assert_eq!(
        refused_renewals(&signer),
        [(id, true)],
        "the permission held"
    );
    world.clock.advance_ms(1_000);
    signer.renew(id, same()).await.unwrap();
    assert!(
        refused_renewals(&signer).is_empty(),
        "the permission removed"
    );
}

/// A change setting only the expiry, `days` after the start.
fn expiring(days: u64) -> CertChange {
    CertChange {
        scopes: None,
        expires_at: Some(START_MS + days * DAY_MS),
    }
}

#[tokio::test]
async fn test_renewal_refused_newer_request_stands_where_two_contradict() {
    // An earlier expiry is refused, then a later one: the newer request stands, so the alert
    // is no reduction's, and the later expiry, once delivered, ends it (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, expiring(30)).await.unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, expiring(400)).await.unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, false)], "the newer stands");
    world.clock.advance_ms(1_000);
    signer.renew(id, expiring(400)).await.unwrap();
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_refused_two_earlier_expiries_keep_the_earlier() {
    // Two earlier expiries refused add up to the earlier of them: a certificate expiring
    // between the two keeps the alert, one expiring by the earlier ends it (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, expiring(60)).await.unwrap_err();
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, expiring(30)).await.unwrap_err();
    world.clock.advance_ms(1_000);
    signer.renew(id, expiring(45)).await.unwrap();
    assert_eq!(
        refused_renewals(&signer),
        [(id, true)],
        "expires after 30 days"
    );
    world.clock.advance_ms(1_000);
    signer.renew(id, expiring(30)).await.unwrap();
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_refused_scopes_are_judged_by_their_hierarchy() {
    // A name covers its sub-scopes, and a sub-scope only itself (Dispatch wire 3.1): a renewal
    // from the sub-scope to its name removes nothing, so its refusal is no reduction's; and
    // asked to remove `notes_sync`, a certificate holding only `notes_sync:work` meets it
    // (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let label = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes", "notes_sync:work"],
        None,
        [9; 32],
    );
    let name = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes", "notes_sync"],
        None,
        [10; 32],
    );
    world.approve(&mut signer, &label).await;
    world.approve(&mut signer, &name).await;
    let (label_id, name_id) = (label.keys.app_id_bytes(), name.keys.app_id_bytes());
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(label_id, reduce(&["notes", "notes_sync"]))
        .await
        .unwrap_err();
    assert_eq!(
        refused_renewals(&signer),
        [(label_id, false)],
        "the name covers the sub-scope: nothing removed"
    );
    // `name`, asked to drop `notes_sync`, renewed to its sub-scope instead.
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(name_id, reduce(&["notes"])).await.unwrap_err();
    assert!(refused_renewals(&signer).contains(&(name_id, true)));
    world.clock.advance_ms(1_000);
    signer
        .renew(name_id, reduce(&["notes", "notes_sync:work"]))
        .await
        .unwrap();
    assert!(
        !refused_renewals(&signer)
            .iter()
            .any(|(id, _)| *id == name_id),
        "the sub-scope doesn't hold its name"
    );
}

#[tokio::test]
async fn test_renewal_refused_sub_scope_stays_while_its_name_is_held() {
    // Asked to remove `notes_sync:work`, the alert stays through a renewal to `notes_sync`,
    // which covers it, and goes once neither is held (Dispatch wire 3.1, spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes", "notes_sync:work"],
        None,
        [9; 32],
    );
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(refusal("/ops"));
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    world.clock.advance_ms(1_000);
    signer
        .renew(id, reduce(&["notes", "notes_sync"]))
        .await
        .unwrap();
    assert_eq!(
        refused_renewals(&signer),
        [(id, true)],
        "the name covers it"
    );
    world.clock.advance_ms(1_000);
    signer.renew(id, reduce(&["notes"])).await.unwrap();
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_refused_scope_asked_back_leaves_the_scopes_to_remove() {
    // Refused: remove `notes` and expire within 30 days. A later renewal removes `notes`
    // but keeps a later expiry, so the alert stays. Refused again: `notes` back, within 20
    // days. The newer request stands for `notes`, which leaves the scopes to remove, while the
    // earlier expiries add up; a certificate holding `notes` and expiring within 20 days ends
    // the alert (Dispatch spec 3.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_apps(&["notes", "notes_sync"], &["notes"]);
    world.approve(&mut signer, &a).await;
    let id = a.keys.app_id_bytes();
    let change = |scopes: &[&str], days: u64| CertChange {
        scopes: Some(scopes.iter().map(|s| (*s).to_owned()).collect()),
        expires_at: Some(START_MS + days * DAY_MS),
    };
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(id, change(&["notes_sync"], 30))
        .await
        .unwrap_err();
    world.clock.advance_ms(1_000);
    signer
        .renew(id, change(&["notes_sync"], 300))
        .await
        .unwrap();
    assert_eq!(
        refused_renewals(&signer),
        [(id, true)],
        "expires later than asked"
    );
    world.dispatch.fail_next(refusal("/ops"));
    signer
        .renew(id, change(&["notes", "notes_sync"], 20))
        .await
        .unwrap_err();
    assert_eq!(refused_renewals(&signer), [(id, true)]);
    world.clock.advance_ms(1_000);
    signer
        .renew(id, change(&["notes", "notes_sync"], 20))
        .await
        .unwrap();
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_resumed_after_local_revocation_gives_up_without_sending_batches() {
    // A pending renewal whose batch failed before reaching the service must check local
    // revocations before each batch on resume and give the renewal up without sending the
    // revoked app's new certificate or key parts (Dispatch spec 3.2, 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [11; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let original_cert = world
        .dispatch
        .identity_doc()
        .unwrap()
        .listed_cert(&id)
        .unwrap();

    // Start a renewal and fail before the first batch reaches the service.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();

    // Revoke the app locally while the service cannot be reached, so the cut-off is
    // recorded only in local signer state and not yet at the service.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();

    // Resuming once the service is reachable again must not send the pending renewal's
    // batches (`cert.put` / `key_bundle.put`) or deliver its renewing document.
    let ops_before = world.distinct_requests("POST", "/ops");
    let docs_before = world.sent_docs().len();
    signer.resume().await.unwrap();
    assert_eq!(
        world.distinct_requests("POST", "/ops"),
        ops_before,
        "resuming after local revocation must send no renewal batch"
    );
    assert_eq!(
        world.sent_docs().len(),
        docs_before,
        "resuming after local revocation must deliver no renewing identity doc"
    );
    assert_eq!(
        world.dispatch.identity_doc().unwrap().listed_cert(&id),
        Some(original_cert)
    );
    assert!(
        refused_renewals(&signer).is_empty(),
        "a locally revoked app is told of by its removal, not RenewalRefused"
    );

    // Completing removals now finishes the revocation cleanly.
    assert!(signer.complete_removals().await.unwrap());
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
async fn test_renewal_deliver_resumed_after_local_revocation_gives_up_without_delivering() {
    // A renewal that already reached `Flow::Deliver` (either `DeliverStep::Signed` awaiting
    // backup write or `DeliverStep::BackupWritten` awaiting `/identity` delivery) must still
    // check local revocations on `resume()` and give up without delivering the renewing
    // `identity.json` (Dispatch spec 3.2, 12.2).
    for fail_backup in [true, false] {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let app = App::new(&["notes", "notes_tags"], None, [12; 32]);
        world.approve(&mut signer, &app).await;
        let id = app.keys.app_id_bytes();
        let original_cert = world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .unwrap();

        // Let the renewal's batches reach the service, then fail at `Flow::Deliver`: either on
        // the Homeserver backup write (`Signed`) or on the `/identity` delivery (`BackupWritten`).
        if fail_backup {
            *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
        } else {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/identity".into(),
                after: 0,
            });
        }
        signer.renew(id, reduce(&["notes"])).await.unwrap_err();
        *world.homeserver.failing_path.lock().unwrap() = None;

        // Revoke the app locally while the Dispatch is unreachable so the cut-off lives only
        // in local signer state (`tombstones` / `revoking`).
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/apps/".into(),
            after: 0,
        });
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
        signer
            .revoke(id, None, UserConfirmed::shown_and_confirmed())
            .await
            .unwrap_err();

        // Resuming once the Dispatch is reachable must give up the pending delivery without
        // publishing a renewed certificate for the revoked app.
        let docs_before = world.sent_docs().len();
        signer.resume().await.unwrap();
        assert_eq!(
            world.sent_docs().len(),
            docs_before,
            "fail_backup={fail_backup}: resuming after local revocation must deliver no renewing doc"
        );
        assert_eq!(
            world.dispatch.identity_doc().unwrap().listed_cert(&id),
            Some(original_cert),
            "fail_backup={fail_backup}: Dispatch must still list the original certificate"
        );
        assert!(
            refused_renewals(&signer).is_empty(),
            "fail_backup={fail_backup}: locally revoked app must not raise RenewalRefused"
        );

        // Completing removals now finishes the revocation cleanly.
        assert!(signer.complete_removals().await.unwrap());
        assert!(
            world
                .dispatch
                .identity_doc()
                .unwrap()
                .listed_cert(&id)
                .is_none(),
            "fail_backup={fail_backup}"
        );
    }
}

#[tokio::test]
async fn test_renewal_resumed_after_local_revocation_of_another_app_still_completes() {
    // Revoking a different app locally must not abort an unrevoked app's pending renewal
    // on resume: the unrevoked app's renewal still completes, and the revoked app is then
    // removed cleanly (Dispatch spec 3.2, 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_apps(&["notes", "notes_tags"], &["notes"]);
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    let id_a = a.keys.app_id_bytes();
    let id_b = b.keys.app_id_bytes();
    let original_cert_a = world
        .dispatch
        .identity_doc()
        .unwrap()
        .listed_cert(&id_a)
        .unwrap();

    // Start renewing `a` and fail before its first batch reaches the service.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    signer.renew(id_a, reduce(&["notes"])).await.unwrap_err();

    // Locally revoke `b` while the Dispatch is unreachable.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id_b, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();

    // Resuming completes `a`'s renewal since `a` was not revoked locally.
    signer.resume().await.unwrap();
    let after_resume = world.dispatch.identity_doc().unwrap();
    assert_ne!(after_resume.listed_cert(&id_a), Some(original_cert_a));
    assert!(after_resume.listed_cert(&id_a).is_some());

    // Completing removals now removes `b` while keeping `a`'s renewed certificate.
    assert!(signer.complete_removals().await.unwrap());
    let after_remove = world.dispatch.identity_doc().unwrap();
    assert!(after_remove.listed_cert(&id_b).is_none());
    assert_eq!(
        after_remove.listed_cert(&id_a),
        after_resume.listed_cert(&id_a)
    );
}

#[tokio::test]
async fn test_renewal_lost_reply_then_offline_revoke_closes_then_removes_with_one_revoke() {
    // A renewal's PUT /identity succeeds at the Dispatch with its reply lost, then the app is
    // revoked while the Dispatch is unreachable. Resuming must recognise the Dispatch's copy
    // as its own delivery (never RecordsBehind), raise no RenewalRefused, close the reduction,
    // and let run_due remove the app cleanly, sending the revocation once.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [21; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let before_renewal_version = world.dispatch.identity_doc().unwrap().version();

    // Lose the PUT /identity answer so the Dispatch holds v+1 while the signer stays at
    // DeliverStep::BackupWritten.
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let renewed_version = world.dispatch.identity_doc().unwrap().version();
    assert_eq!(renewed_version, before_renewal_version + 1);

    // Revoke while the Dispatch is unreachable so the first revoke fails and stays pending.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(!world.dispatch.app(&id).departed);

    // Resuming accepts v+1 from the Dispatch without entering RecordsBehind. The pending
    // revocation goes to the Dispatch first; the closing the reduction owes follows, before
    // any publication, delivered and published (Dispatch wire 3.8), so the removal keeps its
    // cutoff.
    let requests = world.transport.requests().len();
    signer.resume().await.unwrap();
    assert!(!matches!(
        signer.status(),
        SignerStatus::RecordsBehind { .. }
    ));
    assert!(refused_renewals(&signer).is_empty());
    assert!(world.dispatch.app(&id).departed);
    let published_after_resume = world.published().unwrap();
    assert_eq!(published_after_resume.version(), renewed_version + 1);
    assert!(
        renewals(&published_after_resume, &id)
            .iter()
            .all(Option::is_some)
    );

    // run_due revokes the app at the Dispatch, delivers the removal version, and publishes it.
    signer.run_due().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(world.dispatch.app(&id).departed);
    assert!(refused_renewals(&signer).is_empty());
    let final_dispatch = world.dispatch.identity_doc().unwrap();
    assert!(final_dispatch.listed_cert(&id).is_none());
    assert!(final_dispatch.version() > renewed_version);
    let final_published = world.published().unwrap();
    assert_eq!(final_published.version(), final_dispatch.version());
    assert!(final_published.listed_cert(&id).is_none());
    // The Dispatch took the revocation in `resume`: `run_due` doesn't send it again.
    world.assert_request_attempts(requests, "POST", "/revoke", 1);
}

#[tokio::test]
async fn test_renewal_lost_reply_then_offline_revoke_with_apps_read_failing_keeps_flow_and_revokes()
{
    // Same lost-reply renewal + offline revoke, except GET /apps fails when resuming. The
    // flow must stay in place, run_due's error path still sends the revocation to the
    // Dispatch, status never becomes RecordsBehind, and the next run removes the app.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [22; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();

    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();

    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(!world.dispatch.app(&id).departed);

    // First run_due fails GET /apps during resume's cut-off check; the flow stays in place
    // so run_due's error path sends POST /apps/{id}/revoke without hitting RecordsBehind.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer.run_due().await.unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    assert!(!matches!(
        signer.status(),
        SignerStatus::RecordsBehind { .. }
    ));

    // Next run_due resolves the cut-off delivery and removes the app cleanly.
    signer.run_due().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert!(refused_renewals(&signer).is_empty());
}

#[tokio::test]
async fn test_renewal_lost_reply_then_offline_revoke_stops_not_named_on_other_installs_version() {
    // If another install delivered a newer version by the time the cut-off BackupWritten
    // delivery resumes, confirm_copy adopts it and stops this install as NotNamed.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [23; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();

    // Stop at BackupWritten without reaching the Dispatch, then revoke locally while offline.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();

    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();

    // Another install delivers a newer version to the Dispatch.
    let other_install = [0x99; 16];
    let current = world.dispatch.identity_doc().unwrap();
    let mut next_body = current.body().clone();
    next_body.version += 1;
    next_body.signer = other_install;
    let next_doc = IdentityDoc::sign(&world.key, next_body).unwrap();
    world.dispatch.deliver_identity(&next_doc).unwrap();

    let err = signer.resume().await.unwrap_err();
    assert!(matches!(
        err,
        SignerError::NotNamed { install } if install == other_install
    ));
    assert_eq!(
        signer.status(),
        SignerStatus::ManagedBy {
            install: other_install
        }
    );
}

#[tokio::test]
async fn test_records_behind_with_pending_revocation_restores_in_place_and_removes_app() {
    // An install whose records fell behind its own newer version while holding a local
    // pending revocation (at_dispatch: false) recovers by restoring in place from the
    // Homeserver backup: the pending revocation survives the restore, reaches the Dispatch,
    // and the app is removed.
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [24; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();

    // Snapshot the store before advancing to a newer version (simulating restored old records).
    let old_store = Arc::new(MemoryStore::new());
    let ns = signer_namespace(&world.key.public());
    let rows = store.scan(&ns, b"", None, 1000).unwrap();
    let mut batch = WriteBatch::new();
    for (k, v) in rows {
        batch.put(&ns, k, v).unwrap();
    }
    old_store.commit(batch).unwrap();

    // Advance the live signer to a newer version (writing its Homeserver backup).
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    drop(signer);

    // Open the behind store and revoke `id`: the revocation is kept locally, the signer
    // sees its own newer version and stops with RecordsBehind before sending the revocation.
    let mut behind = Signer::open(world.env(old_store), world.keyring())
        .await
        .unwrap();
    let err = behind
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SignerError::Refused(Refusal::RecordsBehind { .. })
    ));
    assert!(!world.dispatch.app(&id).departed);
    assert!(matches!(
        behind.status(),
        SignerStatus::RecordsBehind { .. }
    ));
    assert!(behind.alerts().iter().any(|a| {
        matches!(
            a,
            Alert::RevocationPending {
                app_id,
                at_dispatch: false,
            } if *app_id == id
        )
    }));

    // Restoring in place keeps the pending revocation and lets run_due revoke and remove it.
    behind
        .restore(UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    behind.run_due().await.unwrap();
    assert_eq!(behind.status(), SignerStatus::Signing);
    assert!(world.dispatch.app(&id).departed);
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
}

/// The message times around a reduction that a revocation follows before its closing: just
/// before the renewing delivery, and between it and the revocation.
fn around_the_reduction(reduced_at: u64) -> (u64, u64) {
    (reduced_at - 1, reduced_at + 30 * 60_000)
}

/// Check the removal `doc` of `id` as a recipient does (Dispatch wire 3.8 check 5, 5.1 check
/// 7): the earlier certificate `old` counts for a message accepted before the reduction and
/// not for one accepted after it, before the revocation; the reduced `new` one counts for both.
fn assert_removal_keeps_the_cutoff(
    doc: &IdentityDoc,
    id: &[u8; 16],
    old: &[u8; 32],
    new: &[u8; 32],
    reduced_at: u64,
) {
    let (before, between) = around_the_reduction(reduced_at);
    assert!(doc.listed_cert(id).is_none());
    assert!(doc.lists_removed(id));
    assert_eq!(renewals(doc, id), [Some(reduced_at + CLOCK_TOLERANCE_MS)]);
    // The revocation came later: `distrust_from` alone would let the message in between count.
    let removed = doc.body().removed.iter().find(|r| &r.app_id == id).unwrap();
    assert!(between + CLOCK_TOLERANCE_MS <= removed.distrust_from);
    assert!(doc.counts_at(id, old, before));
    assert!(!doc.counts_at(id, old, between));
    assert!(doc.counts_at(id, new, before));
    assert!(doc.counts_at(id, new, between));
}

#[tokio::test]
async fn test_renewal_a_revocation_after_a_lost_reducing_answer_keeps_the_cutoff() {
    // A reduction's renewing answer is lost, and an hour later the app is revoked while the
    // Dispatch is unreachable, before the closing delivery. The removal drops open renewals
    // and keeps closed ones (Dispatch wire 3.3), so the closing still comes first, at the
    // renewing delivery's time (Dispatch wire 3.8): a message the app sent in between under
    // the earlier certificate is refused, and one from before the reduction still counts.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [25; 32]);
    let prior = world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let old = prior.listed_cert(&id).unwrap();
    world.clock.advance_ms(DAY_MS);
    let reduced_at = world.clock.now_ms();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    let new = renewing.listed_cert(&id).unwrap();
    assert_eq!(renewals(&renewing, &id), [None]);

    world.clock.advance_ms(3_600_000);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(!world.dispatch.app(&id).departed);

    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    let removal = world.dispatch.identity_doc().unwrap();
    assert_removal_keeps_the_cutoff(&removal, &id, &old, &new, reduced_at);
    assert_eq!(world.published().unwrap().signed(), removal.signed());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_a_revocation_before_an_unsent_closing_keeps_the_cutoff() {
    // The renewing delivery's answer arrives, but the closing is refused, so the closing stays
    // owed with no flow in progress. An hour later the user revokes the app: the revocation
    // reaches the Dispatch at once, and a new closing goes before the removal, so the removal
    // keeps the reduction's cutoff.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [26; 32]);
    let prior = world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let old = prior.listed_cert(&id).unwrap();
    world.clock.advance_ms(DAY_MS);
    let reduced_at = world.clock.now_ms();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    let new = renewing.listed_cert(&id).unwrap();
    world.dispatch.fail_next(refusal("/identity"));
    signer.resume().await.unwrap_err();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        renewing.signed()
    );
    assert_eq!(renewals(&renewing, &id), [None]);

    world.clock.advance_ms(3_600_000);
    let removal = signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(world.dispatch.app(&id).departed);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        removal.signed()
    );
    assert_removal_keeps_the_cutoff(&removal, &id, &old, &new, reduced_at);
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_renewal_lost_extension_answer_is_published_while_the_revocation_is_refused() {
    // A renewal that only extends the expiry is taken by the Dispatch with its answer lost,
    // then the app is revoked while the Dispatch is unreachable. Next the Dispatch serves
    // reads but refuses the revocation. The accepted version is published like any other
    // (Dispatch wire 3.3 "Deliver, then publish"), and the revocation stays pending until
    // the Dispatch takes it.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [27; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer
        .renew(
            id,
            CertChange {
                scopes: None,
                expires_at: Some(START_MS + 400 * DAY_MS),
            },
        )
        .await
        .unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    assert_eq!(renewals(&renewing, &id), [None]);
    assert_ne!(world.published().unwrap().signed(), renewing.signed());

    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();

    world.dispatch.fail_next(refusal("/revoke"));
    let _ = signer.run_due().await;
    assert!(!world.dispatch.app(&id).departed);
    assert_eq!(world.published().unwrap().signed(), renewing.signed());
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        renewing.signed()
    );
    assert!(signer.alerts().contains(&Alert::RevocationPending {
        app_id: id,
        at_dispatch: false,
    }));
    assert!(refused_renewals(&signer).is_empty());

    signer.run_due().await.unwrap();
    assert!(world.dispatch.app(&id).departed);
    let removal = world.dispatch.identity_doc().unwrap();
    assert!(removal.listed_cert(&id).is_none());
    assert!(removal.lists_removed(&id));
    assert_eq!(world.published().unwrap().signed(), removal.signed());
    assert_eq!(signer.status(), SignerStatus::Signing);
}

#[tokio::test]
async fn test_renewal_a_failing_publication_doesnt_hold_back_a_revoked_apps_closing_or_removal() {
    // A reduction's renewing answer is lost and the app is revoked offline. The Homeserver
    // then refuses `identity.json` writes: the revocation, the closing and the removal still
    // reach the Dispatch, and only publication waits (Dispatch wire 3.3, 3.8; spec 12.2).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [28; 32]);
    let prior = world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let old = prior.listed_cert(&id).unwrap();
    world.clock.advance_ms(DAY_MS);
    let reduced_at = world.clock.now_ms();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let new = world
        .dispatch
        .identity_doc()
        .unwrap()
        .listed_cert(&id)
        .unwrap();

    world.clock.advance_ms(3_600_000);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps/".into(),
        after: 0,
    });
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/apps".into(),
        after: 0,
    });
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();

    *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    let error = signer.run_due().await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    assert!(world.dispatch.app(&id).departed);
    let removal = world.dispatch.identity_doc().unwrap();
    assert_removal_keeps_the_cutoff(&removal, &id, &old, &new, reduced_at);

    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.run_due().await.unwrap();
    assert_eq!(world.published().unwrap().signed(), removal.signed());
}

/// Whether `signer` shows a pending revocation of `id`, and if so with which `at_dispatch`.
fn revocation_pending(signer: &Signer, id: &[u8; 16]) -> Option<bool> {
    signer.alerts().iter().find_map(|a| match a {
        Alert::RevocationPending {
            app_id,
            at_dispatch,
        } if app_id == id => Some(*at_dispatch),
        _ => None,
    })
}

fn unreachable(path: &str) -> DispatchFault {
    DispatchFault::Unreachable {
        path: path.into(),
        after: 0,
    }
}

#[tokio::test]
async fn test_renewal_a_refused_revocation_stays_pending_through_a_run() {
    // A reduction's answer is lost, and the app is revoked while the Dispatch is unreachable.
    // In the next run the Dispatch refuses every `POST /revoke`: the app stays listed, served,
    // with its revocation pending, and nothing in the run takes the refusal for a revocation
    // done (Dispatch spec 12.2 step 1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [41; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::LoseAnswer {
        path: "/identity".into(),
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    world.dispatch.fail_next(unreachable("/apps/"));
    world.dispatch.fail_next(unreachable("/apps"));
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    // Every send of it in the run.
    for _ in 0..16 {
        world.dispatch.fail_next(DispatchFault::Error {
            path: "/revoke".into(),
            code: ErrorCode::Unavailable,
            current: serde_json::Value::Null,
        });
    }
    let _ = signer.run_due().await;
    assert!(!world.dispatch.app(&id).departed);
    assert!(
        signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .is_some()
    );
    assert_eq!(revocation_pending(&signer, &id), Some(false));
}

#[tokio::test]
async fn test_renewal_a_revocation_the_dispatch_forgot_is_sent_again() {
    // The Dispatch takes a revocation with its proof, but the removal can't be delivered.
    // Then the Dispatch forgets the revocation and serves the app again: the next run sends
    // it again, since its verified list shows the app current (Dispatch spec 12.2 step 1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [42; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(unreachable("/identity"));
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(world.dispatch.app(&id).departed);
    world.dispatch.forget_removal(id);
    for _ in 0..4 {
        world.dispatch.fail_next(unreachable("/identity"));
    }
    let _ = signer.run_due().await;
    assert!(world.dispatch.app(&id).departed);
}

#[tokio::test]
async fn test_renewal_a_finished_revocation_leaves_no_pending_alert() {
    // The Dispatch takes a revocation, the removal's first delivery fails, and the next run
    // delivers it: the app is gone from the newest version, and no alert says otherwise.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [43; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.dispatch.fail_next(unreachable("/identity"));
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    signer.run_due().await.unwrap();
    assert!(
        world
            .dispatch
            .identity_doc()
            .unwrap()
            .listed_cert(&id)
            .is_none()
    );
    assert_eq!(revocation_pending(&signer, &id), None);
    signer.run_due().await.unwrap();
    assert_eq!(revocation_pending(&signer, &id), None);
}

#[tokio::test]
async fn test_renewal_a_queued_closing_waits_for_the_revocation() {
    // A reduction is taken, but its closing's delivery fails and stays in progress. The app
    // is revoked while the Dispatch is unreachable. Resuming sends the revocation before the
    // closing: the app is cut off before any version is delivered (Dispatch spec 12.2 step 1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [44; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    world.dispatch.fail_next(unreachable("/apps/"));
    world.dispatch.fail_next(unreachable("/apps"));
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(!world.dispatch.app(&id).departed);
    let requests = world.transport.requests().len();
    let _ = signer.resume().await;
    assert!(world.dispatch.app(&id).departed);
    let sent: Vec<_> = world
        .transport
        .requests()
        .into_iter()
        .skip(requests)
        .filter(|r| {
            (r.method == "POST" && r.path_and_query.ends_with("/revoke"))
                || (r.method == "PUT" && r.path_and_query.ends_with("/identity"))
        })
        .map(|r| r.method)
        .collect();
    assert_eq!(sent.first().map(String::as_str), Some("POST"), "{sent:?}");
    assert_ne!(
        world.dispatch.identity_doc().unwrap().signed(),
        renewing.signed()
    );
}

/// A reduction of `a` taken and its closing in progress, `a`'s revocation asked for while the
/// Dispatch couldn't be reached. Returns the signer, `a`'s App ID, and the version before the
/// reduction and the reduction.
async fn closing_queued_beside_a_revocation(
    world: &World,
) -> (Signer, [u8; 16], IdentityDoc, IdentityDoc) {
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [44; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let before = signer.identity_doc().unwrap().unwrap();
    world.clock.advance_ms(DAY_MS);
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 1,
    });
    signer.renew(id, reduce(&["notes"])).await.unwrap_err();
    let renewing = world.dispatch.identity_doc().unwrap();
    world.dispatch.fail_next(unreachable("/apps/"));
    world.dispatch.fail_next(unreachable("/apps"));
    signer
        .revoke(id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    (signer, id, before, renewing)
}

/// Resuming `signer` while the Dispatch holds `copy` raises an alarm before the closing goes
/// out, and the closing isn't delivered after it.
async fn assert_closing_held_by_an_alarm(world: &World, signer: &mut Signer, copy: &IdentityDoc) {
    world.dispatch.deliver_identity(copy).unwrap();
    let requests = world.transport.requests().len();
    let error = signer.resume().await.unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Alarm(Alert::Rollback { .. } | Alert::Equivocation { .. })
        ),
        "{error:?}"
    );
    world.assert_request_attempts(requests, "PUT", "/identity", 0);
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        copy.signed()
    );
}

#[tokio::test]
async fn test_renewal_a_rollback_seen_before_the_closing_holds_it_back() {
    // The Dispatch went back to the version before the reduction: the read before the
    // revocation raises a rollback alarm, which ends the flow, and the closing isn't sent.
    let world = World::new();
    let (mut signer, _, before, _) = closing_queued_beside_a_revocation(&world).await;
    assert_closing_held_by_an_alarm(&world, &mut signer, &before).await;
}

#[tokio::test]
async fn test_renewal_an_equivocation_seen_before_the_closing_holds_it_back() {
    // The Dispatch holds another body at the reduction's version: the read before the
    // revocation raises an equivocation alarm, which ends the flow, and the closing isn't
    // sent.
    let world = World::new();
    let (mut signer, _, _, renewing) = closing_queued_beside_a_revocation(&world).await;
    let mut body = renewing.body().clone();
    body.record_max_age = Some(3_600);
    let forked = IdentityDoc::sign(&world.key, body).unwrap();
    assert_closing_held_by_an_alarm(&world, &mut signer, &forked).await;
}
