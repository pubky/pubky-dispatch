//! What a later version of the signer wrote, met by this one against the scripted Dispatch
//! (Dispatch spec 12.8; Dispatch wire 3.3, 3.12, 3.13): a signer backup, a hand-over or an
//! `identity.json` with something this version doesn't read, or the device's own records.
//! Every path that would build on it or write over it refuses with one refusal, before
//! anything is signed, sent or written.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[cfg(feature = "approval-inbox")]
#[allow(dead_code)]
#[path = "common/relay.rs"]
mod relay;

use std::sync::{Arc, Mutex};

use common::*;
use pubky_dispatch_client::clock::Clock;
use pubky_dispatch_client::store::{KeyValue, MemoryStore};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault};
use pubky_dispatch_core::envelope::{Recipient, seal_framed};
use pubky_dispatch_core::labels::sig;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    ACCOUNT_OBSERVATION_VALIDITY_MS, AppCert, AppCertBody, AppRecord, AppRecordBody,
    DEFAULT_CERT_LIFETIME_MS, IDENTITY_PATH, IdentityDoc, Limits, RenewedCert, SIGNER_BACKUP_PATH,
    SignerBackup, SignerHandover, SignerRecords, SuiteKey,
};
use pubky_dispatch_signer::state::SCHEMA_VERSION;
use pubky_dispatch_signer::{
    Alert, CertChange, KeyRecoveryConfirmed, ReceivingApp, RecordsDiscarded, RecordsFault, Refusal,
    RenewalSkip, Signer, SignerError, SignerStatus, UserAction, UserConfirmed,
};
use serde_json::{Value, json};

const REFUSED: SignerError = SignerError::Refused(Refusal::WrittenByLaterVersion);

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

fn empty() -> Arc<MemoryStore> {
    Arc::new(MemoryStore::new())
}

/// `doc`'s body with a member this version doesn't read, signed by the identity key again.
fn with_later_member(world: &World, doc: &IdentityDoc) -> IdentityDoc {
    let mut value: Value = serde_json::from_slice(&doc.signed().body_bytes().unwrap()).unwrap();
    value["later_member"] = 1.into();
    let signed = world
        .key
        .sign_doc(sig::IDENTITY, &[], serde_json::to_vec(&value).unwrap());
    let edited = IdentityDoc::verify(&signed, &world.key.public()).unwrap();
    assert_eq!(edited.body(), doc.body());
    edited
}

/// The ways a later version's records differ from this one's.
const RECORDS: [&str; 4] = ["v", "member", "nested member", "document"];

/// The plaintext of a backup or a hand-over as a later version writes it.
fn later_records(world: &World, how: &str, json: &[u8], doc: &IdentityDoc) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(json).unwrap();
    match how {
        // It may change any other member too.
        "v" => {
            value["v"] = 2.into();
            value.as_object_mut().unwrap().remove("certs");
            value["limits"] = json!("elsewhere");
        }
        "member" => value["later_member"] = json!([1]),
        "nested member" => value["limits"]["later_limit"] = 1.into(),
        _ => {
            let doc = with_later_member(world, doc);
            value["identity_doc"] = serde_json::to_value(doc.signed()).unwrap();
        }
    }
    serde_json::to_vec(&value).unwrap()
}

/// The backup on the Homeserver as a later version writes it.
fn later_backup(world: &World, how: &str) -> Vec<u8> {
    let records = world.backup();
    let json = records.to_backup_json().unwrap();
    if how == "suite" {
        return sealed_backup(world, &json, Some(2));
    }
    let json = later_records(world, how, &json, records.identity_doc());
    sealed_backup(world, &json, None)
}

/// What a refused call must leave as it was: the Dispatch's copy, the Homeserver's files, and
/// the number of requests that write.
#[derive(Debug, PartialEq)]
struct Held {
    copy: Option<Value>,
    published: Option<Vec<u8>>,
    backup: Option<Vec<u8>>,
    writes: usize,
}

fn held(world: &World) -> Held {
    let copy = world.dispatch.identity_doc();
    Held {
        copy: copy.map(|doc| serde_json::to_value(doc.signed()).unwrap()),
        published: world.homeserver.file(IDENTITY_PATH),
        backup: world.homeserver.file(SIGNER_BACKUP_PATH),
        writes: world
            .transport
            .requests()
            .iter()
            .filter(|request| request.method != "GET")
            .count(),
    }
}

/// An install's store before a call, from which each path starts.
fn copy_of(world: &World, records: &[KeyValue]) -> Arc<MemoryStore> {
    let store = empty();
    replace(world, &store, records);
    store
}

/// Every call that restores, takes over or recovers, on a store of its own, refuses and leaves
/// everything as it was. `own` signs, with `records` in its store.
async fn assert_every_restore_refuses(
    world: &World,
    own: [u8; 16],
    records: &[KeyValue],
    case: &str,
) {
    let before = held(world);
    let env = |store: &Arc<MemoryStore>| world.env(store.clone());
    let started = UserAction::started;
    let damaged = unreadable_state(records);

    let store = empty();
    let refused = [
        Signer::restore_new(env(&store), world.keyring(), confirmed())
            .await
            .map(|_| ()),
        Signer::restore_own(env(&store), world.keyring(), own, started())
            .await
            .map(|_| ()),
        Signer::take_over_signing(env(&store), world.keyring(), started())
            .await
            .map(|_| ()),
        Signer::survey_key_recovery_new(env(&store), world.keyring())
            .await
            .map(|_| ()),
        Signer::survey_provider_loss_with_key(
            env(&store),
            world.keyring(),
            "https://picked.example",
        )
        .await
        .map(|_| ()),
    ];
    for (nth, refused) in refused.into_iter().enumerate() {
        assert_eq!(refused, Err(REFUSED), "{case}, new install, call {nth}");
    }
    assert_eq!(snapshot(world, &store), Vec::new(), "{case}");

    let store = copy_of(world, &damaged);
    let refused = [
        Signer::restore_over_unusable(
            env(&store),
            world.keyring(),
            RecordsDiscarded::shown_and_confirmed(),
        )
        .await
        .map(|_| ()),
        Signer::restore_own(env(&store), world.keyring(), own, started())
            .await
            .map(|_| ()),
        Signer::take_over_signing(env(&store), world.keyring(), started())
            .await
            .map(|_| ()),
    ];
    for (nth, refused) in refused.into_iter().enumerate() {
        assert_eq!(refused, Err(REFUSED), "{case}, damaged records, call {nth}");
    }
    assert_eq!(
        snapshot(world, &store),
        snapshot(world, &copy_of(world, &damaged))
    );

    assert_eq!(held(world), before, "{case}");
}

#[tokio::test]
async fn test_later_version_backup_is_refused_by_every_restore() {
    for how in RECORDS.into_iter().chain(["suite"]) {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        joined(&world, &mut signer, 3).await;
        let own = signer.install_id();
        let records = snapshot(&world, &store);
        let readable = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, later_backup(&world, how));
        assert_every_restore_refuses(&world, own, &records, how).await;

        // In place, by the install that signs.
        let before = held(&world);
        assert_eq!(
            signer.restore(confirmed()).await.unwrap_err(),
            REFUSED,
            "{how}"
        );
        assert_eq!(held(&world), before, "{how}");

        // The same call goes on once the backup is one this version reads.
        world.homeserver.set(SIGNER_BACKUP_PATH, readable);
        drop(signer);
        let restored = Signer::restore_own(
            world.env(empty()),
            world.keyring(),
            own,
            UserAction::started(),
        )
        .await
        .unwrap();
        assert_eq!(restored.cut_off, Vec::<[u8; 16]>::new());
    }
}

#[tokio::test]
async fn test_later_version_copy_is_refused_by_every_restore() {
    // The backup is missing or older, so each path goes on with the newest copy, which a later
    // version signed.
    for backup in ["missing", "older"] {
        let world = World::new();
        let (signer, store) = world.enrolled().await;
        let own = signer.install_id();
        let doc = signer.identity_doc().unwrap().unwrap();
        drop(signer);
        let records = snapshot(&world, &store);
        let later = with_later_member(&world, &world.other_install_version(&doc, own));
        world.dispatch.deliver_identity(&later).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(later.signed()).unwrap());
        if backup == "missing" {
            let files = &world.homeserver.files;
            files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
        }
        let before = held(&world);
        for records in [None, Some(unreadable_state(&records))] {
            for own in [Some(own), None] {
                let store = copy_of(&world, records.as_deref().unwrap_or_default());
                let env = world.env(store.clone());
                let started = UserAction::started();
                let refused = match own {
                    Some(own) => Signer::restore_own(env, world.keyring(), own, started).await,
                    None => Signer::take_over_signing(env, world.keyring(), started).await,
                };
                assert_eq!(refused.unwrap_err(), REFUSED, "{backup}, {own:?}");
                assert_eq!(held(&world), before, "{backup}, {own:?}");
            }
        }
    }
}

/// The device's records as a later version of the signer writes them: its number in the
/// state's header, and whatever else it changed.
fn later_state(records: &[KeyValue], how: &str) -> Vec<KeyValue> {
    let mut account = Value::Null;
    let mut records = change(records, b"state", |state| {
        state["v"] = (SCHEMA_VERSION + 1).into();
        account = state["service"].clone();
        match how {
            "v" => {}
            "identity" => state["identity"] = json!("in another form"),
            _ => drop(state.as_object_mut().unwrap().remove("alerts")),
        }
    });
    let flow = match how {
        "flow" => json!({"Later": {}}),
        // One this version knows by its name and members, with an account it never keeps.
        "known flow" => {
            account["created"] = u64::MAX.into();
            json!({"Erase": {
                "account": account,
                "unpublished": false,
                "reminded": [],
                "unanswered": false,
                "first_404_ms": null,
                "shown": null,
            }})
        }
        _ => return records,
    };
    records.push((b"flow".to_vec(), serde_json::to_vec(&flow).unwrap()));
    records
}

#[tokio::test]
async fn test_later_version_records_are_replaced_by_no_restore() {
    // Whatever the Homeserver holds of the backup: one to restore from, or none that serves,
    // where the identity key alone goes on over damaged records.
    let refused = SignerError::Records(RecordsFault::InvalidHeader);
    for backup in ["current", "missing", "unreadable", "older"] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let older = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        joined(&world, &mut signer, 3).await;
        let own = signer.install_id();
        drop(signer);
        let readable = snapshot(&world, &store);
        match backup {
            "missing" => {
                let files = &world.homeserver.files;
                files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
            }
            "unreadable" => world.homeserver.set(SIGNER_BACKUP_PATH, b"{".to_vec()),
            "older" => world.homeserver.set(SIGNER_BACKUP_PATH, older),
            _ => {}
        }
        // Surveys a user confirmed on a store of their own.
        let shown = Signer::survey_key_recovery_new(world.env(empty()), world.keyring());
        let key = KeyRecoveryConfirmed::shown_and_confirmed(&shown.await.unwrap(), &[]);
        let picked = DISPATCH_ORIGIN;
        let shown =
            Signer::survey_provider_loss_with_key(world.env(empty()), world.keyring(), picked);
        let loss = KeyRecoveryConfirmed::shown_and_confirmed(&shown.await.unwrap(), &[]);

        for how in ["v", "members", "identity", "flow", "known flow"] {
            let case = format!("{backup}, {how}");
            let later = later_state(&readable, how);
            let store = copy_of(&world, &later);
            let kept = snapshot(&world, &store);
            let before = (held(&world), world.transport.requests().len());
            let env = || world.env(store.clone());
            let keyring = || world.keyring();
            let started = UserAction::started;
            let discarded = RecordsDiscarded::shown_and_confirmed;
            let answers = [
                Signer::restore_own(env(), keyring(), own, started())
                    .await
                    .map(|_| ()),
                Signer::take_over_signing(env(), keyring(), started())
                    .await
                    .map(|_| ()),
                Signer::restore_new(env(), keyring(), confirmed())
                    .await
                    .map(|_| ()),
                Signer::restore_new(env(), keyring(), key.clone())
                    .await
                    .map(|_| ()),
                Signer::restore_over_unusable(env(), keyring(), discarded())
                    .await
                    .map(|_| ()),
                Signer::restore_over_unusable(
                    env(),
                    keyring(),
                    discarded().and_key_recovery(key.clone()),
                )
                .await
                .map(|_| ()),
                Signer::survey_key_recovery_new(env(), keyring())
                    .await
                    .map(|_| ()),
                Signer::survey_key_recovery_new_at(env(), keyring(), picked)
                    .await
                    .map(|_| ()),
                Signer::survey_provider_loss_with_key(env(), keyring(), picked)
                    .await
                    .map(|_| ()),
                Signer::declare_provider_loss_with_key(env(), keyring(), loss.clone())
                    .await
                    .map(|_| ()),
                Signer::open(env(), keyring()).await.map(|_| ()),
            ];
            for (nth, answer) in answers.into_iter().enumerate() {
                assert_eq!(answer, Err(refused.clone()), "{case}, call {nth}");
            }
            assert_eq!(snapshot(&world, &store), kept, "{case}");
            let after = (held(&world), world.transport.requests().len());
            assert_eq!(after, before, "{case}");
        }

        // The version that wrote them opens them, and still signs.
        let mut signer = Signer::open(world.env(copy_of(&world, &readable)), world.keyring())
            .await
            .unwrap();
        signer.resume().await.unwrap();
        assert_eq!(signer.status(), SignerStatus::Signing, "{backup}");
        assert_eq!(signer.install_id(), own, "{backup}");
    }
}

#[tokio::test]
async fn test_later_version_header_that_does_not_decode_is_damage() {
    // The records name no version at all: the holder of the identity key goes on over them.
    type Edit = fn(&mut Value);
    let edits: [Edit; 3] = [
        |state| state["v"] = json!("2"),
        |state| drop(state.as_object_mut().unwrap().remove("v")),
        |state| *state = json!([state.take()]),
    ];
    for (nth, edit) in edits.into_iter().enumerate() {
        for take_over in [false, true] {
            let world = World::new();
            let (signer, store) = world.enrolled().await;
            let own = signer.install_id();
            drop(signer);
            let damaged = change(&snapshot(&world, &store), b"state", edit);
            let env = world.env(copy_of(&world, &damaged));
            let started = UserAction::started();
            let restored = if take_over {
                Signer::take_over_signing(env, world.keyring(), started).await
            } else {
                Signer::restore_own(env, world.keyring(), own, started).await
            };
            let restored = restored.unwrap();
            assert!(restored.records_replaced, "{nth}, {take_over}");
            let status = restored.signer.status();
            assert_eq!(status, SignerStatus::Signing, "{nth}, {take_over}");
        }
    }
}

/// An old signer that handed the identity over to an app, and that app.
async fn handed_over(world: &World) -> (Signer, ReceivingApp) {
    let (mut old, _) = world.enrolled().await;
    let (app, cert): (App, AppCert) = joined(world, &mut old, 3).await;
    old.hand_over_to(&asks(&app.keys), confirmed())
        .await
        .unwrap();
    let target = ReceivingApp {
        keys: app.keys,
        cert,
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    (old, target)
}

/// The hand-over the Dispatch holds, sealed again as a later version writes it.
fn seal_later_hand_over(world: &World, how: &str) {
    let (app_id, mut body) = world.dispatch.stored_handover_body().unwrap();
    let identity = world.key.public();
    let handover: SignerHandover = serde_json::from_value(body["handover"].clone()).unwrap();
    let records = handover.open(&identity, &app_id, &one_time_key()).unwrap();
    let mut json = records.to_json().unwrap().to_vec();
    if how != "suite" {
        json = later_records(world, how, &json, records.identity_doc());
    }
    let recipient = Recipient::new(one_time_key().public());
    let mut envelope = seal_framed(&identity, &recipient, &json).unwrap();
    if how == "suite" {
        envelope[5] = 2;
    }
    let count = 1u32.to_be_bytes();
    let sig = world.key.sign(
        sig::SIGNER_HANDOVER,
        &[&identity, &app_id, &count, &envelope],
    );
    let later = SignerHandover::from_parts(vec![envelope], sig);
    body["handover"] = serde_json::to_value(later).unwrap();
    world.dispatch.store_handover_again((app_id, body));
}

#[tokio::test]
async fn test_later_version_hand_over_is_refused_before_anything_is_kept() {
    for how in RECORDS.into_iter().chain(["suite"]) {
        let world = World::new();
        let (old, target) = handed_over(&world).await;
        seal_later_hand_over(&world, how);
        let before = held(&world);
        let offered = world.dispatch.stored_handover_body();
        let store = empty();
        let vault = Arc::new(Vault(Mutex::new(None)));
        let refused = Signer::receive_hand_over(
            world.env(store.clone()),
            &target,
            one_time_vault(),
            vault.clone(),
        )
        .await;
        assert_eq!(refused.unwrap_err(), REFUSED, "{how}");
        assert_eq!(held(&world), before, "{how}");
        assert_eq!(world.dispatch.stored_handover_body(), offered, "{how}");
        assert_eq!(snapshot(&world, &store), Vec::new(), "{how}");
        assert!(vault.0.lock().unwrap().is_none(), "{how}");
        assert!(
            matches!(old.status(), SignerStatus::HandingOver { .. }),
            "{how}"
        );
    }
}

#[tokio::test]
async fn test_later_version_copy_is_refused_by_the_take_back() {
    // The new signer, of a later version, won and was lost before its backup.
    let world = World::new();
    let (mut old, target) = handed_over(&world).await;
    let handed = old.identity_doc().unwrap().unwrap();
    let won = world.other_install_version(&handed, target.cert.app_id());
    let won = with_later_member(&world, &won);
    world.dispatch.deliver_identity(&won).unwrap();
    let unproven = Refusal::SuccessorUnproven {
        install: won.body().signer,
    };
    assert_eq!(
        old.resume().await.unwrap_err(),
        SignerError::Refused(unproven)
    );
    let before = held(&world);
    assert_eq!(old.take_back(confirmed()).await.unwrap_err(), REFUSED);
    assert_eq!(held(&world), before);
    assert!(world.vault.0.lock().unwrap().is_some());
}

#[tokio::test]
async fn test_later_version_backup_of_the_new_signer_keeps_the_old_signers_key() {
    // The new signer won and runs, of a later version: its backup proves it only to a signer
    // that reads it. Until then the old one deletes nothing and takes nothing back.
    for how in RECORDS.into_iter().chain(["suite"]) {
        let world = World::new();
        let (mut old, target) = handed_over(&world).await;
        let vault = Arc::new(Vault(Mutex::new(None)));
        let new = Signer::receive_hand_over(world.env(empty()), &target, one_time_vault(), vault)
            .await
            .unwrap();
        let readable = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, later_backup(&world, how));
        let before = held(&world);
        assert_eq!(old.resume().await.unwrap_err(), REFUSED, "{how}");
        assert_eq!(
            old.take_back(confirmed()).await.unwrap_err(),
            REFUSED,
            "{how}"
        );
        assert_eq!(held(&world), before, "{how}");
        assert!(world.vault.0.lock().unwrap().is_some(), "{how}");

        world.homeserver.set(SIGNER_BACKUP_PATH, readable);
        let install = new.install_id();
        assert_eq!(
            old.resume().await.unwrap_err(),
            SignerError::HandedOver { install },
            "{how}"
        );
        assert!(world.vault.0.lock().unwrap().is_none(), "{how}");
    }
}

#[tokio::test]
async fn test_later_version_backup_is_never_written_over() {
    // Another install of a later version wrote its backup, and its delivery lost: this one
    // still signs. A revocation goes out, since it writes nothing over that backup; every
    // version, whose backup would, is refused before it is sent.
    for how in RECORDS.into_iter().chain(["suite"]) {
        let world = World::new();
        let (mut signer, _) = world.enrolled().await;
        let (app, cert) = joined(&world, &mut signer, 3).await;
        let readable = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, later_backup(&world, how));
        let before = held(&world);
        let signed = signer.identity_doc().unwrap().unwrap();
        for _ in 0..2 {
            let refused = signer.set_record_max_age(Some(60)).await;
            assert_eq!(refused.unwrap_err(), REFUSED, "{how}");
            assert_eq!(held(&world), before, "{how}");
            let newest = signer.identity_doc().unwrap().unwrap();
            assert_eq!(newest.signed(), signed.signed(), "{how}");
        }
        let refused = signer.revoke(cert.app_id(), None, confirmed()).await;
        assert_eq!(refused.unwrap_err(), REFUSED, "{how}");
        let app_id = app.keys.app_id_bytes();
        assert!(world.dispatch.app(&app_id).revoked_at.is_some(), "{how}");
        let after = held(&world);
        assert_eq!(after.copy, before.copy, "{how}");
        assert_eq!(after.backup, before.backup, "{how}");

        // Nothing is lost meanwhile: with a backup it reads, the signer goes on.
        world.homeserver.set(SIGNER_BACKUP_PATH, readable);
        signer.run_due().await.unwrap();
        let doc = world.dispatch.identity_doc().unwrap();
        assert!(doc.listed_cert(&app_id).is_none(), "{how}");
        world.assert_no_version_sent_twice();
    }
}

#[tokio::test]
async fn test_later_version_backup_stops_a_first_setup() {
    // The backup of an identity whose document isn't on the Homeserver, and a service that
    // holds no account of it, or one no install finished setting up: nothing is signed, sent
    // or kept for a first version.
    for how in RECORDS.into_iter().chain(["suite"]) {
        for unfinished in [false, true] {
            let world = World::new();
            let (signer, _) = world.enrolled().await;
            drop(signer);
            let fresh = World::new();
            if unfinished {
                fresh.create_staged_account().await;
            }
            fresh
                .homeserver
                .set(SIGNER_BACKUP_PATH, later_backup(&world, how));
            let store = empty();
            let mut signer =
                Signer::create(fresh.env(store.clone()), fresh.keyring(), DISPATCH_ORIGIN)
                    .await
                    .unwrap();
            let before = (held(&fresh), snapshot(&fresh, &store));
            for _ in 0..2 {
                let refused = signer.resume().await;
                assert_eq!(refused.unwrap_err(), REFUSED, "{how}, {unfinished}");
                let after = (held(&fresh), snapshot(&fresh, &store));
                assert_eq!(after, before, "{how}, {unfinished}");
            }
            assert_eq!(signer.status(), SignerStatus::Enrolling, "{how}");
        }
    }
}

#[cfg(feature = "approval-inbox")]
#[tokio::test]
async fn test_later_version_backup_leaves_no_link_approval_behind() {
    // Met where the approval's own version would be signed, or before it, where a version of
    // this install still owes its backup.
    for owed in [false, true] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        if owed {
            *world.homeserver.failing_path.lock().unwrap() = Some(SIGNER_BACKUP_PATH.into());
            signer.set_record_max_age(Some(60)).await.unwrap_err();
            world.homeserver.failing_path.lock().unwrap().take();
        }
        let readable = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, later_backup(&world, "member"));
        let app = App::new(&["notes"], None, [9; 32]);
        let (relay, host) = (relay::Relay::start(), relay::Host::new());
        let link = relay.link(&app, Some(&world.key.id()));
        let before = (held(&world), snapshot(&world, &store));
        for _ in 0..2 {
            let review = signer.review_link(&link).unwrap();
            let refused = signer.approve_link(review, &host).await;
            assert_eq!(refused.unwrap_err(), REFUSED, "{owed}");
            let after = (held(&world), snapshot(&world, &store));
            assert_eq!(after, before, "{owed}");
        }
        assert_eq!((relay.count("POST"), host.granted()), (0, 0), "{owed}");

        // The same link is accepted once the backup is one this version reads.
        world.homeserver.set(SIGNER_BACKUP_PATH, readable);
        let review = signer.review_link(&link).unwrap();
        signer.approve_link(review, &host).await.unwrap();
        assert_eq!(host.granted(), 1, "{owed}");
    }
}

#[tokio::test]
async fn test_later_version_backup_stops_an_erasure_before_it_starts() {
    // At an account that answers the recovery notice too, whose `GET /apps` ends the checks
    // before the copies.
    for notice in [false, true] {
        let world = World::new();
        let (mut signer, store) = world.enrolled().await;
        let seq = world.dispatch.seq();
        signer.set_record_max_age(Some(60)).await.unwrap();
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, later_backup(&world, "member"));
        if notice {
            world.dispatch.restore_to(seq);
        }
        let before = (held(&world), snapshot(&world, &store));
        let refused = signer.close_account(confirmed()).await;
        assert_eq!(refused.unwrap_err(), REFUSED, "{notice}");
        assert_eq!(signer.status(), SignerStatus::Signing, "{notice}");
        let after = (held(&world), snapshot(&world, &store));
        assert_eq!(after, before, "{notice}");
        assert!(!world.dispatch.erased(), "{notice}");
    }
}

#[tokio::test]
async fn test_later_version_backup_stops_the_renewal_of_a_provider_loss() {
    // The enrollment of a declared provider loss never arrived and expired, and a later
    // version wrote the backup meanwhile: only the retry of that enrollment is sent.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    world.dispatch.lose_account();
    world.dispatch.fail_next(Fault::Unanswered {
        path: "/v1/enroll".into(),
        after: 0,
    });
    let lost = signer.declare_provider_loss(DISPATCH_ORIGIN, confirmed());
    assert!(lost.await.is_err());
    world.clock.advance_ms(ACCOUNT_OBSERVATION_VALIDITY_MS);
    let readable = world.homeserver.file(SIGNER_BACKUP_PATH).unwrap();
    let later = later_backup(&world, "member");
    world.homeserver.set(SIGNER_BACKUP_PATH, later);
    let mut expected = held(&world);
    expected.writes += 1;
    assert_eq!(signer.resume().await, Err(REFUSED));
    assert_eq!(held(&world), expected);

    // It goes on once the backup is one this version reads.
    world.homeserver.set(SIGNER_BACKUP_PATH, readable);
    signer.resume().await.unwrap();
    assert_eq!(signer.status(), SignerStatus::Signing);
}

/// The Dispatch permission a later version of the signer gave.
const LATER_PERMISSION: &str = "claims.admin";

/// What a certificate of a later version of the signer holds and this one doesn't write.
#[derive(Clone, Copy, Debug)]
enum Later {
    Permission,
    SuiteKeys,
}

impl Later {
    /// Add it to `body`.
    fn add_to(self, body: &mut AppCertBody) {
        match self {
            Self::Permission => body.permissions.push(LATER_PERMISSION.into()),
            Self::SuiteKeys => {
                body.suite_keys = Some(vec![SuiteKey {
                    suite: 2,
                    key: vec![7; 32],
                }]);
            }
        }
    }

    /// The permissions the alert names for it.
    fn unknown_permissions(self) -> Vec<String> {
        match self {
            Self::Permission => vec![LATER_PERMISSION.into()],
            Self::SuiteKeys => Vec::new(),
        }
    }
}

/// An app with a certificate a later version of the signer issued, beside an ordinary one.
struct LaterCert {
    signer: Signer,
    store: Arc<MemoryStore>,
    /// The app a later version renewed.
    app: App,
    /// That certificate, listed, delivered with the app's record and in the backup.
    cert: AppCert,
    /// The other app.
    other: App,
}

/// Two apps joined, then the first one renewed by a later version of this signer, on the same
/// records: its certificate also holds `later`. The app has taken it.
async fn later_certificate(world: &World, later: Later) -> LaterCert {
    let (mut signer, store) = world.enrolled().await;
    let (app, old) = joined(world, &mut signer, 3).await;
    let (other, other_cert) = joined(world, &mut signer, 23).await;
    drop(signer);
    world.clock.advance_ms(60_000);
    let now = world.clock.now_ms();

    let mut body = old.body().clone();
    later.add_to(&mut body);
    body.issued_at = now;
    body.expires_at = now + DEFAULT_CERT_LIFETIME_MS;
    let signed = world
        .key
        .sign_doc(sig::APP_CERT, &[], body.to_json().unwrap());
    let cert = AppCert::verify(&signed, &world.key.public()).unwrap();
    world
        .dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: cert.app_id(),
            cert: signed.clone(),
        })
        .unwrap();
    let listed = world.dispatch.identity_doc().unwrap();
    let mut body = listed.body().clone();
    body.version += 1;
    body.apps
        .iter_mut()
        .find(|entry| entry.app_id == cert.app_id())
        .unwrap()
        .cert = cert.hash();
    body.renewed.push(RenewedCert {
        app_id: cert.app_id(),
        cert: old.hash(),
        until: None,
    });
    let doc = IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&doc).unwrap();
    world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(doc.signed()).unwrap());
    let record = AppRecord::sign(&app.keys, AppRecordBody::new(&cert, Vec::new(), now)).unwrap();
    world
        .dispatch
        .app_op(
            &app.keys,
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
    publish_record(world, &app, &cert);

    hold_as_own(world, &store, &doc, Some(listed.hash()));
    let records = change(&snapshot(world, &store), b"state", |state| {
        let certs = state["certs"].as_array_mut().unwrap();
        certs.push(serde_json::to_value(&signed).unwrap());
    });
    replace(world, &store, &records);
    let records = SignerRecords::new(
        world.key.clone(),
        doc.clone(),
        world.backup().account_created(),
        &[],
        &[old, cert.clone(), other_cert],
        Limits::default(),
        &[],
        Some(listed.hash()),
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());

    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    // Everything but a renewal of that app goes on: this closes the renewal the app took.
    signer.run_due().await.unwrap();
    LaterCert {
        signer,
        store,
        app,
        cert,
        other,
    }
}

/// `signer` holds `cert` as it was signed, lists it, and keeps it in its backup.
fn assert_carried(world: &World, signer: &Signer, cert: &AppCert) {
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.listed_cert(&cert.app_id()), Some(cert.hash()));
    for certs in [
        signer.certificates().unwrap(),
        world.backup().certs().to_vec(),
    ] {
        let held = certs.iter().find(|held| held.hash() == cert.hash());
        assert_eq!(held.unwrap().signed(), cert.signed());
    }
}

/// Every renewal of `app`, extended, reduced or asked for by the app again, is refused, with
/// nothing sent or written.
async fn assert_renewals_refused(world: &World, signer: &mut Signer, app: &App) {
    let id = app.keys.app_id_bytes();
    let before = held(world);
    let doc = signer.identity_doc().unwrap().unwrap();
    for change in [
        CertChange::default(),
        CertChange {
            scopes: Some(vec!["notes".into()]),
            expires_at: None,
        },
        CertChange {
            scopes: None,
            expires_at: Some(world.clock.now_ms() + 86_400_000),
        },
    ] {
        let refused = signer.renew(id, change.clone()).await;
        assert_eq!(refused.unwrap_err(), REFUSED, "{change:?}");
    }
    let refused = signer.review(&app.request, &app.auth);
    assert_eq!(refused.unwrap_err(), REFUSED);
    assert_eq!(held(world), before);
    assert_eq!(signer.identity_doc().unwrap().unwrap(), doc);
}

#[tokio::test]
async fn test_later_version_certificate_holds_back_the_renewal_of_its_app_only() {
    for later in [Later::Permission, Later::SuiteKeys] {
        holds_back_the_renewal_of_its_app_only(later).await;
    }
}

async fn holds_back_the_renewal_of_its_app_only(later: Later) {
    let world = World::new();
    let LaterCert {
        mut signer,
        store: _store,
        app,
        cert,
        other,
    } = later_certificate(&world, later).await;
    let (id, other_id) = (app.keys.app_id_bytes(), other.keys.app_id_bytes());
    assert_carried(&world, &signer, &cert);
    assert_renewals_refused(&world, &mut signer, &app).await;

    // Past half its lifetime the run leaves it as it is and says so, and renews the other.
    world
        .clock
        .advance_ms(DEFAULT_CERT_LIFETIME_MS / 2 + 86_400_000);
    let listed = signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .listed_cert(&other_id);
    signer.run_due().await.unwrap();
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_ne!(doc.listed_cert(&other_id), listed);
    assert_carried(&world, &signer, &cert);
    let skipped = Alert::RenewalSkipped {
        app_id: id,
        reason: RenewalSkip::WrittenByLaterVersion {
            permissions: later.unknown_permissions(),
        },
    };
    assert!(signer.alerts().contains(&skipped), "{:?}", signer.alerts());

    // Reducing the other app rotates, and this one gets the new keys for its certificate.
    let reduced = signer
        .renew(
            other_id,
            CertChange {
                scopes: Some(vec!["notes".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(reduced.data_epoch(), doc.data_epoch() + 1);
    let parts = world.dispatch.bundle_parts_of(&id);
    assert!(
        parts
            .iter()
            .any(|part| part.last_epoch == reduced.data_epoch())
    );
    assert_carried(&world, &signer, &cert);

    // The user can still remove it.
    let removed = signer.revoke(id, None, confirmed()).await.unwrap();
    assert_eq!(removed.listed_cert(&id), None);
}

#[tokio::test]
async fn test_later_version_permission_is_carried_through_every_restore() {
    for backup in ["current", "missing"] {
        let world = World::new();
        let LaterCert {
            signer,
            store: _store,
            app,
            cert,
            other: _other,
        } = later_certificate(&world, Later::Permission).await;
        drop(signer);
        let store = empty();
        let confirmed: pubky_dispatch_signer::RestoreConfirmed = if backup == "missing" {
            // The key alone: the certificate comes from the app's own record.
            let files = &world.homeserver.files;
            files.lock().unwrap().remove(SIGNER_BACKUP_PATH);
            let shown = Signer::survey_key_recovery_new(world.env(store.clone()), world.keyring())
                .await
                .unwrap();
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]).into()
        } else {
            confirmed().into()
        };
        let mut signer = Signer::restore_new(world.env(store), world.keyring(), confirmed)
            .await
            .unwrap();
        assert_carried(&world, &signer, &cert);
        assert_renewals_refused(&world, &mut signer, &app).await;
    }
}

#[tokio::test]
async fn test_later_version_permission_is_carried_through_a_hand_over() {
    let world = World::new();
    let LaterCert {
        signer: mut old,
        store: _store,
        app,
        cert,
        other: _other,
    } = later_certificate(&world, Later::Permission).await;
    old.hand_over_to(&asks(&app.keys), confirmed())
        .await
        .unwrap();
    let target = ReceivingApp {
        keys: app.keys.clone(),
        cert: cert.clone(),
        origin: DISPATCH_ORIGIN.to_owned(),
        service_key: world.dispatch.service_key(),
    };
    let vault = Arc::new(Vault(Mutex::new(None)));
    let mut new = Signer::receive_hand_over(world.env(empty()), &target, one_time_vault(), vault)
        .await
        .unwrap();
    assert_carried(&world, &new, &cert);
    assert_renewals_refused(&world, &mut new, &app).await;
}
