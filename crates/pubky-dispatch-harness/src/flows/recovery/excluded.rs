//! A provider loss that enrolled at a service, naming the apps the signer removed, and ended
//! with its phone before its version was delivered (Dispatch spec 12.6, 12.8; Dispatch wire
//! 3.3, 3.7). The holder of the identity key goes on at that service from an older
//! `identity.json`, which still lists such an app, and the app stays out.

use super::pending::{confirmed, set_up, signs_at};
use super::*;
use crate::Backend;
use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{AppFate, KeyRecoveryConfirmed, SignerError};

/// The service the lost phone enrolled at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// Another service: the account is staged there, with no document.
    Another,
    /// The same one, which lost the account but not its mark: the account is bounded.
    Bounded,
    /// The same one, whose state is behind its mark: the account fails stop. It never took
    /// the version that removes the app.
    Behind,
    /// The same one, serving. It never took the version that removes the app.
    Serving,
}

/// Alice removes the phone, declares a provider loss at `at` and loses her signer before that
/// loss's version is delivered. What the Homeserver holds is from before the removal, with
/// the signer backup of then when `backup_left`. The declaration with the key alone removes
/// the phone itself, or the next run does where that fails, `removed_at_once` or not.
async fn older_copy(world: &World, at: At, backup_left: bool, removed_at_once: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (mut signer, _) = Box::pin(set_up(world, &alice)).await?;
    let mut apps = Vec::new();
    for name in ["phone", "tablet"] {
        let store = Arc::new(MemoryStore::new());
        let app = Box::pin(join_member(world, &alice, &mut signer, name, store)).await?;
        apps.push(app.app_id());
    }
    let [phone, tablet] = <[[u8; 16]; 2]>::try_from(apps).map_err(|_| "two apps")?;
    Box::pin(signer.run_due()).await?;
    let paths = [IDENTITY_PATH, SIGNER_BACKUP_PATH];
    let older = paths.map(|path| world.files().file(alice.public(), path));

    if matches!(at, At::Behind | At::Serving) {
        world.unreachable("PUT", "/identity");
    }
    let removed = Box::pin(signer.revoke(phone, None, confirmed())).await;
    assert_eq!(removed.is_ok(), matches!(at, At::Another | At::Bounded));
    let origin = match at {
        At::Another => {
            world.lose_dispatch(ORIGIN);
            world.add_dispatch(RECOVERY_ORIGIN, &[&alice]).await?;
            RECOVERY_ORIGIN
        }
        At::Bounded => {
            world.lose_account(ORIGIN, &alice).await?;
            ORIGIN
        }
        At::Behind => {
            world.restore_behind_mark(ORIGIN, &alice).await?;
            ORIGIN
        }
        At::Serving => ORIGIN,
    };
    let sent = world.enrollments_sent();
    world.unreachable("PUT", "/identity");
    let lost = Box::pin(signer.declare_provider_loss(origin, confirmed())).await;
    assert!(lost.is_err(), "the version wasn't delivered");
    assert_eq!(
        (world.enrollments_sent() - sent, world.faults_left()),
        (1, 0)
    );
    drop(signer);
    world.advance_ms(STEP_MS);
    for (path, bytes) in paths.into_iter().zip(older) {
        world.files().remove(alice.public(), path);
        if path == IDENTITY_PATH || backup_left {
            let bytes = bytes.ok_or("no older file")?;
            world.files().put(alice.public(), path, bytes);
        }
    }

    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let keyring = world.keyring(&alice)?;
    let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring, origin);
    let survey = Box::pin(survey).await?;
    assert!(survey.apps.iter().any(|(app, _)| *app == phone));
    // An app no source shows the certificate of goes too, and is approved again.
    let tablet_stays = survey.apps.contains(&(tablet, AppFate::Stays));
    assert!(tablet_stays || !backup_left);
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    // The declaration delivers its start, and then the version that removes the phone.
    if !removed_at_once {
        world.unreachable_after("PUT", "/identity", 1);
    }
    let keyring = world.keyring(&alice)?;
    let declared = Signer::declare_provider_loss_with_key(env, keyring, shown);
    let mut signer = Box::pin(declared).await?;
    assert_eq!(world.faults_left(), 0);
    if !removed_at_once {
        let start = signer.identity_doc()?.ok_or("missing document")?;
        assert!(start.listed_cert(&phone).is_some(), "not removed yet");
        Box::pin(signer.run_due()).await?;
    }
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    assert!(doc.listed_cert(&phone).is_none() && doc.lists_removed(&phone));
    assert_eq!(doc.listed_cert(&tablet).is_some(), tablet_stays);
    let published = world.files().file(alice.public(), IDENTITY_PATH);
    let published: SignedDoc = serde_json::from_slice(&published.ok_or("not published")?)?;
    assert_eq!(&published, doc.signed(), "contacts read the removal");
    Box::pin(signs_at(world, &alice, &mut signer, origin)).await
}

async fn check(backend: Backend) {
    let mut failed = Vec::new();
    for at in [At::Another, At::Bounded, At::Behind, At::Serving] {
        for (backup_left, removed_at_once) in [(false, true), (true, true), (true, false)] {
            let result = Box::pin(crate::run_here(backend, async |world: &World| {
                Box::pin(older_copy(world, at, backup_left, removed_at_once)).await
            }))
            .await;
            if matches!(result, Ok(None)) && backend == Backend::Service {
                return;
            }
            if !matches!(result, Ok(Some(_))) {
                failed.push((at, backup_left, removed_at_once, result.err()));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[tokio::test]
async fn test_provider_loss_from_an_older_copy_keeps_a_removed_app_out_scripted() {
    check(Backend::Scripted).await;
}

#[tokio::test]
async fn test_provider_loss_from_an_older_copy_keeps_a_removed_app_out_service() {
    check(Backend::Service).await;
}

/// The service took the version that removes the phone, and one that lists a tablet after it.
/// Its state went back behind its mark since, to the tablet's joining; the Homeserver holds the
/// version before the removal. Declared from that one, the loss meets the service's own, newer
/// copy, and declared again it goes on from there, where the phone is gone.
async fn services_newer_copy(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (mut signer, _) = Box::pin(set_up(world, &alice)).await?;
    let store = Arc::new(MemoryStore::new());
    let app = Box::pin(join_member(world, &alice, &mut signer, "phone", store)).await?;
    let phone = app.app_id();
    Box::pin(signer.run_due()).await?;
    let older = world.files().file(alice.public(), IDENTITY_PATH);
    let removal = Box::pin(signer.revoke(phone, None, confirmed())).await?;
    assert!(removal.lists_removed(&phone));
    let store = Arc::new(MemoryStore::new());
    Box::pin(join_member(world, &alice, &mut signer, "tablet", store)).await?;
    drop(signer);
    world.advance_ms(STEP_MS);
    world.restore_behind_mark(ORIGIN, &alice).await?;
    let older = older.ok_or("no older file")?;
    world.files().put(alice.public(), IDENTITY_PATH, older);
    world.files().remove(alice.public(), SIGNER_BACKUP_PATH);

    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let survey = Signer::survey_provider_loss_with_key(env.clone(), world.keyring(&alice)?, ORIGIN);
    let survey = Box::pin(survey).await?;
    assert!(survey.apps.iter().any(|(app, _)| *app == phone));
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    let declared =
        Signer::declare_provider_loss_with_key(env.clone(), world.keyring(&alice)?, shown);
    let stopped = Box::pin(declared).await.err();
    assert!(
        matches!(stopped, Some(SignerError::NotNamed { .. })),
        "{stopped:?}"
    );

    let survey = Signer::survey_provider_loss_with_key(env.clone(), world.keyring(&alice)?, ORIGIN);
    let survey = Box::pin(survey).await?;
    assert!(survey.version > removal.version());
    assert!(survey.apps.iter().all(|(app, _)| *app != phone));
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    let declared = Signer::declare_provider_loss_with_key(env, world.keyring(&alice)?, shown);
    let mut signer = Box::pin(declared).await?;
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    assert!(doc.listed_cert(&phone).is_none() && doc.lists_removed(&phone));
    Box::pin(signs_at(world, &alice, &mut signer, ORIGIN)).await
}

#[tokio::test]
async fn test_provider_loss_from_an_older_copy_goes_on_from_the_services_newer_one() {
    for backend in [Backend::Scripted, Backend::Service] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(services_newer_copy(world)).await
        }))
        .await;
        crate::flows::assert_run_ok(backend, result, format!("{backend:?}"));
    }
}
