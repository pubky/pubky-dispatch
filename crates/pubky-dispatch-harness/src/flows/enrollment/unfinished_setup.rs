//! A first setup whose install created the account and then stopped, before or after it wrote
//! its backup: another install of the same key goes on with the account, and the first one,
//! if it comes back, finds out in every order (Dispatch account binding 3, wire 3.13).

use super::*;
use crate::Backend;
use pubky_dispatch_client::ClientError;
use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
use pubky_dispatch_signer::{
    Alert, KeyRecoveryConfirmed, Refusal, SignerError, SignerStatus, UserConfirmed,
};

type Installs = Result<(Signer, Signer), Box<dyn std::error::Error>>;

/// Which install the service takes the first version from, and when the other one writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// The new install has finished before the first one comes back.
    NewInstallFinished,
    /// The new install won, and the first one writes its backup before the new one's.
    NewInstallWonBeforeItsBackup,
    /// The new install won, and the first one's backup lands on the new one's: it read the
    /// Homeserver just before that was written.
    BackupLandsOnTheWinners,
    /// The first install delivers after the new one enrolled, before it delivered.
    FirstInstallWon,
}

#[tokio::test]
async fn test_unfinished_setup_race_scripted() {
    check_race(Backend::Scripted).await;
}

#[tokio::test]
async fn test_unfinished_setup_race_service() {
    check_race(Backend::Service).await;
}

async fn check_race(backend: Backend) {
    for order in [
        Order::NewInstallFinished,
        Order::NewInstallWonBeforeItsBackup,
        Order::BackupLandsOnTheWinners,
        Order::FirstInstallWon,
    ] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(race(world, order)).await
        }))
        .await;
        assert!(matches!(result, Ok(Some(_))), "{order:?}: {result:?}");
    }
}

/// An install that created the account and stopped before its backup was written, and a new
/// one of the same key, set up but not started.
async fn two_installs(world: &World, alice: &TestIdentity) -> Installs {
    world.add_dispatch(ORIGIN, &[alice]).await?;
    let env = world.signer_env(alice, Arc::new(MemoryStore::new()))?;
    let mut first = Signer::create(env, world.keyring(alice)?, ORIGIN).await?;
    world.fail_homeserver_write(alice, SIGNER_BACKUP_PATH);
    assert!(matches!(
        Box::pin(first.resume()).await,
        Err(SignerError::Homeserver(_))
    ));
    let env = world.signer_env(alice, Arc::new(MemoryStore::new()))?;
    let new = Signer::create(env, world.keyring(alice)?, ORIGIN).await?;
    Ok((first, new))
}

/// Exactly one install signs, `winner`: it signs on, and what is on the Homeserver is its
/// own. `loser` ends as managed by it, with no other state.
async fn one_signs(
    world: &World,
    alice: &TestIdentity,
    winner: &mut Signer,
    loser: &mut Signer,
) -> FlowResult {
    let install = winner.install_id();
    assert_eq!(loser.status(), SignerStatus::ManagedBy { install });
    assert_eq!(loser.alerts(), [Alert::ManagedByOtherInstall { install }]);
    Box::pin(winner.set_record_max_age(Some(3600))).await?;
    assert_eq!(winner.status(), SignerStatus::Signing);
    assert_eq!(winner.alerts(), []);
    let doc = winner.identity_doc()?.ok_or("missing document")?;
    assert_eq!(doc.body().signer, install);
    let published = world.files().identity_doc(&alice.public());
    assert_eq!(published.map(|copy| copy.hash()), Some(doc.hash()));
    // Its backup is the one there: a restore takes it.
    let env = world.signer_env(alice, Arc::new(MemoryStore::new()))?;
    let confirmed = UserConfirmed::shown_and_confirmed();
    let restored = Box::pin(Signer::restore_new(env, world.keyring(alice)?, confirmed)).await?;
    let next = restored.identity_doc()?.ok_or("missing restored version")?;
    assert_eq!(next.version(), doc.version() + 1);
    Ok(())
}

async fn race(world: &World, order: Order) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut first, mut new) = Box::pin(two_installs(world, &alice)).await?;
    let managed = |by: &Signer| {
        Err(SignerError::NotNamed {
            install: by.install_id(),
        })
    };
    match order {
        Order::NewInstallFinished => {
            Box::pin(new.resume()).await?;
            assert_eq!(new.alerts(), []);
            assert_eq!(Box::pin(first.resume()).await, managed(&new));
        }
        Order::NewInstallWonBeforeItsBackup => {
            world.fail_homeserver_write(&alice, SIGNER_BACKUP_PATH);
            Box::pin(new.resume()).await?;
            assert_eq!(new.alerts(), [Alert::BackupNotWritten]);
            assert_eq!(Box::pin(first.resume()).await, managed(&new));
            Box::pin(new.resume()).await?;
        }
        Order::BackupLandsOnTheWinners => {
            world.fail_homeserver_write(&alice, SIGNER_BACKUP_PATH);
            Box::pin(new.resume()).await?;
            assert_eq!(Box::pin(first.resume()).await, managed(&new));
            let late = world
                .files()
                .file(alice.public(), SIGNER_BACKUP_PATH)
                .ok_or("the first install wrote no backup")?;
            Box::pin(new.resume()).await?;
            world.files().put(alice.public(), SIGNER_BACKUP_PATH, late);
        }
        Order::FirstInstallWon => {
            world.unreachable("PUT", "/identity");
            assert!(matches!(
                Box::pin(new.resume()).await,
                Err(SignerError::Dispatch(ClientError::Transport(_)))
            ));
            // The new install's delivery races: it wrote no backup before it.
            let backup = world.files().file(alice.public(), SIGNER_BACKUP_PATH);
            assert_eq!(backup, None);
            Box::pin(first.resume()).await?;
            assert_eq!(Box::pin(new.resume()).await, managed(&first));
            return Box::pin(one_signs(world, &alice, &mut first, &mut new)).await;
        }
    }
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

#[tokio::test]
async fn test_unfinished_setup_new_install_lost_scripted() {
    check_new_install_lost(Backend::Scripted).await;
}

#[tokio::test]
async fn test_unfinished_setup_new_install_lost_service() {
    check_new_install_lost(Backend::Service).await;
}

async fn check_new_install_lost(backend: Backend) {
    for late_backup in [false, true] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(new_install_lost(world, late_backup)).await
        }))
        .await;
        assert!(
            matches!(result, Ok(Some(_))),
            "late backup {late_backup}: {result:?}"
        );
    }
}

/// The new install won and is lost before its backup was written, with the first install's
/// late one on the Homeserver or none: the holder goes on with the key alone.
async fn new_install_lost(world: &World, late_backup: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut first, mut new) = Box::pin(two_installs(world, &alice)).await?;
    world.fail_homeserver_write(&alice, SIGNER_BACKUP_PATH);
    Box::pin(new.resume()).await?;
    let won = new.identity_doc()?.ok_or("missing first version")?;
    drop(new);
    if late_backup {
        assert!(Box::pin(first.resume()).await.is_err());
    }
    drop(first);
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut signer = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    assert_eq!(
        Box::pin(signer.resume()).await,
        Err(Refusal::FirstAccountPresent.into())
    );
    let refused = if late_backup {
        Refusal::StaleBackup
    } else {
        Refusal::NoBackup
    };
    assert_eq!(
        Box::pin(signer.restore(UserConfirmed::shown_and_confirmed()))
            .await
            .unwrap_err(),
        refused.into()
    );
    let shown = Box::pin(signer.survey_key_recovery()).await?;
    assert_eq!((shown.origin.as_str(), shown.version), (ORIGIN, 1));
    let confirmed = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    let restored = Box::pin(signer.restore(confirmed)).await?;
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(
        (restored.version(), restored.body().signer),
        (won.version() + 1, signer.install_id())
    );
    Ok(())
}

/// When an install whose backup is written, and whose first version isn't delivered, comes
/// back while a new one restores from that backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Returns {
    Never,
    /// Before the new install delivered the first version.
    BeforeTheFirstVersion,
    /// Between the first version and the one naming the new install.
    BeforeTheSecondVersion,
    /// After the new install finished.
    Afterwards,
}

#[tokio::test]
async fn test_unfinished_setup_restored_scripted() {
    check_restored(Backend::Scripted).await;
}

#[tokio::test]
async fn test_unfinished_setup_restored_service() {
    check_restored(Backend::Service).await;
}

async fn check_restored(backend: Backend) {
    for returns in [
        Returns::Never,
        Returns::BeforeTheFirstVersion,
        Returns::BeforeTheSecondVersion,
        Returns::Afterwards,
    ] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(restored(world, returns)).await
        }))
        .await;
        assert!(matches!(result, Ok(Some(_))), "{returns:?}: {result:?}");
    }
}

async fn restored(world: &World, returns: Returns) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut first = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    world.unreachable("PUT", "/identity");
    assert!(Box::pin(first.resume()).await.is_err());

    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut new = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    assert_eq!(
        Box::pin(new.resume()).await,
        Err(Refusal::FirstAccountPresent.into())
    );
    let interrupted = match returns {
        Returns::BeforeTheFirstVersion => Some(0),
        Returns::BeforeTheSecondVersion => Some(1),
        Returns::Never | Returns::Afterwards => None,
    };
    if let Some(after) = interrupted {
        world.unreachable_after("PUT", "/identity", after);
    }
    let result = Box::pin(new.restore(UserConfirmed::shown_and_confirmed())).await;
    if interrupted.is_some() {
        assert!(matches!(
            result,
            Err(SignerError::Dispatch(ClientError::Transport(_)))
        ));
        // Both installs send the same first version, so the first one's is taken too.
        Box::pin(first.resume()).await?;
        assert_eq!(first.status(), SignerStatus::Signing);
        Box::pin(new.resume()).await?;
    } else {
        result?;
    }
    let doc = new.identity_doc()?.ok_or("missing restored version")?;
    assert_eq!((doc.version(), doc.generation()), (2, 1));
    if returns == Returns::Never {
        assert_eq!(new.status(), SignerStatus::Signing);
        assert_eq!(new.alerts(), []);
        return Ok(());
    }
    // The second version names the new install: the first one stops at its next step.
    let stopped = if interrupted.is_some() {
        Box::pin(first.set_record_max_age(Some(60))).await.err()
    } else {
        Box::pin(first.resume()).await.err()
    };
    assert_eq!(
        stopped,
        Some(SignerError::NotNamed {
            install: new.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

#[tokio::test]
async fn test_unfinished_setup_erased_meanwhile_scripted() {
    check_erased_meanwhile(Backend::Scripted).await;
}

#[tokio::test]
async fn test_unfinished_setup_erased_meanwhile_service() {
    check_erased_meanwhile(Backend::Service).await;
}

async fn check_erased_meanwhile(backend: Backend) {
    for backup_left in [false, true] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(erased_meanwhile(world, backup_left)).await
        }))
        .await;
        assert!(
            matches!(result, Ok(Some(_))),
            "backup left {backup_left}: {result:?}"
        );
    }
}

/// Another install set the identity up and erased it while a first creation was pending. With
/// nothing left on the Homeserver, the device with that creation starts again, at an account
/// of its own. The backup an erasure leaves there shows the other set-up: the holder goes on
/// with a provider loss (Dispatch spec 12.6).
async fn erased_meanwhile(world: &World, backup_left: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut signer = Signer::create(env.clone(), world.keyring(&alice)?, ORIGIN).await?;
    world.unreachable("POST", "/v1/enroll");
    assert!(Box::pin(signer.resume()).await.is_err());
    let mut other = Box::pin(enroll(world, &alice, ORIGIN)).await?;
    Box::pin(other.close_account(UserConfirmed::shown_and_confirmed())).await?;
    assert_eq!(other.status(), SignerStatus::Erased);
    drop(other);
    world.advance_ms(STEP_MS);
    if backup_left {
        assert_eq!(
            Box::pin(signer.resume()).await,
            Err(Refusal::FirstEnrollmentHeld.into())
        );
        drop(signer);
        let shown = Box::pin(Signer::survey_provider_loss_with_key(
            env.clone(),
            world.keyring(&alice)?,
            ORIGIN,
        ))
        .await?;
        signer = Box::pin(Signer::declare_provider_loss_with_key(
            env,
            world.keyring(&alice)?,
            KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
        ))
        .await?;
    } else {
        world.files().remove(alice.public(), SIGNER_BACKUP_PATH);
        Box::pin(signer.resume()).await?;
        assert_eq!(signer.alerts(), []);
        assert_eq!(signer.high_water()?.map(|mark| mark.version), Some(1));
    }
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    assert_eq!(doc.body().signer, signer.install_id());
    let published = world.files().identity_doc(&alice.public());
    assert_eq!(published.map(|copy| copy.hash()), Some(doc.hash()));
    Ok(())
}
