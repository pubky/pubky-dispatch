//! A first setup whose install created the account and then stopped, before or after it wrote
//! its backup: another install of the same key goes on with the account, and the first one,
//! if it comes back, finds out in every order (Dispatch account binding 3, wire 3.13).

use super::*;
use crate::Backend;
use pubky_dispatch_client::ClientError;
use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::{
    Alert, KeyRecoveryConfirmed, KeyRecoveryStop, Refusal, RestoredSigner, SignerError,
    SignerStatus, UserAction, UserConfirmed,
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
async fn test_unfinished_setup_restored_version_loses_scripted() {
    check_run(Backend::Scripted, restored_version_loses).await;
}

#[tokio::test]
async fn test_unfinished_setup_restored_version_loses_service() {
    check_run(Backend::Service, restored_version_loses).await;
}

async fn check_run(backend: Backend, flow: impl AsyncFn(&World) -> FlowResult) {
    let result = Box::pin(crate::run_here(backend, async |world: &World| {
        Box::pin(flow(world)).await
    }))
    .await;
    assert!(matches!(result, Ok(Some(_))), "{result:?}");
}

/// A restore delivers the first version from the backup of the install that created the
/// account, which another install took on before that backup was written: the other install's
/// own first version wins, and the restore ends as managed by it.
async fn restored_version_loses(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut first, mut new) = Box::pin(two_installs(world, &alice)).await?;
    for install in [&mut new, &mut first] {
        world.unreachable("PUT", "/identity");
        assert!(Box::pin(install.resume()).await.is_err());
    }
    drop(first);
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut restoring = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    assert_eq!(
        Box::pin(restoring.resume()).await,
        Err(Refusal::FirstAccountPresent.into())
    );
    world.unreachable("PUT", "/identity");
    let confirmed = UserConfirmed::shown_and_confirmed();
    assert!(Box::pin(restoring.restore(confirmed)).await.is_err());
    Box::pin(new.resume()).await?;
    assert_eq!(
        Box::pin(restoring.resume()).await,
        Err(SignerError::NotNamed {
            install: new.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut new, &mut restoring)).await
}

#[tokio::test]
async fn test_unfinished_setup_role_calls_scripted() {
    check_role_calls(Backend::Scripted).await;
}

#[tokio::test]
async fn test_unfinished_setup_role_calls_service() {
    check_role_calls(Backend::Service).await;
}

async fn check_role_calls(backend: Backend) {
    for own in [true, false] {
        check_run(backend, async |world: &World| {
            Box::pin(role_call_restores(world, own)).await
        })
        .await;
        check_run(backend, async |world: &World| {
            Box::pin(role_call_loses(world, own)).await
        })
        .await;
        check_run(backend, async |world: &World| {
            Box::pin(role_call_with_nothing_left(world, own)).await
        })
        .await;
    }
}

/// `Signer::restore_own` with the signer ID `own`, or else `Signer::take_over_signing`.
async fn sign_here(
    world: &World,
    alice: &TestIdentity,
    store: &Arc<MemoryStore>,
    own: Option<[u8; 16]>,
) -> Result<Result<RestoredSigner, SignerError>, Box<dyn std::error::Error>> {
    let env = world.signer_env(alice, store.clone())?;
    let (keyring, action) = (world.keyring(alice)?, UserAction::started());
    Ok(match own {
        Some(id) => Box::pin(Signer::restore_own(env, keyring, id, action)).await,
        None => Box::pin(Signer::take_over_signing(env, keyring, action)).await,
    })
}

/// The app's own call goes on with the first version its install never delivered, and only
/// with that install's; the user's take-over with any install's.
async fn role_call_restores(world: &World, own: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut first = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    world.unreachable("PUT", "/identity");
    assert!(Box::pin(first.resume()).await.is_err());
    let install = first.install_id();
    let store = Arc::new(MemoryStore::new());
    if own {
        let refused = sign_here(world, &alice, &store, Some([9; 16])).await?;
        assert_eq!(refused.unwrap_err(), SignerError::NotNamed { install });
    }
    let restored = sign_here(world, &alice, &store, own.then_some(install)).await?;
    let mut new = restored?.signer;
    let doc = new.identity_doc()?.ok_or("missing restored version")?;
    assert_eq!((doc.version(), doc.generation()), (2, 1));
    let stopped = Box::pin(first.resume()).await;
    let install = new.install_id();
    assert_eq!(stopped, Err(SignerError::NotNamed { install }));
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

/// Another install's own first version arrives while the call's delivery of the lost one is on
/// its way: the call ends as managed by it, and the user's take-over goes on from its backup.
async fn role_call_loses(world: &World, own: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut lost, mut other) = Box::pin(two_installs(world, &alice)).await?;
    for install in [&mut other, &mut lost] {
        world.unreachable("PUT", "/identity");
        assert!(Box::pin(install.resume()).await.is_err());
    }
    let (kept, install) = (lost.install_id(), other.install_id());
    let store = Arc::new(MemoryStore::new());
    world.hold_back_next("PUT", "/identity");
    let call = sign_here(world, &alice, &store, own.then_some(kept));
    let wins = async {
        while world.held_back_now() == 0 {
            tokio::task::yield_now().await;
        }
        let won = Box::pin(other.resume()).await;
        world.let_go();
        won
    };
    let both = futures_util::future::join(Box::pin(call), wins);
    let raced = tokio::time::timeout(std::time::Duration::from_secs(15), both).await;
    world.let_go();
    let (refused, won) = raced?;
    won?;
    let managed = SignerError::NotNamed { install };
    assert_eq!(refused?.unwrap_err(), managed);
    let env = world.signer_env(&alice, store.clone())?;
    let signer = Signer::open(env, world.keyring(&alice)?).await?;
    assert_eq!(signer.alerts(), [Alert::ManagedByOtherInstall { install }]);
    drop(signer);
    let refused = sign_here(world, &alice, &store, Some(kept)).await?;
    assert_eq!(refused.unwrap_err(), managed);
    let enrolled = world.enrollments_sent();
    let mut new = sign_here(world, &alice, &store, None).await??.signer;
    // Going on with the key alone would enroll.
    assert_eq!(world.enrollments_sent(), enrolled);
    let install = new.install_id();
    let stopped = Box::pin(other.set_record_max_age(Some(60))).await;
    assert_eq!(stopped.err(), Some(SignerError::NotNamed { install }));
    Box::pin(one_signs(world, &alice, &mut new, &mut other)).await
}

/// With no backup and nothing published, neither call has anything to go on from, at each try.
/// `Signer::create` with the same key takes the account on.
async fn role_call_with_nothing_left(world: &World, own: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut first = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    world.unreachable("PUT", "/identity");
    assert!(Box::pin(first.resume()).await.is_err());
    let kept = own.then_some(first.install_id());
    let found = Arc::new(MemoryStore::new());
    let env = world.signer_env(&alice, found.clone())?;
    let mut signer = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    assert_eq!(
        Box::pin(signer.resume()).await,
        Err(Refusal::FirstAccountPresent.into())
    );
    drop(signer);
    world.files().remove(alice.public(), SIGNER_BACKUP_PATH);
    let empty = Arc::new(MemoryStore::new());
    // Only the store whose first setup found the account knows a service to ask.
    for (store, stop) in [
        (&found, KeyRecoveryStop::NotServing),
        (&empty, KeyRecoveryStop::NoCopy),
    ] {
        for _ in 0..2 {
            let refused = sign_here(world, &alice, store, kept).await?;
            assert_eq!(refused.unwrap_err(), Refusal::KeyRecovery(stop).into());
        }
    }
    let env = world.signer_env(&alice, empty)?;
    let mut new = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    Box::pin(new.resume()).await?;
    let install = new.install_id();
    let stopped = Box::pin(first.resume()).await;
    assert_eq!(stopped, Err(SignerError::NotNamed { install }));
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

#[tokio::test]
async fn test_unfinished_setup_after_a_service_key_change() {
    check_run(Backend::Service, taken_on_under_a_new_key).await;
    check_run(Backend::Service, taken_on_with_a_delivery_under_way).await;
}

/// An unfinished account is taken on after its service changed its key, and its document
/// names the new one. The install that created it ends as managed.
async fn taken_on_under_a_new_key(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut first, mut new) = Box::pin(two_installs(world, &alice)).await?;
    let key = world.change_service_key(ORIGIN).await?;
    Box::pin(new.resume()).await?;
    let doc = new.identity_doc()?.ok_or("missing first version")?;
    assert_eq!(doc.inbox().service_key, key);
    assert_eq!(
        Box::pin(first.resume()).await,
        Err(SignerError::NotNamed {
            install: new.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

/// [`taken_on_under_a_new_key`], where the install that created the account wrote its backup
/// after the other one enrolled, and delivers its version, naming the earlier key, last.
async fn taken_on_with_a_delivery_under_way(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut first, mut new) = Box::pin(two_installs(world, &alice)).await?;
    world.change_service_key(ORIGIN).await?;
    for install in [&mut new, &mut first] {
        world.unreachable("PUT", "/identity");
        assert!(Box::pin(install.resume()).await.is_err());
    }
    // The version that won isn't known until it is published.
    assert!(matches!(
        Box::pin(first.resume()).await,
        Err(SignerError::Dispatch(
            ClientError::BadServiceSignature { .. }
        ))
    ));
    Box::pin(new.resume()).await?;
    assert_eq!(
        Box::pin(first.resume()).await,
        Err(SignerError::NotNamed {
            install: new.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

#[tokio::test]
async fn test_unfinished_setup_after_the_winner_left_the_service_scripted() {
    check_run(Backend::Scripted, winner_left_the_service).await;
}

#[tokio::test]
async fn test_unfinished_setup_after_the_winner_left_the_service_service() {
    check_run(Backend::Service, winner_left_the_service).await;
}

/// The new install won while the first one's delivery was under way, and has declared the
/// service lost since. What answers there now can't sign for it, so only the document
/// published for the next service shows the first install who signs.
async fn winner_left_the_service(world: &World) -> FlowResult {
    const NEXT: &str = "https://next.example";
    let alice = world.identity("alice")?;
    let (mut first, mut new) = Box::pin(two_installs(world, &alice)).await?;
    world.add_dispatch(NEXT, &[&alice]).await?;
    for install in [&mut new, &mut first] {
        world.unreachable("PUT", "/identity");
        assert!(Box::pin(install.resume()).await.is_err());
    }
    Box::pin(new.resume()).await?;
    world.lose_dispatch(ORIGIN);
    let unsigned = |status| {
        Err(SignerError::Dispatch(ClientError::BadServiceSignature {
            status,
        }))
    };
    // The document published for the lost service leaves its delivery open.
    world.refuse("PUT", "/identity", 502, "unavailable");
    assert_eq!(Box::pin(first.resume()).await, unsigned(502));
    let confirmed = UserConfirmed::shown_and_confirmed();
    let next = Box::pin(new.declare_provider_loss(NEXT, confirmed)).await?;
    assert_eq!((next.generation(), next.inbox().url.as_str()), (2, NEXT));
    world.refuse("PUT", "/identity", 502, "unavailable");
    assert_eq!(
        Box::pin(first.resume()).await,
        Err(SignerError::NotNamed {
            install: new.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut new, &mut first)).await
}

#[tokio::test]
async fn test_finished_setup_is_found_after_a_service_key_change() {
    for files_left in [true, false] {
        let result = Box::pin(crate::run_here(Backend::Service, async |world: &World| {
            Box::pin(finished_under_an_earlier_key(world, files_left)).await
        }))
        .await;
        assert!(
            matches!(result, Ok(Some(_))),
            "files left {files_left}: {result:?}"
        );
    }
}

/// An account whose first setup is finished still answers under the key its document names
/// once its service changed that: a new install finds the account, with the document and the
/// backup on the Homeserver or gone, and signs nothing for it.
async fn finished_under_an_earlier_key(world: &World, files_left: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut pending = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    world.unreachable("POST", "/v1/enroll");
    assert!(Box::pin(pending.resume()).await.is_err());
    let mut other = Box::pin(enroll(world, &alice, ORIGIN)).await?;
    let served = other.identity_doc()?.ok_or("missing first version")?;
    world.change_service_key(ORIGIN).await?;
    if !files_left {
        for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
            world.files().remove(alice.public(), path);
        }
    }
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut new = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;
    for _ in 0..2 {
        let enrollments = world.enrollments_sent();
        assert_eq!(
            Box::pin(new.resume()).await,
            Err(Refusal::FirstAccountPresent.into())
        );
        assert_eq!(world.enrollments_sent(), enrollments);
        assert_eq!(new.status(), SignerStatus::FirstAccountPresent);
        assert_eq!(new.identity_doc()?, None);
        let held = Box::pin(pending.resume()).await;
        assert!(held.is_err(), "{held:?}");
        assert_eq!(pending.identity_doc()?, None);
    }
    assert_eq!(pending.status(), SignerStatus::FirstEnrollmentHeld);
    Box::pin(other.set_record_max_age(Some(60))).await?;
    let next = other.identity_doc()?.ok_or("missing second version")?;
    assert_eq!(next.version(), served.version() + 1);
    assert_eq!(next.inbox().service_key, served.inbox().service_key);
    // The restore bound to the pending creation can't check the service's answer any more:
    // it comes under the key the account keeps.
    let survey = Box::pin(pending.survey_first_enrollment_restore(ORIGIN)).await;
    let stop = Refusal::KeyRecovery(KeyRecoveryStop::DispatchCopy);
    assert_eq!(survey.err(), Some(stop.into()));
    if files_left {
        let confirmed = UserConfirmed::shown_and_confirmed();
        let restored = Box::pin(pending.restore(confirmed)).await?;
        assert_eq!(restored.body().signer, pending.install_id());
        assert_eq!(pending.status(), SignerStatus::Signing);
    }
    Ok(())
}

#[tokio::test]
async fn test_unfinished_setup_of_a_provider_loss_scripted() {
    check_run(Backend::Scripted, taken_on_from_a_provider_loss).await;
    check_run(Backend::Scripted, taken_on_from_a_provider_loss_and_used).await;
}

#[tokio::test]
async fn test_unfinished_setup_of_a_provider_loss_service() {
    check_run(Backend::Service, taken_on_from_a_provider_loss).await;
    check_run(Backend::Service, taken_on_from_a_provider_loss_and_used).await;
}

/// A provider loss enrolled at another service and stopped, and the Homeserver lost its
/// files: nothing there tells the account from a first setup's, so a new install takes it on
/// (docs/known-issues.md). Returns the install that declared the loss, and the new one.
async fn provider_loss_taken_on(world: &World, alice: &TestIdentity) -> Installs {
    const NEXT: &str = "https://next.example";
    world.add_dispatch(ORIGIN, &[alice]).await?;
    world.add_dispatch(NEXT, &[alice]).await?;
    let mut declaring = Box::pin(enroll(world, alice, ORIGIN)).await?;
    world.lose_dispatch(ORIGIN);
    world.unreachable("PUT", "/identity");
    let confirmed = UserConfirmed::shown_and_confirmed();
    assert!(
        Box::pin(declaring.declare_provider_loss(NEXT, confirmed))
            .await
            .is_err()
    );
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        world.files().remove(alice.public(), path);
    }
    let env = world.signer_env(alice, Arc::new(MemoryStore::new()))?;
    let mut new = Signer::create(env, world.keyring(alice)?, NEXT).await?;
    Box::pin(new.resume()).await?;
    let first = new.identity_doc()?.ok_or("missing first version")?;
    assert_eq!((first.version(), first.generation()), (1, 1));
    Ok((declaring, new))
}

/// Only one signs: the version of the install that declared the loss starts the next
/// generation, so it takes over if that install comes back.
async fn taken_on_from_a_provider_loss(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut declaring, mut new) = Box::pin(provider_loss_taken_on(world, &alice)).await?;
    Box::pin(declaring.resume()).await?;
    assert_eq!(
        Box::pin(new.set_record_max_age(Some(60))).await,
        Err(SignerError::NotNamed {
            install: declaring.install_id()
        })
    );
    let next = declaring.identity_doc()?.ok_or("missing next version")?;
    assert_eq!(next.generation(), 2);
    Box::pin(one_signs(world, &alice, &mut declaring, &mut new)).await
}

/// [`taken_on_from_a_provider_loss`], once the new install has signed up to the version of
/// the install that declared the loss: the new one goes on.
async fn taken_on_from_a_provider_loss_and_used(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let (mut declaring, mut new) = Box::pin(provider_loss_taken_on(world, &alice)).await?;
    Box::pin(new.set_record_max_age(Some(60))).await?;
    assert_eq!(
        Box::pin(declaring.resume()).await,
        Err(SignerError::NotNamed {
            install: new.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut new, &mut declaring)).await
}

#[tokio::test]
async fn test_unfinished_setup_refuses_a_provider_loss_scripted() {
    check_run(Backend::Scripted, refused_a_later_provider_loss).await;
}

#[tokio::test]
async fn test_unfinished_setup_refuses_a_provider_loss_service() {
    check_run(Backend::Service, refused_a_later_provider_loss).await;
}

/// [`taken_on_from_a_provider_loss`], where the lost generation wasn't the first: the
/// account the new install took on is at generation 1, so it takes no version of generation
/// 3. The install that declared the loss declares it at another service.
async fn refused_a_later_provider_loss(world: &World) -> FlowResult {
    const SERVICES: [&str; 3] = [
        "https://second.example",
        "https://third.example",
        "https://fourth.example",
    ];
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    for origin in SERVICES {
        world.add_dispatch(origin, &[&alice]).await?;
    }
    let confirmed = UserConfirmed::shown_and_confirmed;
    let mut declaring = Box::pin(enroll(world, &alice, ORIGIN)).await?;
    world.lose_dispatch(ORIGIN);
    Box::pin(declaring.declare_provider_loss(SERVICES[0], confirmed())).await?;
    world.lose_dispatch(SERVICES[0]);
    world.unreachable("PUT", "/identity");
    assert!(
        Box::pin(declaring.declare_provider_loss(SERVICES[1], confirmed()))
            .await
            .is_err()
    );
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        world.files().remove(alice.public(), path);
    }
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut new = Signer::create(env, world.keyring(&alice)?, SERVICES[1]).await?;
    Box::pin(new.resume()).await?;
    let refused = Box::pin(declaring.resume()).await;
    assert!(
        matches!(refused, Err(SignerError::Alarm(Alert::Rollback { .. }))),
        "{refused:?}"
    );
    let origin = SERVICES[1].to_owned();
    assert_eq!(declaring.status(), SignerStatus::RecoveryRefused { origin });
    let next = Box::pin(declaring.declare_provider_loss(SERVICES[2], confirmed())).await?;
    assert_eq!(next.generation(), 3);
    assert_eq!(
        Box::pin(new.set_record_max_age(Some(60))).await,
        Err(SignerError::NotNamed {
            install: declaring.install_id()
        })
    );
    Box::pin(one_signs(world, &alice, &mut declaring, &mut new)).await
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
