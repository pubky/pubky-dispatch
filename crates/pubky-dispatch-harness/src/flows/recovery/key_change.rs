//! An account that hasn't followed a service key change (Dispatch spec 12.5), and that the
//! service refuses: fail-stopped, bounded by its mark, or staged. The service signs the
//! account discovery with its newest key, and `GET /apps`' refusal with the key the account
//! still has (Dispatch wire 7.3). A holder of the identity key alone goes on all the same
//! (Dispatch spec 12.8).

use std::sync::Arc;

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::{Credentials, DispatchClient};
use pubky_dispatch_client::store::{MemoryStore, StateStore};
use pubky_dispatch_client::testing::TestIdentity;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::{
    KeyRecoveryConfirmed, KeyRecoveryStop, Refusal, Signer, SignerEnv, SignerError, SignerStatus,
};

use super::super::enrollment::enroll;
use super::{ORIGIN, STEP_MS};
use crate::world::AccountSnapshot;
use crate::{Backend, FlowResult, World};

/// Why the service refuses the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Its state is behind its mark.
    Failing,
    /// A restore took it back to before its first document, behind a mark that records a head.
    Bounded,
    /// It never took its first document.
    Staged,
}

const STATES: [State; 3] = [State::Failing, State::Bounded, State::Staged];

/// alice's account as `state` starts: serving, but for a staged one; and for a bounded one,
/// what the service held before its first document.
async fn account(
    world: &World,
    state: State,
) -> Result<(TestIdentity, Option<AccountSnapshot>), Box<dyn std::error::Error>> {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    if state == State::Failing {
        drop(Box::pin(enroll(world, &alice, ORIGIN)).await?);
        return Ok((alice, None));
    }
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut signer = Box::pin(Signer::create(env, world.keyring(&alice)?, ORIGIN)).await?;
    // Its first document doesn't arrive.
    world.unreachable("PUT", "/identity");
    assert!(Box::pin(signer.resume()).await.is_err());
    assert_eq!(world.faults_left(), 0);
    if state == State::Staged {
        return Ok((alice, None));
    }
    let before = Box::pin(world.snapshot_account(ORIGIN, &alice)).await?;
    Box::pin(signer.resume()).await?;
    assert_eq!(signer.status(), SignerStatus::Signing);
    world.advance_ms(STEP_MS);
    Ok((alice, Some(before)))
}

/// The operator changes the service key, and the account comes to `state` without having
/// followed: its refusal verifies under the key it still has alone. Returns the new key.
async fn refused_under_its_key(
    world: &World,
    alice: &TestIdentity,
    state: State,
    before: Option<AccountSnapshot>,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let client = |key: Option<[u8; 32]>| {
        DispatchClient::new(
            ORIGIN,
            alice.public(),
            Credentials::Signer {
                identity: alice.public(),
                key: Arc::new(IdentityKey::from_secret(alice.key().secret_bytes())),
            },
            key,
            world.transport(),
            world.clock().clone(),
        )
    };
    let shown = client(None)?.observe_account().await?;
    let earlier = shown.body().service_key;
    let created = shown.body().created.ok_or("the account has no creation")?;
    let newest = world.change_service_key(ORIGIN).await?;
    match (state, before) {
        (State::Failing, _) => world.restore_behind_mark(ORIGIN, alice).await?,
        (State::Bounded, Some(before)) => {
            Box::pin(world.restore_account(ORIGIN, alice, before)).await?;
        }
        _ => {}
    }
    let shown = client(None)?.observe_account().await?;
    assert_eq!(shown.body().service_key, newest);
    let refusal = async |key| -> Result<Option<ClientError>, ClientError> {
        let client = client(Some(key))?.with_account_created(created)?;
        Ok(client.apps().await.err())
    };
    let code = match state {
        State::Staged => ErrorCode::Staged,
        _ => ErrorCode::RecoveryRequired,
    };
    let checked = refusal(earlier).await?.ok_or("the account is served")?;
    assert_eq!(checked.code(), Some(code), "{state:?}: {checked:?}");
    assert_eq!(
        refusal(newest).await?,
        Some(ClientError::BadServiceSignature { status: 503 })
    );
    Ok(newest)
}

/// A new device's store, and the environment on it.
fn new_device(
    world: &World,
    alice: &TestIdentity,
) -> Result<(Arc<MemoryStore>, SignerEnv), Box<dyn std::error::Error>> {
    let store = Arc::new(MemoryStore::new());
    let env = world.signer_env(alice, store.clone())?;
    Ok((store, env))
}

fn stopped(stop: KeyRecoveryStop) -> SignerError {
    SignerError::Refused(Refusal::KeyRecovery(stop))
}

/// The Homeserver loses what the signer wrote there: no copy names the earlier key.
fn lose_files(world: &World, alice: &TestIdentity) {
    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        world.files().remove(alice.public(), path);
    }
}

/// A provider loss with the key alone, declared at the same service, goes through: the next
/// generation names the service's newest key, and the new device signs on.
async fn lost_in_place(world: &World, alice: &TestIdentity, newest: [u8; 32]) -> FlowResult {
    let (_, env) = new_device(world, alice)?;
    let shown = Box::pin(Signer::survey_provider_loss_with_key(
        env.clone(),
        world.keyring(alice)?,
        ORIGIN,
    ))
    .await?;
    assert_eq!(shown.service_key, newest);
    let mut signer = Box::pin(Signer::declare_provider_loss_with_key(
        env,
        world.keyring(alice)?,
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    ))
    .await?;
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc()?.ok_or("no recovered document")?;
    assert_eq!(doc.inbox().service_key, newest);
    assert!(doc.generation() > shown.generation);
    let next = Box::pin(signer.set_record_max_age(Some(3_600))).await?;
    assert_eq!(next.version(), doc.version() + 1);
    Ok(())
}

async fn on_the_service(flow: impl AsyncFn(&World) -> FlowResult) {
    let run = Box::pin(crate::run_here(Backend::Service, flow)).await;
    assert!(run.is_ok(), "{run:?}");
}

#[tokio::test]
async fn test_key_only_survey_and_loss_at_an_account_behind_a_key_change() {
    // The Homeserver's copy, or the backup alone at a staged account, names the earlier key,
    // so the refusal is checked: the survey says the account isn't served, not that the
    // service gives no answer for now, and the provider loss it leads to goes through.
    for state in STATES {
        on_the_service(async |world: &World| {
            let (alice, before) = Box::pin(account(world, state)).await?;
            let newest = Box::pin(refused_under_its_key(world, &alice, state, before)).await?;
            let (_, env) = new_device(world, &alice)?;
            let survey =
                Box::pin(Signer::survey_key_recovery_new(env, world.keyring(&alice)?)).await;
            assert_eq!(
                survey.err(),
                Some(stopped(KeyRecoveryStop::NotServing)),
                "{state:?}"
            );
            Box::pin(lost_in_place(world, &alice, newest)).await
        })
        .await;
    }
}

#[tokio::test]
async fn test_key_only_survey_and_loss_with_no_copy_of_the_earlier_key() {
    // No copy names the key the account still has: nothing checks the refusal, the survey
    // stops rather than have the user try again for ever, and the provider loss goes through
    // all the same, since the service's account discovery verifies.
    for state in STATES {
        on_the_service(async |world: &World| {
            let (alice, before) = Box::pin(account(world, state)).await?;
            let newest = Box::pin(refused_under_its_key(world, &alice, state, before)).await?;
            lose_files(world, &alice);
            let (_, env) = new_device(world, &alice)?;
            let survey = Box::pin(Signer::survey_key_recovery_new_at(
                env,
                world.keyring(&alice)?,
                ORIGIN,
            ))
            .await;
            assert_eq!(
                survey.err(),
                Some(stopped(KeyRecoveryStop::DispatchCopy)),
                "{state:?}"
            );
            Box::pin(lost_in_place(world, &alice, newest)).await
        })
        .await;
    }
}

#[tokio::test]
async fn test_key_only_recovery_confirmed_before_a_key_change_stops() {
    // The user confirmed a recovery while the account was served. Then the service changed its
    // key and the account came to be refused: the recovery stops, with nothing kept on the
    // new device, and the provider loss goes through.
    for state in [State::Failing, State::Bounded] {
        on_the_service(async |world: &World| {
            let (alice, before) = Box::pin(account(world, state)).await?;
            world.files().remove(alice.public(), SIGNER_BACKUP_PATH);
            let (store, env) = new_device(world, &alice)?;
            let shown = Box::pin(Signer::survey_key_recovery_new(
                env.clone(),
                world.keyring(&alice)?,
            ))
            .await?;
            let newest = Box::pin(refused_under_its_key(world, &alice, state, before)).await?;
            let recovered = Box::pin(Signer::restore_new(
                env,
                world.keyring(&alice)?,
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            ))
            .await;
            assert_eq!(
                recovered.err(),
                Some(stopped(KeyRecoveryStop::NotServing)),
                "{state:?}"
            );
            let kept = store.scan(
                &pubky_dispatch_signer::state::signer_namespace(&alice.public()),
                b"",
                None,
                64,
            )?;
            assert!(kept.is_empty(), "{state:?}: {kept:?}");
            Box::pin(lost_in_place(world, &alice, newest)).await
        })
        .await;
    }
}
