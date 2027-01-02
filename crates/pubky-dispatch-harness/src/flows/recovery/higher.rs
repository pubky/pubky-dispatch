//! A provider loss declared at a service that still serves an earlier generation than the one
//! lost (Dispatch wire 3.3): the identity recovered at another service meanwhile, lost that
//! one too, and comes back.

use super::pending::{confirmed, set_up, signs_at};
use super::*;
use crate::Backend;
use pubky_dispatch_signer::KeyRecoveryConfirmed;

/// Alice's identity goes from the first service, which serves on, to a second one and back,
/// from the signer's records or on a new device `with_the_key`. The phone followed her there,
/// the tablet was away all along: both follow her back, as any loss.
async fn back_at_the_first(world: &World, with_the_key: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (mut signer, _) = Box::pin(set_up(world, &alice)).await?;
    let store = || Arc::new(MemoryStore::new());
    let mut phone = Box::pin(join_member(world, &alice, &mut signer, "phone", store())).await?;
    let mut tablet = Box::pin(join_member(world, &alice, &mut signer, "tablet", store())).await?;
    Box::pin(signer.run_due()).await?;

    world.add_dispatch(RECOVERY_ORIGIN, &[&alice]).await?;
    let away = Box::pin(signer.declare_provider_loss(RECOVERY_ORIGIN, confirmed())).await?;
    assert_eq!(away.generation(), 2);
    world.advance_ms(STEP_MS);
    Box::pin(follow_recovery(world, &mut phone, "phone", 1)).await?;
    world.lose_dispatch(RECOVERY_ORIGIN);

    let mut signer = if with_the_key {
        drop(signer);
        let env = world.signer_env(&alice, store())?;
        let keyring = world.keyring(&alice)?;
        let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring, ORIGIN);
        let shown = KeyRecoveryConfirmed::shown_and_confirmed(&Box::pin(survey).await?, &[]);
        let keyring = world.keyring(&alice)?;
        Box::pin(Signer::declare_provider_loss_with_key(env, keyring, shown)).await?
    } else {
        Box::pin(signer.declare_provider_loss(ORIGIN, confirmed())).await?;
        signer
    };
    let back = signer.identity_doc()?.ok_or("missing document")?;
    assert_eq!((back.generation(), back.body().recovery_from), (3, Some(2)));
    assert!(back.version() > away.version());
    world.advance_ms(STEP_MS);
    Box::pin(follow_recovery(world, &mut phone, "phone", 2)).await?;
    Box::pin(follow_recovery(world, &mut tablet, "tablet", 2)).await?;
    Box::pin(signs_at(world, &alice, &mut signer, ORIGIN)).await
}

async fn check(backend: Backend) {
    for with_the_key in [false, true] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(back_at_the_first(world, with_the_key)).await
        }))
        .await;
        crate::flows::assert_run_ok(backend, result, format!("{with_the_key}"));
    }
}

#[tokio::test]
async fn test_provider_loss_back_at_a_service_generations_behind_scripted() {
    check(Backend::Scripted).await;
}

#[tokio::test]
async fn test_provider_loss_back_at_a_service_generations_behind_service() {
    check(Backend::Service).await;
}
