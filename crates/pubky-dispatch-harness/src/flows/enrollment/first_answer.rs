//! An interrupted first creation goes on by itself, and one overtaken by another set-up ends
//! in a restore the user confirms (Dispatch account binding 3).

use super::*;
use crate::Backend;
use pubky_dispatch_client::ClientError;
use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
use pubky_dispatch_signer::{
    Alert, KeyRecoveryConfirmed, KeyRecoveryStop, Refusal, SignerError, SignerStatus, UserConfirmed,
};

#[tokio::test]
async fn test_first_enrollment_unchecked_answer_scripted() {
    check_unchecked_answer(Backend::Scripted).await;
}

#[tokio::test]
async fn test_first_enrollment_unchecked_answer_service() {
    check_unchecked_answer(Backend::Service).await;
}

async fn check_unchecked_answer(backend: Backend) {
    for (method, path) in [("GET", "/account"), ("POST", "/v1/enroll")] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(unchecked_answer(world, method, path)).await
        }))
        .await;
        assert!(matches!(result, Ok(Some(_))), "{path}: {result:?}");
    }
}

/// An intermediary answers in the service's place, once: the next call finishes the set-up.
async fn unchecked_answer(world: &World, method: &str, path: &str) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut signer = Signer::create(env.clone(), world.keyring(&alice)?, ORIGIN).await?;
    world.refuse(method, path, 502, "unavailable");
    assert!(matches!(
        Box::pin(signer.resume()).await,
        Err(SignerError::Dispatch(ClientError::BadServiceSignature {
            status: 502
        }))
    ));
    drop(signer);
    let mut signer = Signer::open(env, world.keyring(&alice)?).await?;
    Box::pin(signer.resume()).await?;
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert_eq!(world.enrollments_sent(), 1);
    let doc = signer.identity_doc()?.ok_or("missing first document")?;
    assert_eq!(
        (doc.version(), doc.generation(), doc.body().signer),
        (1, 1, signer.install_id())
    );
    Ok(())
}

#[tokio::test]
async fn test_first_enrollment_overtaken_scripted() {
    check_overtaken(Backend::Scripted).await;
}

#[tokio::test]
async fn test_first_enrollment_overtaken_service() {
    check_overtaken(Backend::Service).await;
}

/// Where another install set the identity up while the first creation was pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Overtaken {
    HereWithBackup,
    HereWithoutFiles,
    /// As without files, and the service then lost the account: its mark is what is left.
    HereMarkOnly,
    AtAnotherService,
}

/// At an account another install set up, the service answers an expired creation `changed`:
/// it judges the account before the expiry. The scripted Dispatch judges the expiry first and
/// answers `expired`, so the two expired cases with an account cover discovery showing that
/// account on the scripted Dispatch only. With the mark alone both answer `expired`.
async fn check_overtaken(backend: Backend) {
    for (by, expired) in [
        (Overtaken::HereWithBackup, false),
        (Overtaken::HereWithBackup, true),
        (Overtaken::HereWithoutFiles, false),
        (Overtaken::HereWithoutFiles, true),
        (Overtaken::HereMarkOnly, true),
        // The original service holds nothing: only an expired creation shows it.
        (Overtaken::AtAnotherService, true),
    ] {
        let result = Box::pin(crate::run_here(backend, async |world: &World| {
            Box::pin(overtaken(world, by, expired)).await
        }))
        .await;
        assert!(
            matches!(result, Ok(Some(_))),
            "{by:?}, expired {expired}: {result:?}"
        );
    }
}

async fn overtaken(world: &World, by: Overtaken, expired: bool) -> FlowResult {
    const ELSEWHERE: &str = "https://elsewhere.example";
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let mut signer = Signer::create(env.clone(), world.keyring(&alice)?, ORIGIN).await?;
    let install = signer.install_id();
    world.unreachable("POST", "/v1/enroll");
    assert!(Box::pin(signer.resume()).await.is_err());
    drop(signer);
    let origin = if by == Overtaken::AtAnotherService {
        world.add_dispatch(ELSEWHERE, &[&alice]).await?;
        ELSEWHERE
    } else {
        ORIGIN
    };
    let other = Box::pin(enroll(world, &alice, origin)).await?;
    let serving = other.identity_doc()?.ok_or("missing serving document")?;
    if matches!(by, Overtaken::HereWithoutFiles | Overtaken::HereMarkOnly) {
        world.files().remove(alice.public(), SIGNER_BACKUP_PATH);
        world.files().remove(alice.public(), IDENTITY_PATH);
    }
    if by == Overtaken::HereMarkOnly {
        world.lose_account(ORIGIN, &alice).await?;
    }
    if expired {
        world.advance_ms(301_000);
    }

    // Found, and nothing signed over it: the user decides whether this install takes over.
    let mut signer = Signer::open(env.clone(), world.keyring(&alice)?).await?;
    let enrollments = world.enrollments_sent();
    assert_eq!(
        Box::pin(signer.resume()).await,
        Err(Refusal::FirstEnrollmentHeld.into())
    );
    drop(signer);
    let mut signer = Signer::open(env.clone(), world.keyring(&alice)?).await?;
    assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
    let sent = world.requests_sent();
    assert_eq!(
        Box::pin(signer.run_due()).await.unwrap_err(),
        Refusal::FirstEnrollmentHeld.into()
    );
    assert_eq!(world.requests_sent(), sent);
    assert_eq!(world.enrollments_sent(), enrollments);

    let confirmed = UserConfirmed::shown_and_confirmed;
    if by == Overtaken::HereMarkOnly {
        drop(signer);
        return Box::pin(lost_after_overtaking(world, &alice, env)).await;
    }
    if by == Overtaken::HereWithoutFiles {
        assert_eq!(
            Box::pin(signer.restore(confirmed())).await.unwrap_err(),
            Refusal::NoBackup.into()
        );
        assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
        let shown = signer.survey_key_recovery().await?;
        assert_eq!((shown.origin.as_str(), shown.version), (ORIGIN, 1));
        let accepted = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        Box::pin(signer.restore(accepted)).await?;
    } else {
        Box::pin(signer.restore(confirmed())).await?;
    }
    assert_eq!(signer.status(), SignerStatus::Signing);
    // The backup it had to do without is written again.
    let rewritten: &[Alert] = match by {
        Overtaken::HereWithoutFiles => &[Alert::BackupMissing],
        Overtaken::HereWithBackup | Overtaken::HereMarkOnly | Overtaken::AtAnotherService => &[],
    };
    assert_eq!(signer.alerts(), rewritten);
    let doc = signer.identity_doc()?.ok_or("missing restored document")?;
    assert_eq!(
        (doc.version(), doc.generation(), doc.body().signer),
        (
            serving.version() + 1,
            serving.generation(),
            signer.install_id()
        )
    );
    assert_ne!(signer.install_id(), install);
    assert_eq!(doc.inbox(), serving.inbox());
    let published = world.files().identity_doc(&alice.public());
    assert_eq!(published.map(|copy| copy.hash()), Some(doc.hash()));
    Ok(())
}

/// With only the mark left there is nothing to restore from: the holder of the identity key
/// goes on at another service, with a provider loss (Dispatch spec 12.6).
async fn lost_after_overtaking(
    world: &World,
    alice: &TestIdentity,
    env: pubky_dispatch_signer::SignerEnv,
) -> FlowResult {
    const NEXT: &str = "https://next.example";
    let mut signer = Signer::open(env.clone(), world.keyring(alice)?).await?;
    assert_eq!(
        Box::pin(signer.restore(UserConfirmed::shown_and_confirmed()))
            .await
            .unwrap_err(),
        Refusal::NoBackup.into()
    );
    assert_eq!(
        Box::pin(signer.survey_key_recovery()).await.unwrap_err(),
        Refusal::KeyRecovery(KeyRecoveryStop::NotServing).into()
    );
    assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
    drop(signer);
    world.add_dispatch(NEXT, &[alice]).await?;
    let shown = Box::pin(Signer::survey_provider_loss_with_key(
        env.clone(),
        world.keyring(alice)?,
        NEXT,
    ))
    .await?;
    let signer = Box::pin(Signer::declare_provider_loss_with_key(
        env,
        world.keyring(alice)?,
        KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
    ))
    .await?;
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc()?.ok_or("missing declared document")?;
    assert_eq!(doc.inbox().url, NEXT);
    let published = world.files().identity_doc(&alice.public());
    assert_eq!(published.map(|copy| copy.hash()), Some(doc.hash()));
    Ok(())
}
