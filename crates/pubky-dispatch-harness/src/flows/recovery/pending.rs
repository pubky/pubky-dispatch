//! A recovery that stopped half way, and a service that was away meanwhile, changed its key,
//! or no longer has the account (Dispatch spec 12.5, 12.6, 12.8; account binding 3); and an
//! install that comes back after another one started its lost account again. In every case the
//! holder of the identity key goes on, or stops and recovers another way.

use super::*;
use crate::Backend;
use crate::parties::Asking;
use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore};
use pubky_dispatch_client::testing::TestIdentity;
use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::{
    Alert, IdentityKeyring, KeyRecoveryConfirmed, KeyRecoveryStop, Refusal, SignerEnv, SignerError,
    UserAction,
};

type Failure = Box<dyn std::error::Error>;

/// How long the service is away: longer than an observation is valid (Dispatch account
/// binding 2.2).
const AWAY_MS: u64 = 10 * 60_000;

pub(super) fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

fn stopped(stop: KeyRecoveryStop) -> SignerError {
    SignerError::Refused(Refusal::KeyRecovery(stop))
}

/// Alice's signer at [`ORIGIN`], on a store of its own, which is returned too.
pub(super) async fn set_up(
    world: &World,
    alice: &TestIdentity,
) -> Result<(Signer, SignerEnv), Failure> {
    let env = world.signer_env(alice, Arc::new(MemoryStore::new()))?;
    let mut signer = Signer::create(env.clone(), world.keyring(alice)?, ORIGIN).await?;
    Box::pin(signer.resume()).await?;
    world.advance_ms(STEP_MS);
    Ok((signer, env))
}

/// `signer` signs for alice at `origin`: its version is published, and the next one is
/// delivered there.
pub(super) async fn signs_at(
    world: &World,
    alice: &TestIdentity,
    signer: &mut Signer,
    origin: &str,
) -> FlowResult {
    assert_eq!(signer.status(), SignerStatus::Signing);
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    assert_eq!(doc.inbox().url, origin);
    assert_eq!(doc.body().signer, signer.install_id());
    let published = world.files().identity_doc(&alice.public());
    assert_eq!(published.map(|copy| copy.hash()), Some(doc.hash()));
    let next = Box::pin(signer.set_record_max_age(Some(3_600))).await?;
    assert_eq!(next.version(), doc.version() + 1);
    Ok(())
}

/// How the provider loss is declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Declared {
    /// From the install's records, at another service.
    FromRecords,
    /// From the install's records, at the same service, which lost the account but not its
    /// mark: the enrollment takes the mark over.
    AtTheMark,
    /// With the key alone, on a new store, building on the Homeserver's copy.
    WithTheKey,
    /// With the key alone and no copy anywhere.
    WithNothingElse,
}

/// A request a provider loss sends: its method, the end of its path, and how many like it
/// were sent before.
type Step = (String, String, usize);

/// The requests sent since the first `before` ones.
fn steps_since(world: &World, before: usize) -> Vec<Step> {
    let mut steps: Vec<Step> = Vec::new();
    let lines = world.trace().lines;
    let sent = lines
        .iter()
        .map(|line| line.label.as_str())
        .filter(|label| !label.starts_with("outcome "));
    for label in sent.skip(before) {
        let mut parts = label.rsplit(' ');
        let path = parts.next().unwrap_or_default();
        let method = parts.next().unwrap_or_default().to_owned();
        let end = path.rfind('/').map_or(path, |at| &path[at..]).to_owned();
        let like = |step: &&Step| step.0 == method && step.1 == end;
        let earlier = steps.iter().filter(like).count();
        steps.push((method, end, earlier));
    }
    steps
}

/// The service goes away for ten minutes at a step of the provider loss, before the request
/// arrives or, `true`, before its answer does. Returns the requests the declaration sent.
async fn away_during_a_loss(
    world: &World,
    declared: Declared,
    away: Option<(&Step, bool)>,
) -> Result<Vec<Step>, Failure> {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (mut signer, mut env) = Box::pin(set_up(world, &alice)).await?;
    // An app the recovery's version lists: the service stages admission for it.
    let asking = Asking::new(world.app_keys(&alice, "phone")?)?;
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    Box::pin(signer.approve(review)).await?;
    let origin = if declared == Declared::AtTheMark {
        world.lose_account(ORIGIN, &alice).await?;
        ORIGIN
    } else {
        world.lose_dispatch(ORIGIN);
        world.add_dispatch(RECOVERY_ORIGIN, &[&alice]).await?;
        RECOVERY_ORIGIN
    };
    let fail = || match away {
        Some(((method, path, _), true)) => world.lose_answer(method, path),
        Some(((method, path, after), false)) => world.unreachable_after(method, path, *after),
        None => {}
    };
    let mut again = None;
    let before;
    let outcome = if matches!(declared, Declared::FromRecords | Declared::AtTheMark) {
        before = world.requests_sent();
        fail();
        let lost = Box::pin(signer.declare_provider_loss(origin, confirmed())).await;
        drop(signer);
        lost.map(drop)
    } else {
        drop(signer);
        if declared == Declared::WithNothingElse {
            for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
                world.files().remove(alice.public(), path);
            }
        }
        env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
        let keyring = world.keyring(&alice)?;
        let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring, origin);
        let survey = Box::pin(survey).await?;
        let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
        before = world.requests_sent();
        fail();
        let keyring = world.keyring(&alice)?;
        let lost = Signer::declare_provider_loss_with_key(env.clone(), keyring, shown.clone());
        let lost = Box::pin(lost).await;
        again = Some(shown);
        lost.map(drop)
    };
    if away.is_none() {
        outcome?;
    }
    let steps = steps_since(world, before);
    assert_eq!(world.faults_left(), 0);
    world.advance_ms(AWAY_MS);
    let mut signer = match Signer::open(env.clone(), world.keyring(&alice)?).await {
        Ok(signer) => signer,
        // It stopped before anything was written: the same confirmation declares it.
        Err(SignerError::Refused(Refusal::NotSetUp))
            if away.is_some_and(|(step, _)| step.1 == "/account") =>
        {
            let again = again.ok_or("a declaration from records was lost")?;
            let keyring = world.keyring(&alice)?;
            Box::pin(Signer::declare_provider_loss_with_key(env, keyring, again)).await?
        }
        Err(error) => return Err(error.into()),
    };
    Box::pin(signer.run_due()).await?;
    let no_copy = declared == Declared::WithNothingElse;
    let missing = no_copy.then_some(Alert::BackupMissing);
    assert_eq!(signer.alerts(), Vec::from_iter(missing));
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    assert_eq!(doc.body().recovery_from, Some(doc.generation() - 1));
    assert_eq!(doc.body().apps.len(), usize::from(!no_copy));
    Box::pin(signs_at(world, &alice, &mut signer, origin)).await?;
    Ok(steps)
}

/// [`away_during_a_loss`] in a world of its own.
async fn run_away(
    backend: Backend,
    declared: Declared,
    away: Option<(&Step, bool)>,
) -> Option<Vec<Step>> {
    let steps = std::cell::RefCell::new(Vec::new());
    let result = Box::pin(crate::run_here(backend, async |world: &World| {
        let sent = Box::pin(away_during_a_loss(world, declared, away)).await?;
        steps.replace(sent);
        Ok(())
    }))
    .await;
    match result {
        Ok(Some(_)) => Some(steps.into_inner()),
        Ok(None) if backend == Backend::Service => None,
        other => panic!("{declared:?} {away:?}: {other:?}"),
    }
}

/// The service goes away at every request a declaration sends when nothing fails.
async fn check_away(backend: Backend, declared: Declared) {
    let Some(steps) = run_away(backend, declared, None).await else {
        return;
    };
    for sent in ["/account", "/enroll", "/identity"] {
        assert!(steps.iter().any(|step| step.1 == sent), "{sent}: {steps:?}");
    }
    for step in &steps {
        run_away(backend, declared, Some((step, false))).await;
        if step.2 == 0 {
            run_away(backend, declared, Some((step, true))).await;
        }
    }
}

#[tokio::test]
async fn test_provider_loss_goes_on_after_its_service_was_away_scripted() {
    check_away(Backend::Scripted, Declared::FromRecords).await;
}

#[tokio::test]
async fn test_provider_loss_goes_on_after_its_service_was_away_service() {
    check_away(Backend::Service, Declared::FromRecords).await;
}

#[tokio::test]
async fn test_provider_loss_at_a_mark_goes_on_after_its_service_was_away_scripted() {
    check_away(Backend::Scripted, Declared::AtTheMark).await;
}

#[tokio::test]
async fn test_provider_loss_at_a_mark_goes_on_after_its_service_was_away_service() {
    check_away(Backend::Service, Declared::AtTheMark).await;
}

#[tokio::test]
async fn test_provider_loss_with_the_key_goes_on_after_its_service_was_away_scripted() {
    check_away(Backend::Scripted, Declared::WithTheKey).await;
}

#[tokio::test]
async fn test_provider_loss_with_the_key_goes_on_after_its_service_was_away_service() {
    check_away(Backend::Service, Declared::WithTheKey).await;
}

#[tokio::test]
async fn test_provider_loss_with_no_copy_goes_on_after_its_service_was_away_scripted() {
    check_away(Backend::Scripted, Declared::WithNothingElse).await;
}

#[tokio::test]
async fn test_provider_loss_with_no_copy_goes_on_after_its_service_was_away_service() {
    check_away(Backend::Service, Declared::WithNothingElse).await;
}

/// Where a recovery with the key alone is pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// The records of the install that signs.
    OwnRecords,
    /// A store that held none.
    NewStore,
    /// An install whose first setup found the account.
    FirstSetup,
}

/// Where the recovery stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    /// Before its enrollment was sent: the store failed.
    Unsent,
    /// With the answer to its enrollment lost.
    Unanswered,
    /// With that answer kept, and the survey read after it failed.
    Answered,
}

/// Every place a recovery `at` is left pending in. Its step makes a difference only before the
/// install's first version, where the recovery's own selection is what a survey goes by.
fn steps_at(at: At) -> &'static [Left] {
    if at == At::FirstSetup {
        &[Left::Unsent, Left::Unanswered, Left::Answered]
    } else {
        &[Left::Unanswered]
    }
}

/// What the holder does about a pending recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Resume,
    Restore,
    TakeOver,
    Stop,
}

const WAYS: [Way; 4] = [Way::Resume, Way::Restore, Way::TakeOver, Way::Stop];

/// A recovery with the key alone left pending `at`, stopped as `left` says, and the
/// environment it is pending in. `owner`, alice's signer in `owned`, is dropped where its own
/// records recover.
async fn pending(
    world: &World,
    alice: &TestIdentity,
    owner: Signer,
    owned: SignerEnv,
    at: At,
    left: Left,
) -> Result<(Option<Signer>, SignerEnv, KeyRecoveryConfirmed), Failure> {
    world.files().remove(alice.public(), SIGNER_BACKUP_PATH);
    let keyring = || world.keyring(alice);
    if at == At::NewStore {
        let env = world.signer_env(alice, Arc::new(MemoryStore::new()))?;
        let shown = Box::pin(Signer::survey_key_recovery_new(env.clone(), keyring()?)).await?;
        let shown = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        world.lose_answer("POST", "/enroll");
        let lost = Signer::restore_new(env.clone(), keyring()?, shown.clone());
        assert!(Box::pin(lost).await.is_err());
        return Ok((Some(owner), env, shown));
    }
    let store = Arc::new(MemoryStore::new());
    let (owner, mut recovering, env) = if at == At::OwnRecords {
        (None, owner, owned)
    } else {
        let env = world.signer_env(alice, store.clone())?;
        let mut new = Signer::create(env.clone(), keyring()?, ORIGIN).await?;
        assert_eq!(
            Box::pin(new.resume()).await,
            Err(Refusal::FirstAccountPresent.into())
        );
        (Some(owner), new, env)
    };
    let shown = Box::pin(recovering.survey_key_recovery()).await?;
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
    match left {
        // Its first write keeps the recovery, and the next one would record the send.
        Left::Unsent => {
            drop(recovering);
            let stops = Arc::new(FaultStore::new(store, StoreFault::StopAfter(1)));
            recovering = Signer::open(world.signer_env(alice, stops)?, keyring()?).await?;
        }
        Left::Unanswered => world.lose_answer("POST", "/enroll"),
        // The survey read before the enrollment is the first to ask for the apps.
        Left::Answered => world.unreachable_after("GET", "/apps", 1),
    }
    let sent = world.enrollments_sent();
    assert!(
        Box::pin(recovering.restore(shown.clone())).await.is_err(),
        "the recovery was stopped"
    );
    assert_eq!(world.faults_left(), 0);
    let sent = world.enrollments_sent() - sent;
    assert_eq!(sent, usize::from(left != Left::Unsent));
    Ok((owner, env, shown))
}

/// What the holder does, `way`, about the recovery pending in `signer`, on `env`.
async fn go(
    mut signer: Signer,
    env: &SignerEnv,
    keyring: IdentityKeyring,
    shown: KeyRecoveryConfirmed,
    way: Way,
) -> Result<(), SignerError> {
    match way {
        Way::Resume => Box::pin(signer.resume()).await,
        Way::Restore => Box::pin(signer.restore(shown)).await.map(drop),
        Way::TakeOver => {
            drop(signer);
            let taken = Signer::take_over_signing(env.clone(), keyring, UserAction::started());
            Box::pin(taken).await.map(drop)
        }
        Way::Stop => Box::pin(signer.cancel_key_recovery(confirmed())).await,
    }
}

/// The pending recovery in `env` ends `way`, refused with `stop` unless the holder stops it,
/// and leaves what a stop leaves: nothing on a store of its own, and in place the records it
/// started from.
async fn ends(
    world: &World,
    alice: &TestIdentity,
    env: &SignerEnv,
    shown: KeyRecoveryConfirmed,
    at: At,
    way: Way,
    stop: KeyRecoveryStop,
) -> FlowResult {
    let signer = Signer::open(env.clone(), world.keyring(alice)?).await?;
    assert_eq!(signer.pending_key_recovery(), Some(ORIGIN));
    let ended = Box::pin(go(signer, env, world.keyring(alice)?, shown, way)).await;
    let refused = if way == Way::Stop {
        Ok(())
    } else {
        Err(stopped(stop))
    };
    assert_eq!(ended, refused);
    let left = Signer::open(env.clone(), world.keyring(alice)?).await;
    match at {
        At::NewStore => assert_eq!(left.err(), Some(Refusal::NotSetUp.into())),
        At::OwnRecords => {
            let left = left?;
            assert_eq!(left.pending_key_recovery(), None);
            assert_eq!(left.status(), SignerStatus::Signing);
        }
        At::FirstSetup => assert_eq!(left?.status(), SignerStatus::FirstAccountPresent),
    }
    Ok(())
}

/// The service changes its key while the recovery is pending. The account still answers
/// under the earlier key, which no recovery there can follow, so the holder declares the
/// provider lost at the same service with the key alone, and signs there under the new key.
async fn key_changed(world: &World, at: At, left: Left, way: Way) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (owner, owned) = Box::pin(set_up(world, &alice)).await?;
    let (_, env, shown) = Box::pin(pending(world, &alice, owner, owned, at, left)).await?;
    let key = world.change_service_key(ORIGIN).await?;
    let stop = KeyRecoveryStop::DispatchCopy;
    Box::pin(ends(world, &alice, &env, shown, at, way, stop)).await?;
    let keyring = world.keyring(&alice)?;
    let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring, ORIGIN);
    let survey = Box::pin(survey).await?;
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    let keyring = world.keyring(&alice)?;
    let declared = Signer::declare_provider_loss_with_key(env, keyring, shown);
    let mut signer = Box::pin(declared).await?;
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    assert_eq!(doc.inbox().service_key, key);
    Box::pin(signs_at(world, &alice, &mut signer, ORIGIN)).await
}

#[tokio::test]
async fn test_pending_key_recovery_ends_after_a_service_key_change() {
    for at in [At::OwnRecords, At::NewStore, At::FirstSetup] {
        for &left in steps_at(at) {
            for way in WAYS {
                let result = Box::pin(crate::run_here(Backend::Service, async |world: &World| {
                    Box::pin(key_changed(world, at, left, way)).await
                }))
                .await;
                crate::flows::assert_run_ok(
                    Backend::Service,
                    result,
                    format!("{at:?} {left:?} {way:?}"),
                );
            }
        }
    }
}

/// What became of the account a pending recovery selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gone {
    /// Erased.
    Erased,
    /// Erased, and the identity set up again.
    SetUpAgain,
    /// Lost by the service, whose mark a provider loss in place took over.
    TakenOver,
}

/// The account the pending recovery selected is `gone`, by the install that signs; the
/// service may change its key after that.
async fn account_gone(
    world: &World,
    at: At,
    left: Left,
    way: Way,
    gone: Gone,
    key_changes: bool,
) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (owner, owned) = Box::pin(set_up(world, &alice)).await?;
    let (owner, env, shown) = Box::pin(pending(world, &alice, owner, owned, at, left)).await?;
    let mut owner = owner.ok_or("the owner is gone")?;
    if gone == Gone::TakenOver {
        world.lose_account(ORIGIN, &alice).await?;
        Box::pin(owner.declare_provider_loss(ORIGIN, confirmed())).await?;
    } else {
        Box::pin(owner.close_account(confirmed())).await?;
    }
    drop(owner);
    world.advance_ms(STEP_MS);
    if gone == Gone::SetUpAgain {
        drop(Box::pin(set_up(world, &alice)).await?);
    }
    if key_changes {
        world.change_service_key(ORIGIN).await?;
    }
    // With the enrollment answered, and for a new confirmation before it is sent, the recovery
    // reads its survey under the key it selected. Otherwise the enrollment is refused.
    let surveys = left == Left::Answered || (left == Left::Unsent && way == Way::Restore);
    let stop = match (surveys, key_changes, gone) {
        (true, true, _) => KeyRecoveryStop::DispatchCopy,
        (true, false, Gone::SetUpAgain | Gone::TakenOver) => KeyRecoveryStop::SurveyChanged,
        _ => KeyRecoveryStop::NotServing,
    };
    if way == Way::TakeOver && stop == KeyRecoveryStop::SurveyChanged {
        // The same call then takes the later account over.
        let signer = Signer::open(env.clone(), world.keyring(&alice)?).await?;
        Box::pin(go(signer, &env, world.keyring(&alice)?, shown, way)).await?;
        let mut signer = Signer::open(env, world.keyring(&alice)?).await?;
        return Box::pin(signs_at(world, &alice, &mut signer, ORIGIN)).await;
    }
    Box::pin(ends(world, &alice, &env, shown, at, way, stop)).await?;
    let keyring = world.keyring(&alice)?;
    let mut signer = match (gone, at) {
        // With no account left, the identity is set up again.
        (Gone::Erased, _) => Box::pin(set_up(world, &alice)).await?.0,
        // The later account is restored from its backup, on the same store.
        (_, At::NewStore) => Box::pin(Signer::restore_new(env, keyring, confirmed())).await?,
        _ => {
            let mut signer = Signer::open(env, keyring).await?;
            Box::pin(signer.restore(confirmed())).await?;
            signer
        }
    };
    Box::pin(signs_at(world, &alice, &mut signer, ORIGIN)).await
}

async fn check_gone(backend: Backend, key_changes: bool) {
    let cases = [At::NewStore, At::FirstSetup]
        .into_iter()
        .flat_map(|at| steps_at(at).iter().map(move |&left| (at, left)));
    for (at, left) in cases {
        for way in WAYS {
            for gone in [Gone::Erased, Gone::SetUpAgain, Gone::TakenOver] {
                let result = Box::pin(crate::run_here(backend, async |world: &World| {
                    Box::pin(account_gone(world, at, left, way, gone, key_changes)).await
                }))
                .await;
                crate::flows::assert_run_ok(
                    backend,
                    result,
                    format!("{at:?} {left:?} {way:?} {gone:?}"),
                );
            }
        }
    }
}

#[tokio::test]
async fn test_pending_key_recovery_ends_once_its_account_is_gone_scripted() {
    check_gone(Backend::Scripted, false).await;
}

#[tokio::test]
async fn test_pending_key_recovery_ends_once_its_account_is_gone_service() {
    check_gone(Backend::Service, false).await;
}

#[tokio::test]
async fn test_pending_key_recovery_ends_once_its_account_is_gone_under_a_new_key() {
    check_gone(Backend::Service, true).await;
}

/// The service lost the account the pending recovery selected, a provider loss in place took
/// its mark over, and the service lost that later account too: only its mark is left, so
/// nothing can answer for the selected one. With `key_changes`, the service changed its key
/// before that provider loss, so the selected key signs nothing for the later account. The
/// holder then declares the provider lost.
async fn only_a_later_mark(world: &World, at: At, way: Way, key_changes: bool) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (owner, owned) = Box::pin(set_up(world, &alice)).await?;
    let left = Left::Unanswered;
    let (owner, env, shown) = Box::pin(pending(world, &alice, owner, owned, at, left)).await?;
    let mut owner = owner.ok_or("the owner is gone")?;
    world.lose_account(ORIGIN, &alice).await?;
    if key_changes {
        world.change_service_key(ORIGIN).await?;
    }
    Box::pin(owner.declare_provider_loss(ORIGIN, confirmed())).await?;
    drop(owner);
    world.lose_account(ORIGIN, &alice).await?;
    world.advance_ms(STEP_MS);
    let stop = KeyRecoveryStop::NotServing;
    Box::pin(ends(world, &alice, &env, shown, at, way, stop)).await?;
    let keyring = world.keyring(&alice)?;
    let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring, ORIGIN);
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&Box::pin(survey).await?, &[]);
    let keyring = world.keyring(&alice)?;
    let declared = Signer::declare_provider_loss_with_key(env, keyring, shown);
    let mut signer = Box::pin(declared).await?;
    Box::pin(signs_at(world, &alice, &mut signer, ORIGIN)).await
}

async fn check_later_mark(backend: Backend, key_changes: bool) {
    for at in [At::NewStore, At::FirstSetup] {
        for way in WAYS {
            let result = Box::pin(crate::run_here(backend, async |world: &World| {
                Box::pin(only_a_later_mark(world, at, way, key_changes)).await
            }))
            .await;
            crate::flows::assert_run_ok(backend, result, format!("{at:?} {way:?}"));
        }
    }
}

#[tokio::test]
async fn test_pending_key_recovery_ends_where_only_a_later_mark_is_left_scripted() {
    check_later_mark(Backend::Scripted, false).await;
}

#[tokio::test]
async fn test_pending_key_recovery_ends_where_only_a_later_mark_is_left_service() {
    check_later_mark(Backend::Service, false).await;
}

#[tokio::test]
async fn test_pending_key_recovery_ends_where_only_a_later_mark_is_left_under_a_new_key() {
    check_later_mark(Backend::Service, true).await;
}

/// The account the pending recovery selected was erased, and an intermediary answers its
/// enrollment with `status` in the service's place. That answer proves nothing, and the
/// service's discovery shows no other key: the recovery stays as it was, until the service
/// itself refuses the enrollment.
async fn refused_by_another(world: &World, at: At, way: Way, status: u16) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let (owner, owned) = Box::pin(set_up(world, &alice)).await?;
    let left = Left::Unanswered;
    let (owner, env, shown) = Box::pin(pending(world, &alice, owner, owned, at, left)).await?;
    let mut owner = owner.ok_or("the owner is gone")?;
    Box::pin(owner.close_account(confirmed())).await?;
    drop(owner);
    world.advance_ms(STEP_MS);
    world.refuse("POST", "/enroll", status, "not_found");
    let signer = Signer::open(env.clone(), world.keyring(&alice)?).await?;
    let keyring = world.keyring(&alice)?;
    let refused = Box::pin(go(signer, &env, keyring, shown.clone(), way)).await;
    assert_eq!(
        refused,
        Err(ClientError::BadServiceSignature { status }.into())
    );
    assert_eq!(world.faults_left(), 0);
    let stop = KeyRecoveryStop::NotServing;
    Box::pin(ends(world, &alice, &env, shown, at, way, stop)).await
}

#[tokio::test]
async fn test_pending_key_recovery_stays_on_a_refusal_its_service_didnt_sign() {
    for at in [At::NewStore, At::FirstSetup] {
        for way in WAYS {
            for status in [404, 409, 503] {
                let result = Box::pin(crate::run_here(Backend::Scripted, async |world: &World| {
                    Box::pin(refused_by_another(world, at, way, status)).await
                }))
                .await;
                assert!(
                    matches!(result, Ok(Some(_))),
                    "{at:?} {way:?} {status}: {:?}",
                    result.err()
                );
            }
        }
    }
}

/// The service lost the account for good, with a permanent notice or, for `erased`, holding
/// nothing of the identity any more, and another install that holds the identity key starts it
/// again there. The first install comes back with its records: its calls name the other one,
/// which its own restore leaves in place, and it signs once the user takes over there. What it
/// calls first, a restore or, for `signs_first`, a signing call, finds the other one, and the
/// records say so from then on.
async fn started_again(world: &World, erased: bool, signs_first: bool) -> FlowResult {
    use pubky_dispatch_client::{Credentials, DispatchClient};
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let created = world.now_ms();
    let (mut signer, env) = Box::pin(set_up(world, &alice)).await?;
    let asking = Asking::new(world.app_keys(&alice, "phone")?)?;
    let app = asking.keys.app_id_bytes();
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    Box::pin(signer.approve(review)).await?;
    let install = signer.install_id();
    let doc = signer.identity_doc()?.ok_or("missing document")?;
    drop(signer);
    if erased {
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret(alice.key().secret_bytes());
        let client = DispatchClient::new(
            ORIGIN,
            alice.public(),
            Credentials::Signer {
                identity: alice.public(),
                key: Arc::new(key),
            },
            Some(doc.inbox().service_key),
            world.transport(),
            world.clock().clone(),
        )?
        .with_account_created(created)?;
        client.erase(Some(created), Some(doc.hash())).await?;
    } else {
        world.lose_account(ORIGIN, &alice).await?;
        world.retire(ORIGIN, &alice, doc.generation()).await?;
    }
    world.advance_ms(STEP_MS);

    let other = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
    let keyring = || world.keyring(&alice);
    let survey = Signer::survey_provider_loss_with_key(other.clone(), keyring()?, ORIGIN);
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&Box::pin(survey).await?, &[]);
    let declared = Signer::declare_provider_loss_with_key(other.clone(), keyring()?, shown);
    let named = Box::pin(declared).await?.install_id();
    let not_named = |install| SignerError::NotNamed { install };

    let own = || async {
        let own = Signer::restore_own(env.clone(), keyring()?, install, UserAction::started());
        Ok::<_, Failure>(
            Box::pin(own)
                .await
                .map(|restored| restored.signer.install_id()),
        )
    };
    let managed = SignerStatus::ManagedBy { install: named };
    let before = if signs_first {
        SignerStatus::Signing
    } else {
        assert_eq!(own().await?, Err(not_named(named)));
        managed.clone()
    };
    let mut signer = Signer::open(env.clone(), keyring()?).await?;
    assert_eq!(signer.status(), before);
    let refused = Box::pin(signer.set_record_max_age(Some(60))).await;
    assert_eq!(refused.err(), Some(not_named(named)));
    assert_eq!(signer.status(), managed);
    drop(signer);
    assert_eq!(own().await?, Err(not_named(named)));

    let taken = Signer::take_over_signing(env.clone(), keyring()?, UserAction::started());
    let mut taken = Box::pin(taken).await?;
    assert_eq!(taken.cut_off, Vec::<[u8; 16]>::new());
    let doc = taken.signer.identity_doc()?.ok_or("missing document")?;
    assert!(doc.listed_cert(&app).is_some());
    let install = taken.signer.install_id();
    assert_ne!(install, named);
    Box::pin(signs_at(world, &alice, &mut taken.signer, ORIGIN)).await?;
    drop(taken);
    let mut other = Signer::open(other, keyring()?).await?;
    let refused = Box::pin(other.set_record_max_age(Some(60))).await;
    assert_eq!(refused.err(), Some(not_named(install)));
    Ok(())
}

async fn check_started_again(backend: Backend) {
    for erased in [false, true] {
        for signs_first in [false, true] {
            let result = Box::pin(crate::run_here(backend, async |world: &World| {
                Box::pin(started_again(world, erased, signs_first)).await
            }))
            .await;
            crate::flows::assert_run_ok(
                backend,
                result,
                format!("erased {erased}, signs first {signs_first}"),
            );
        }
    }
}

#[tokio::test]
async fn test_account_started_again_elsewhere_is_taken_over_scripted() {
    check_started_again(Backend::Scripted).await;
}

#[tokio::test]
async fn test_account_started_again_elsewhere_is_taken_over_service() {
    check_started_again(Backend::Service).await;
}
