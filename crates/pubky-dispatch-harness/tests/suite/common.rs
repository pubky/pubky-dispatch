//! Shared setup helpers and backend test macro for `pubky-dispatch-harness` integration suites.

use std::sync::Arc;

use pubky_dispatch_client::app::{App, AppConfig, Protocol};
use pubky_dispatch_client::client::{Credentials, DispatchClient};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::TestIdentity;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_harness::World;
use pubky_dispatch_harness::parties::Asking;
use pubky_dispatch_signer::{Protocols, Signer};

pub const ORIGIN: &str = "https://dispatch.example";

/// Enroll `who` at [`ORIGIN`] with the world's default signer protocols.
pub async fn enroll(world: &World, who: &TestIdentity) -> Signer {
    let mut signer = Box::pin(Signer::create(
        world.signer_env(who, Arc::new(MemoryStore::new())).unwrap(),
        world.keyring(who).unwrap(),
        ORIGIN,
    ))
    .await
    .unwrap();
    Box::pin(signer.resume()).await.unwrap();
    signer
}

/// Enroll `who` at [`ORIGIN`] with custom signer `protocols`.
pub async fn enroll_with_protocols(
    world: &World,
    who: &TestIdentity,
    protocols: Protocols,
) -> Signer {
    let mut env = world.signer_env(who, Arc::new(MemoryStore::new())).unwrap();
    env.protocols = protocols;
    let mut signer = Box::pin(Signer::create(env, world.keyring(who).unwrap(), ORIGIN))
        .await
        .unwrap();
    Box::pin(signer.resume()).await.unwrap();
    signer
}

/// Approve `name` of `who` under `scopes` (or default notes scope when `scopes` is `None`)
/// and join it with `protocol`, `config`, and `store`, returning the joined [`App`] and its
/// [`AppKeys`].
#[allow(clippy::too_many_arguments)]
pub async fn approve_and_join(
    world: &World,
    signer: &mut Signer,
    who: &TestIdentity,
    name: &str,
    scopes: Option<&[&str]>,
    protocol: Arc<dyn Protocol>,
    config: AppConfig,
    store: Arc<MemoryStore>,
) -> (App, AppKeys) {
    let keys = world.app_keys(who, name).unwrap();
    let asking = match scopes {
        Some(scopes) => Asking::for_scopes(keys, scopes).unwrap(),
        None => Asking::new(keys).unwrap(),
    };
    let reviewed = signer
        .review(asking.request.signed(), &asking.auth)
        .unwrap();
    let approved = Box::pin(signer.approve(reviewed)).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let app = Box::pin(App::join(
        world.app_env(store),
        protocol,
        config,
        asking.join_request(who.public(), &approved).unwrap(),
    ))
    .await
    .unwrap();
    (app, asking.keys)
}

/// Approve, join, and run an initial `receive_and_look_up(None)` for `name`.
pub async fn join_and_sync(
    world: &World,
    signer: &mut Signer,
    who: &TestIdentity,
    name: &str,
    scopes: Option<&[&str]>,
    protocol: Arc<dyn Protocol>,
    store: Arc<MemoryStore>,
) -> App {
    let (mut app, _) = Box::pin(approve_and_join(
        world,
        signer,
        who,
        name,
        scopes,
        protocol,
        AppConfig::default(),
        store,
    ))
    .await;
    Box::pin(app.receive_and_look_up(None)).await.unwrap();
    app
}

/// Enroll `who` at [`ORIGIN`], approve `name`, join it with `protocol` and `store`, and run
/// an initial `receive_and_look_up(None)`.
pub async fn enroll_and_join(
    world: &World,
    who: &TestIdentity,
    name: &str,
    protocol: Arc<dyn Protocol>,
    store: Arc<MemoryStore>,
) -> App {
    let mut signer = Box::pin(enroll(world, who)).await;
    Box::pin(join_and_sync(
        world,
        &mut signer,
        who,
        name,
        None,
        protocol,
        store,
    ))
    .await
}

/// Build an authenticated app [`DispatchClient`] at `origin` for `app`.
pub fn app_client(
    world: &World,
    who: &TestIdentity,
    keys: &AppKeys,
    app: &App,
    origin: &str,
) -> DispatchClient {
    DispatchClient::new(
        origin,
        who.public(),
        Credentials::App {
            identity: who.public(),
            keys: keys.clone(),
            cert: app.cert().clone(),
        },
        Some(app.own_identity().inbox().service_key),
        world.transport(),
        world.clock().clone(),
    )
    .unwrap()
}

macro_rules! backend_test {
    ($name:ident, $backend:expr, $flow:ident) => {
        #[tokio::test]
        async fn $name() {
            let Some(world) = World::start($backend).unwrap() else {
                return;
            };
            // The flow runs on this test's native stack, with no larger harness thread.
            Box::pin($flow(&world)).await;
            world.close().await.unwrap();
        }
    };
}
