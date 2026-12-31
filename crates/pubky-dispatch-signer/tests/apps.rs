//! The apps summary a management screen shows (`Signer::apps`): each app the newest
//! `identity.json` lists, then each it names as removed, with its certificate, its standing,
//! the protocols that own its scopes and the alerts that name it (Dispatch spec 3.1, 12.2).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use pubky_dispatch_client::testing::Fault as DispatchFault;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_signer::{Alert, AppStanding, Signer, UserConfirmed};

const DAY_MS: u64 = 86_400_000;

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

async fn two_joined(world: &World, signer: &mut Signer) -> (App, App) {
    let a = App::with_keys(
        AppKeys::from_secrets([3; 32], [4; 32]),
        &["notes", "notes_sync"],
        None,
        [9; 32],
    );
    let b = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    world.approve(signer, &a).await;
    world.approve(signer, &b).await;
    (a, b)
}

#[tokio::test]
async fn test_apps_lists_none_before_an_app_is_approved() {
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    assert!(signer.apps().unwrap().is_empty());
}

#[tokio::test]
async fn test_apps_lists_each_app_with_its_certificate() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let apps = signer.apps().unwrap();
    let ids: Vec<[u8; 16]> = apps.iter().map(|app| app.app_id).collect();
    assert_eq!(ids, [a.keys.app_id_bytes(), b.keys.app_id_bytes()]);
    let doc = signer.identity_doc().unwrap().unwrap();
    for (app, scopes) in apps.iter().zip([&["notes", "notes_sync"][..], &["notes"]]) {
        assert_eq!(app.standing, AppStanding::Listed);
        let cert = app.cert.as_ref().expect("a listed app's certificate");
        assert_eq!(doc.listed_cert(&app.app_id), Some(cert.hash()));
        assert_eq!(cert.scopes(), scopes);
        assert_eq!(app.listed_cert, Some(cert.hash()));
        assert_eq!(app.protocols.as_deref(), Some(&["notes".to_owned()][..]));
        assert_eq!(app.unowned_scopes.as_deref(), Some(&[][..]));
        assert!(!app.renewal_open);
        assert_eq!(app.distrust_from, None);
        assert_eq!(app.untaken_renewals, 0);
        assert!(app.alerts.is_empty());
    }
}

/// The client ID `signer` shows for each app, by its App ID.
fn client_ids(signer: &Signer) -> Vec<([u8; 16], Option<String>)> {
    let apps = signer.apps().unwrap().into_iter();
    apps.map(|app| (app.app_id, app.client_id)).collect()
}

/// The listed `app` asks again, as the client `client_id`, and the user approves: a renewal.
async fn asks_again(signer: &mut Signer, app: &App, client_id: &str) {
    let again = app.as_client(client_id, [23; 32]);
    let review = signer.review(&again.request, &again.auth).unwrap();
    assert!(review.renews);
    signer.approve(review).await.unwrap();
}

#[tokio::test]
async fn test_apps_shows_the_client_id_of_the_newest_request_approved() {
    // Two apps of one client show the same client ID, by which a host finds both. A renewal
    // without a request keeps it, one a new request asks for takes the request's, and a removed
    // app has none (Dispatch wire 3.12 `clients`).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = |seed: u8, client: &str| {
        let keys = AppKeys::from_secrets([seed; 32], [seed + 1; 32]);
        App::with_keys(keys, &["notes"], None, [seed; 32]).as_client(client, [seed; 32])
    };
    let apps = [
        app(3, "wallet.example"),
        app(5, "tasks.example"),
        app(7, "wallet.example"),
    ];
    for app in &apps {
        world.approve(&mut signer, app).await;
    }
    let [first, second, third] = apps.each_ref().map(|app| app.keys.app_id_bytes());
    let known = |client: &str| Some(client.to_owned());
    let shown = [
        (first, known("wallet.example")),
        (second, known("tasks.example")),
        (third, known("wallet.example")),
    ];
    assert_eq!(client_ids(&signer), shown);

    let change = pubky_dispatch_signer::CertChange {
        scopes: Some(vec!["notes".into(), "notes_sync".into()]),
        ..Default::default()
    };
    signer.renew(first, change).await.unwrap();
    assert_eq!(client_ids(&signer), shown);
    asks_again(&mut signer, &apps[1], "tasks-pro.example").await;
    drop(signer);
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    let mut shown = shown;
    shown[1].1 = known("tasks-pro.example");
    assert_eq!(client_ids(&signer), shown);

    signer.revoke(first, None, confirmed()).await.unwrap();
    let left = [shown[1].clone(), shown[2].clone(), (first, None)];
    assert_eq!(client_ids(&signer), left);
    // Nothing is kept for the removed app, in the backup or in the records.
    let backup = world.backup();
    let backed_up: Vec<[u8; 16]> = backup.clients().iter().map(|c| c.app_id).collect();
    assert_eq!(backed_up.len(), 2);
    assert!(!backed_up.contains(&first));
    let records = snapshot(&world, &store);
    let (_, state) = records.iter().find(|(key, _)| key == b"state").unwrap();
    let state: serde_json::Value = serde_json::from_slice(state).unwrap();
    assert_eq!(state["clients"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn test_apps_shows_the_client_ids_after_a_restore() {
    // Every backup carries them, so a new install shows what the old one did.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut old).await;
    asks_again(&mut old, &a, "wallet.example").await;
    let shown = client_ids(&old);
    assert!(shown.contains(&(a.keys.app_id_bytes(), Some("wallet.example".into()))));
    assert!(shown.iter().all(|(_, client)| client.is_some()));
    drop(old);
    let store = std::sync::Arc::new(pubky_dispatch_client::store::MemoryStore::new());
    let new = Signer::restore_new(world.env(store), world.keyring(), confirmed())
        .await
        .unwrap();
    assert_eq!(client_ids(&new), shown);
}

#[tokio::test]
async fn test_apps_shows_a_revoked_app_as_removed_with_its_alerts() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, b) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.clock.advance_ms(DAY_MS);
    let picked = START_MS + DAY_MS - 3_600_000;
    signer.revoke(id, Some(picked), confirmed()).await.unwrap();
    let apps = signer.apps().unwrap();
    // The listed app first, then the removed one.
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].app_id, b.keys.app_id_bytes());
    assert_eq!(apps[0].standing, AppStanding::Listed);
    let removed = &apps[1];
    assert_eq!(removed.app_id, id);
    assert_eq!(removed.standing, AppStanding::Removed);
    assert!(removed.cert.is_none() && removed.listed_cert.is_none());
    assert!(removed.protocols.is_none() && removed.unowned_scopes.is_none());
    assert_eq!(removed.distrust_from, Some(picked));
    // Its grant is the user's to revoke; the alert that says so names this app only.
    assert!(
        removed
            .alerts
            .contains(&Alert::GrantRevocationOwed { app_id: id })
    );
    assert!(
        !apps[0]
            .alerts
            .contains(&Alert::GrantRevocationOwed { app_id: id })
    );
}

#[tokio::test]
async fn test_apps_shows_a_revocation_the_dispatch_hasnt_answered() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let picked = START_MS - 3_600_000;
    signer
        .revoke(id, Some(picked), confirmed())
        .await
        .unwrap_err();
    let apps = signer.apps().unwrap();
    let revoking = apps.iter().find(|app| app.app_id == id).unwrap();
    assert_eq!(
        revoking.standing,
        AppStanding::Revoking { at_dispatch: false }
    );
    assert!(
        revoking.cert.is_some(),
        "still listed until a version removes it"
    );
    assert_eq!(revoking.distrust_from, Some(picked));
    // The next run reaches the Dispatch and removes it.
    signer.run_due().await.unwrap();
    let apps = signer.apps().unwrap();
    let removed = apps.iter().find(|app| app.app_id == id).unwrap();
    assert_eq!(removed.standing, AppStanding::Removed);
}

/// A protocol owning one scope, `other`, none of the apps' here.
struct Other;

impl pubky_dispatch_signer::Protocol for Other {
    fn name(&self) -> &str {
        "other"
    }
    fn scopes(&self) -> Vec<pubky_dispatch_signer::ScopeDef> {
        vec![pubky_dispatch_signer::ScopeDef::keyed("other")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<pubky_dispatch_core::scopes::Permission> {
        Vec::new()
    }
}

#[tokio::test]
async fn test_apps_shows_a_revocation_the_dispatch_took_before_its_version() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    let id = a.keys.app_id_bytes();
    // The Dispatch takes the revocation; the version that removes the app doesn't arrive.
    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    signer.revoke(id, None, confirmed()).await.unwrap_err();
    let apps = signer.apps().unwrap();
    let revoking = apps.iter().find(|app| app.app_id == id).unwrap();
    assert_eq!(
        revoking.standing,
        AppStanding::Revoking { at_dispatch: true }
    );
    assert!(revoking.cert.is_some());
    signer.run_due().await.unwrap();
    let apps = signer.apps().unwrap();
    let removed = apps.iter().find(|app| app.app_id == id).unwrap();
    assert_eq!(removed.standing, AppStanding::Removed);
}

#[tokio::test]
async fn test_apps_shows_a_renewal_open_until_the_app_takes_it() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (_, b) = two_joined(&world, &mut signer).await;
    let id = b.keys.app_id_bytes();
    let before = signer.apps().unwrap()[1].cert.clone().unwrap();
    signer
        .renew(
            id,
            pubky_dispatch_signer::CertChange {
                scopes: Some(vec!["notes".into(), "notes_sync".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let app = signer
        .apps()
        .unwrap()
        .into_iter()
        .find(|app| app.app_id == id)
        .unwrap();
    assert!(app.renewal_open);
    let cert = app.cert.unwrap();
    assert_ne!(cert.hash(), before.hash());
    assert_eq!(cert.scopes(), ["notes", "notes_sync"]);
}

#[tokio::test]
async fn test_apps_names_the_scopes_no_registered_protocol_owns() {
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    drop(signer);
    let protocols =
        pubky_dispatch_signer::Protocols::new(vec![std::sync::Arc::new(Other)]).unwrap();
    let signer = Signer::open(world.env_with(store, protocols), world.keyring())
        .await
        .unwrap();
    let apps = signer.apps().unwrap();
    let first = apps
        .iter()
        .find(|app| app.app_id == a.keys.app_id_bytes())
        .unwrap();
    assert_eq!(first.protocols.as_deref(), Some(&[][..]));
    assert_eq!(
        first.unowned_scopes.as_deref(),
        Some(&["notes".to_owned(), "notes_sync".to_owned()][..])
    );
}

#[tokio::test]
async fn test_restore_with_unowned_scopes_succeeds_and_surfaces_unowned_scopes() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let (a, _) = two_joined(&world, &mut signer).await;
    drop(signer);
    let protocols =
        pubky_dispatch_signer::Protocols::new(vec![std::sync::Arc::new(Other)]).unwrap();
    let fresh_store = std::sync::Arc::new(pubky_dispatch_client::store::MemoryStore::new());
    let restored = Signer::restore_new(
        world.env_with(fresh_store, protocols),
        world.keyring(),
        confirmed(),
    )
    .await
    .unwrap();
    let apps = restored.apps().unwrap();
    let first = apps
        .iter()
        .find(|app| app.app_id == a.keys.app_id_bytes())
        .unwrap();
    assert_eq!(first.standing, AppStanding::Listed);
    assert_eq!(first.protocols.as_deref(), Some(&[][..]));
    assert_eq!(
        first.unowned_scopes.as_deref(),
        Some(&["notes".to_owned(), "notes_sync".to_owned()][..])
    );
}

#[tokio::test]
async fn test_apps_of_an_install_another_took_over_from() {
    // Another install restores and approves an app; this one adopts that version without
    // the new app's certificate.
    let world = World::new();
    let (mut old, _) = world.enrolled().await;
    two_joined(&world, &mut old).await;
    let store = std::sync::Arc::new(pubky_dispatch_client::store::MemoryStore::new());
    let mut new = Signer::restore_new(world.env(store), world.keyring(), confirmed())
        .await
        .unwrap();
    let c = App::with_keys(
        AppKeys::from_secrets([7; 32], [8; 32]),
        &["notes"],
        None,
        [11; 32],
    );
    world.approve(&mut new, &c).await;
    let _ = old.run_due().await;
    assert!(
        matches!(
            old.status(),
            pubky_dispatch_signer::SignerStatus::ManagedBy { .. }
        ),
        "{:?}",
        old.status()
    );
    let apps = old.apps().unwrap();
    let third = apps
        .iter()
        .find(|app| app.app_id == c.keys.app_id_bytes())
        .unwrap();
    assert_eq!(third.standing, AppStanding::Listed);
    // Listed with a certificate this install doesn't hold: the hash is known, the scopes
    // aren't, and nothing claims they're owned or not.
    let listed = new.identity_doc().unwrap().unwrap();
    assert_eq!(
        third.listed_cert,
        listed.listed_cert(&c.keys.app_id_bytes())
    );
    assert!(third.cert.is_none());
    assert!(third.protocols.is_none() && third.unowned_scopes.is_none());
    // Nor is its client ID known, while the install keeps those of the apps it approved.
    assert_eq!(third.client_id, None);
    assert_eq!(apps[0].client_id.as_deref(), Some("app.example"));
}
