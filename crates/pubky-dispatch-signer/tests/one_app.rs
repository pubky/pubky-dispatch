//! Scopes only one current app at a time may hold (Dispatch spec 3.3; Dispatch wire 3.9 step
//! 7): another app's request for one is refused at the review and again when it is signed, and
//! the app that holds it renews as before.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::store::{MemoryStore, StateStore};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault};
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::app_record_path;
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::{
    CertChange, GrantPath, Protocol, Protocols, Refusal, ScopeDef, Signer, SignerError,
    UserConfirmed,
};

const DAY_MS: u64 = 86_400_000;
const LIST: &str = "/pub/desk/list.json";
const ITEMS: &str = "/pub/desk/items/";

/// A protocol whose sub-scopes of `desk_queue` tell the identity's desks apart: only one app
/// at a time may hold each, unless `shared`. It adds two grant paths, which go together.
struct Desk {
    shared: bool,
}

impl Protocol for Desk {
    fn name(&self) -> &str {
        "desk"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![ScopeDef::keyed("desk"), ScopeDef::keyed("desk_queue")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        Vec::new()
    }
    fn grant_paths(&self, _: &[u8; 16], _: &[&str]) -> Vec<GrantPath> {
        [LIST, ITEMS]
            .iter()
            .map(|path| GrantPath {
                path: (*path).into(),
                purpose: "the desk's list".into(),
            })
            .collect()
    }
    fn check_grant_paths(&self, _: &[u8; 16], _: &[&str], allowed: &[&str]) -> Result<(), String> {
        if allowed.contains(&LIST) != allowed.contains(&ITEMS) {
            return Err("the list and its items go together".into());
        }
        Ok(())
    }
    fn one_app(&self, scope: &str) -> bool {
        !self.shared && scope.starts_with("desk_queue:")
    }
}

fn protocols(shared: bool) -> Protocols {
    Protocols::new(vec![Arc::new(Notes), Arc::new(Desk { shared })]).unwrap()
}

async fn enrolled(world: &World, shared: bool) -> (Signer, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let env = world.env_with(store.clone(), protocols(shared));
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    (signer, store)
}

async fn open(world: &World, store: Arc<dyn StateStore>) -> Signer {
    Signer::open(world.env_with(store, protocols(false)), world.keyring())
        .await
        .unwrap()
}

/// The app whose keys `seed` makes, asking for `scopes` with a request of its own.
fn app(seed: u8, scopes: &[&str], secret: u8) -> App {
    let keys = AppKeys::from_secrets([seed; 32], [seed + 1; 32]);
    App::with_keys(keys, scopes, None, [secret; 32])
}

/// [`app`], whose request asks for `paths` beside the app's record.
fn app_with_paths(seed: u8, scopes: &[&str], paths: &[&str], secret: u8) -> App {
    let keys = AppKeys::from_secrets([seed; 32], [seed + 1; 32]);
    let mut caps = format!("{}:rw", app_record_path(&keys.app_id_bytes()));
    for path in paths {
        caps.push_str(&format!(",{path}:rw"));
    }
    App::with_keys(keys, scopes, Some(caps), [secret; 32])
}

fn id(app: &App) -> [u8; 16] {
    app.keys.app_id_bytes()
}

fn scopes(list: &[&str]) -> CertChange {
    CertChange {
        scopes: Some(list.iter().map(|s| (*s).to_owned()).collect()),
        expires_at: None,
    }
}

fn taken(scope: &str, holder: &App) -> SignerError {
    SignerError::Refused(Refusal::ScopeTaken {
        scope: scope.into(),
        app_id: id(holder),
    })
}

/// Approve a request that renews its app, which has joined already.
async fn approve_renewal(signer: &mut Signer, app: &App) {
    let review = signer.review(&app.request, &app.auth).unwrap();
    assert!(review.renews);
    signer.approve(review).await.unwrap();
}

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

#[tokio::test]
async fn test_one_app_scope_is_refused_to_another_app_at_the_review() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    let front = app(3, &["desk", "desk_queue:front", "notes"], 9);
    world.approve(&mut signer, &front).await;

    let other = app(5, &["notes", "desk_queue:back", "desk_queue:front"], 10);
    let error = signer.review(&other.request, &other.auth).unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &front));

    // Another sub-scope, a scope its protocol says nothing of and one of a protocol without
    // the rule are given to a second app as before.
    let back = app(5, &["desk", "desk_queue:back", "notes"], 11);
    world.approve(&mut signer, &back).await;
    // So is the name, which isn't one of its sub-scopes here.
    let whole = app(7, &["desk_queue"], 12);
    let doc = world.approve(&mut signer, &whole).await;
    assert_eq!(doc.body().apps.len(), 3);
}

#[tokio::test]
async fn test_one_app_scope_is_judged_after_the_rule_on_grant_paths() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    let front = app(3, &["desk_queue:front"], 9);
    world.approve(&mut signer, &front).await;

    // Removing the app that holds the scope wouldn't help this request, so none is named.
    let half = app_with_paths(5, &["desk_queue:front"], &[LIST], 10);
    let error = signer.review(&half.request, &half.auth).unwrap_err();
    assert_eq!(
        error,
        SignerError::Refused(Refusal::ProtocolRule {
            protocol: "desk".into(),
            reason: "the list and its items go together".into(),
        })
    );

    let whole = app_with_paths(5, &["desk_queue:front"], &[LIST, ITEMS], 11);
    let error = signer.review(&whole.request, &whole.auth).unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &front));
}

#[tokio::test]
async fn test_one_app_scope_goes_to_the_first_of_two_apps_reviewed() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    let (first, second) = (
        app(3, &["desk_queue:front"], 9),
        app(5, &["desk_queue:front"], 10),
    );
    let first_review = signer.review(&first.request, &first.auth).unwrap();
    let second_review = signer.review(&second.request, &second.auth).unwrap();
    let hash = second_review.request_hash();
    signer.approve(first_review).await.unwrap();

    // The first app holds it once it is listed, before it has joined.
    let before = signer.identity_doc().unwrap().unwrap();
    let error = signer.approve(second_review).await.unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &first));
    // Nothing was signed for it.
    assert!(!signer.holds_claim(&hash).unwrap());
    assert_eq!(signer.certificates().unwrap().len(), 1);
    let after = signer.identity_doc().unwrap().unwrap();
    assert_eq!(after.body_hash(), before.body_hash());
}

#[tokio::test]
async fn test_one_app_scope_goes_to_the_first_of_two_renewals_reviewed() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    world.approve(&mut signer, &app(3, &["desk"], 9)).await;
    world.approve(&mut signer, &app(5, &["desk"], 10)).await;

    let asked = ["desk", "desk_queue:front"];
    let (first, second) = (app(3, &asked, 11), app(5, &asked, 12));
    let first_review = signer.review(&first.request, &first.auth).unwrap();
    let second_review = signer.review(&second.request, &second.auth).unwrap();
    assert!(first_review.renews && second_review.renews);
    signer.approve(first_review).await.unwrap();

    let before = signer.identity_doc().unwrap().unwrap();
    let error = signer.approve(second_review).await.unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &first));
    let after = signer.identity_doc().unwrap().unwrap();
    assert_eq!(after.body_hash(), before.body_hash());
}

#[tokio::test]
async fn test_one_app_scope_stays_with_its_app_at_a_renewal() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    let front = app(3, &["desk_queue:front"], 9);
    let back = app(5, &["desk_queue:back"], 10);
    world.approve(&mut signer, &front).await;
    world.approve(&mut signer, &back).await;

    let again = app(3, &["desk_queue:front", "desk"], 11);
    approve_renewal(&mut signer, &again).await;
    signer
        .renew(id(&front), CertChange::default())
        .await
        .unwrap();

    // A renewal gives no app a scope another one holds, asked for by the app or by the user.
    let both = ["desk_queue:back", "desk_queue:front"];
    let wider = app(5, &both, 12);
    let error = signer.review(&wider.request, &wider.auth).unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &front));
    let before = signer.identity_doc().unwrap().unwrap();
    let error = signer.renew(id(&back), scopes(&both)).await.unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &front));
    let after = signer.identity_doc().unwrap().unwrap();
    assert_eq!(after.body_hash(), before.body_hash());
}

#[tokio::test]
async fn test_one_app_scope_is_free_once_its_app_is_revoked() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    let front = app(3, &["desk_queue:front"], 9);
    let next = app(5, &["desk_queue:front"], 10);
    world.approve(&mut signer, &front).await;
    world.clock.advance_ms(DAY_MS);

    // While the newest version still lists the app, its scope isn't free.
    world.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let error = signer
        .revoke(id(&front), None, confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(error, SignerError::Dispatch(ClientError::Transport(_))),
        "{error:?}"
    );
    let error = signer.review(&next.request, &next.auth).unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &front));

    signer.revoke(id(&front), None, confirmed()).await.unwrap();
    let doc = world.approve(&mut signer, &next).await;
    assert!(doc.listed_cert(&id(&front)).is_none());
    assert!(doc.listed_cert(&id(&next)).is_some());
}

#[tokio::test]
async fn test_one_app_scope_is_free_once_its_app_gave_it_up() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world, false).await;
    let front = app(3, &["desk", "desk_queue:front"], 9);
    let next = app(5, &["desk_queue:front"], 10);
    world.approve(&mut signer, &front).await;
    signer.renew(id(&front), scopes(&["desk"])).await.unwrap();
    let doc = world.approve(&mut signer, &next).await;
    assert_eq!(doc.body().apps.len(), 2);
}

#[tokio::test]
async fn test_one_app_scope_two_apps_share_already_renews_for_both() {
    let world = World::new();
    let (mut signer, store) = enrolled(&world, true).await;
    let (a, b) = (
        app(3, &["desk_queue:front"], 9),
        app(5, &["desk_queue:front"], 10),
    );
    world.approve(&mut signer, &a).await;
    world.approve(&mut signer, &b).await;
    drop(signer);

    // The same records, with a protocol that now gives the scope to one app at a time.
    let mut signer = open(&world, store).await;
    let again = app(5, &["desk_queue:front"], 11);
    approve_renewal(&mut signer, &again).await;
    signer.renew(id(&a), CertChange::default()).await.unwrap();
    world.clock.advance_ms(200 * DAY_MS);
    let mut renewed = signer.renew_expiring().await.unwrap();
    renewed.sort_unstable();
    let mut listed = [id(&a), id(&b)];
    listed.sort_unstable();
    assert_eq!(renewed, listed);

    // A third app gets it only once neither holds it.
    let third = app(7, &["desk_queue:front"], 12);
    signer.revoke(id(&a), None, confirmed()).await.unwrap();
    let error = signer.review(&third.request, &third.auth).unwrap_err();
    assert_eq!(error, taken("desk_queue:front", &b));
    signer.revoke(id(&b), None, confirmed()).await.unwrap();
    signer.review(&third.request, &third.auth).unwrap();
}
