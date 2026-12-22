//! Grant paths at an approval (Dispatch spec 3.4, 12.1 step 1; Dispatch wire 3.9, 3.10): those
//! a protocol adds and those the app asks for itself. The capabilities to grant are the ones
//! asked for less those the user declines, in the asked order, whichever way the approval
//! goes, and the certificate is the one asked for.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::DISPATCH_ORIGIN;
use pubky_dispatch_core::records::{PathAccess, app_backup_path, app_record_path};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::{
    ApprovalConsent, AskedPath, GrantPath, Protocol, ProtocolError, Protocols, Refusal, ScopeDef,
    Signer, SignerError,
};

const PROFILE: &str = "/pub/media/profile.json";
const FILES: &str = "/pub/media/files/";
const FEED: &str = "/pub/media/feed.json";
const ZA: &str = "/pub/zine/a.json";
const ZB: &str = "/pub/zine/b.json";
const WIDE: &str = "/pub/media/";

/// A protocol adding three grant paths, of which the profile and its files go only together;
/// with `needs_feed`, the feed is needed too.
struct Media {
    needs_feed: bool,
}

impl Protocol for Media {
    fn name(&self) -> &str {
        "media"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![ScopeDef::keyed("media")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        vec![Permission::ListsRead]
    }
    fn grant_paths(&self, _: &[u8; 16], _: &[&str]) -> Vec<GrantPath> {
        [PROFILE, FILES, FEED]
            .iter()
            .map(|path| GrantPath {
                path: (*path).into(),
                purpose: "a media file".into(),
            })
            .collect()
    }
    fn check_grant_paths(
        &self,
        app_id: &[u8; 16],
        scopes: &[&str],
        allowed: &[&str],
    ) -> Result<(), String> {
        // Every test app here has the same keys, so the rule knows which app it judges.
        if *app_id != App::new(&["media"], None, [0; 32]).keys.app_id_bytes() {
            return Err("another app".into());
        }
        if scopes != ["media"] {
            return Err("scopes media doesn't own".into());
        }
        if allowed.iter().any(|p| ![PROFILE, FILES, FEED].contains(p)) {
            return Err("a path media didn't add".into());
        }
        if allowed.contains(&PROFILE) != allowed.contains(&FILES) {
            return Err("the profile and its files go together".into());
        }
        if self.needs_feed && !allowed.contains(&FEED) {
            return Err("the feed is needed".into());
        }
        Ok(())
    }
}

/// A second protocol whose two paths go together.
struct Zine;

impl Protocol for Zine {
    fn name(&self) -> &str {
        "zine"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![ScopeDef::keyed("zine")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        vec![Permission::ListsRead]
    }
    fn grant_paths(&self, _: &[u8; 16], _: &[&str]) -> Vec<GrantPath> {
        [ZA, ZB]
            .iter()
            .map(|path| GrantPath {
                path: (*path).into(),
                purpose: "a zine file".into(),
            })
            .collect()
    }
    fn check_grant_paths(&self, _: &[u8; 16], _: &[&str], allowed: &[&str]) -> Result<(), String> {
        if allowed.contains(&ZA) != allowed.contains(&ZB) {
            return Err("a and b go together".into());
        }
        Ok(())
    }
}

/// A protocol adding a folder that covers every media path.
struct Wide;

impl Protocol for Wide {
    fn name(&self) -> &str {
        "wide"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![ScopeDef::keyed("wide")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        vec![Permission::ListsRead]
    }
    fn grant_paths(&self, _: &[u8; 16], _: &[&str]) -> Vec<GrantPath> {
        vec![GrantPath {
            path: WIDE.into(),
            purpose: "every media file".into(),
        }]
    }
}

fn protocols_with(needs_feed: bool) -> Protocols {
    Protocols::new(vec![
        Arc::new(Notes),
        Arc::new(Media { needs_feed }),
        Arc::new(Zine),
        Arc::new(Wide),
    ])
    .unwrap()
}

fn protocols() -> Protocols {
    protocols_with(false)
}

/// A signer of `world`'s identity with [`Notes`] and [`Media`] registered, enrolled and
/// serving.
async fn enrolled(world: &World) -> (Signer, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let env = world.env_with(store.clone(), protocols());
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    (signer, store)
}

/// The capabilities naming the app's record, then `paths`, in that order.
fn caps(app: &[u8; 16], paths: &[&str]) -> String {
    std::iter::once(app_record_path(app))
        .chain(paths.iter().map(|p| (*p).to_owned()))
        .map(|p| format!("{p}:rw"))
        .collect::<Vec<_>>()
        .join(",")
}

/// An app asking for `scopes` and for the record and `paths` as its capabilities.
fn app(scopes: &[&str], paths: &[&str], secret: [u8; 32]) -> App {
    let id = App::new(&["media"], None, secret).keys.app_id_bytes();
    App::new(scopes, Some(caps(&id, paths)), secret)
}

/// What an app asks for itself, beside every path of a protocol.
const CHOSEN: [(&str, PathAccess); 3] = [
    ("/pub/social/profile.json", PathAccess::ReadWrite),
    ("/pub/social/files/", PathAccess::ReadWrite),
    ("/priv/social/moved.json", PathAccess::Read),
];

/// `path:rw` or `path:r`.
fn cap((path, access): (&str, PathAccess)) -> String {
    match access {
        PathAccess::Read => format!("{path}:r"),
        PathAccess::ReadWrite => format!("{path}:rw"),
    }
}

/// The app of [`app`] holding `scopes`, with the capabilities of its record, then `further`.
fn app_choosing(scopes: &[&str], further: &[(&str, PathAccess)], secret: [u8; 32]) -> App {
    let id = App::new(&["media"], None, secret).keys.app_id_bytes();
    let record = (app_record_path(&id), PathAccess::ReadWrite);
    let caps: Vec<String> = std::iter::once(cap((&record.0, record.1)))
        .chain(further.iter().copied().map(cap))
        .collect();
    App::new(scopes, Some(caps.join(",")), secret)
}

fn refusal(error: SignerError) -> Refusal {
    match error {
        SignerError::Refused(refusal) => refusal,
        other => panic!("not a refusal: {other:?}"),
    }
}

#[tokio::test]
async fn test_grant_paths_declined_are_left_out_of_the_caps() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = app.keys.app_id_bytes();
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    let shown: Vec<&str> = review.grant_paths.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(shown, [PROFILE, FILES, FEED]);
    assert_eq!(review.asked_caps, app.auth.caps);
    review.decline(&[FEED]).unwrap();
    assert_eq!(review.declined(), [FEED]);
    // A review of the same request declines nothing: the declines are the user's, on this
    // review.
    assert!(
        signer
            .review(&app.request, &app.auth)
            .unwrap()
            .declined()
            .is_empty()
    );

    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[PROFILE, FILES]));
    // The certificate is the one asked for: a decline changes only the grant.
    let cert = world.join(&app, &approved);
    assert_eq!(cert.scopes(), ["media"]);
    assert_eq!(cert.permissions(), [Permission::ListsRead]);
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.listed_cert(&id), Some(cert.hash()));
}

#[tokio::test]
async fn test_grant_paths_declined_from_the_middle_keep_the_order_of_the_rest() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[FEED, PROFILE, FILES], [9; 32]);
    let id = app.keys.app_id_bytes();
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[FILES, PROFILE]).unwrap();
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[FEED]));
    signer.claim_delivered(&approved.request).await.unwrap();
    world.join(&app, &approved);

    let other = app_with_backup(&id, [10; 32]);
    let mut review = signer.review(&other.request, &other.auth).unwrap();
    review.decline(&[PROFILE, FILES]).unwrap();
    let approved = signer.approve(review).await.unwrap();
    let record = format!("{}:rw", app_record_path(&id));
    let backup = format!("{}:rw", app_backup_path(&id));
    assert_eq!(approved.caps, format!("{backup},{record},{FEED}:rw"));
}

/// The app of [`app`], asking again for its backup folder first, then its record, the
/// profile, its files and the feed.
fn app_with_backup(id: &[u8; 16], secret: [u8; 32]) -> App {
    let caps = [
        app_backup_path(id),
        app_record_path(id),
        PROFILE.into(),
        FILES.into(),
        FEED.into(),
    ]
    .map(|p| format!("{p}:rw"))
    .join(",");
    App::new(&["media"], Some(caps), secret)
}

#[tokio::test]
async fn test_grant_paths_that_go_together_are_declined_together() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = app.keys.app_id_bytes();
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[FEED]).unwrap();
    // Declining the profile alone breaks the protocol's rule: the host learns it at once,
    // with the rule, and the set stays as it was.
    match refusal(review.decline(&[PROFILE]).unwrap_err()) {
        Refusal::ProtocolRule { protocol, reason } => {
            assert_eq!(protocol, "media");
            assert_eq!(reason, "the profile and its files go together");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(review.declined(), [FEED]);
    review.decline(&[PROFILE, FILES]).unwrap();
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[FEED]));
}

#[tokio::test]
async fn test_grant_paths_a_request_breaking_the_rule_is_refused_at_its_review() {
    let world = World::new();
    let (signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FEED], [9; 32]);
    let error = signer.review(&app.request, &app.auth).unwrap_err();
    assert!(
        matches!(refusal(error), Refusal::ProtocolRule { ref protocol, .. } if protocol == "media")
    );
}

#[tokio::test]
async fn test_grant_paths_only_the_added_ones_asked_for_are_declinable() {
    let world = World::new();
    let (signer, _) = enrolled(&world).await;
    let id = app(&["media"], &[], [9; 32]).keys.app_id_bytes();
    let asking = app_with_backup(&id, [9; 32]);
    let mut review = signer.review(&asking.request, &asking.auth).unwrap();
    let record = app_record_path(&id);
    let backup = app_backup_path(&id);
    for path in [record.as_str(), backup.as_str(), "/pub/other.json"] {
        match refusal(review.decline(&[path]).unwrap_err()) {
            Refusal::NotDeclinable { path: refused } => assert_eq!(refused, path),
            other => panic!("{other:?}"),
        }
    }
    // A path the protocol adds but the app didn't ask for isn't shown, and isn't declinable.
    let few = app(&["media"], &[FEED], [10; 32]);
    let mut review = signer.review(&few.request, &few.auth).unwrap();
    assert_eq!(review.grant_paths.len(), 1);
    assert!(matches!(
        refusal(review.decline(&[PROFILE, FILES]).unwrap_err()),
        Refusal::NotDeclinable { .. }
    ));
    assert!(review.declined().is_empty());
}

#[tokio::test]
async fn test_grant_paths_each_protocol_judges_its_own_paths() {
    // Media's rule refuses any path it didn't add: it is given only its own, so declining
    // the notes protocol's path leaves it to judge the profile, its files and the feed.
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let app = app(
        &["media", "notes_tags"],
        &[TAGS_PATH, PROFILE, FILES, FEED],
        [9; 32],
    );
    let id = app.keys.app_id_bytes();
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    assert_eq!(review.grant_paths.len(), 4);
    review.decline(&[TAGS_PATH, FEED]).unwrap();
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[PROFILE, FILES]));
}

#[tokio::test]
async fn test_grant_paths_a_decline_replaces_the_one_before() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[FEED, FEED]).unwrap();
    assert_eq!(review.declined(), [FEED]);
    review.decline(&[]).unwrap();
    assert!(review.declined().is_empty());
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, app.auth.caps);
}

#[tokio::test]
async fn test_grant_paths_declined_at_a_renewing_request_are_left_out() {
    // The app asks again with its listed keys: a renewal (Dispatch wire 3.9 step 5), whose
    // grant leaves out what the user declines there.
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let first = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = first.keys.app_id_bytes();
    let review = signer.review(&first.request, &first.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    world.join(&first, &approved);
    let before = signer.identity_doc().unwrap().unwrap().listed_cert(&id);

    let again = app(&["media"], &[PROFILE, FILES, FEED], [10; 32]);
    let mut review = signer.review(&again.request, &again.auth).unwrap();
    assert!(review.renews);
    review.decline(&[PROFILE, FILES]).unwrap();
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[FEED]));
    let after = signer.identity_doc().unwrap().unwrap().listed_cert(&id);
    assert_ne!(after, before);
    let cert = signer
        .certificates()
        .unwrap()
        .into_iter()
        .find(|c| Some(c.hash()) == after)
        .unwrap();
    assert_eq!(cert.scopes(), ["media"]);
}

#[tokio::test]
async fn test_grant_paths_a_later_request_leaving_a_path_out_declines_nothing() {
    // The app asks again without the feed: that isn't the user declining it, and nothing is
    // declined; the grant covers only what the request names.
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let first = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = first.keys.app_id_bytes();
    world.approve(&mut signer, &first).await;
    let again = app(&["media"], &[PROFILE, FILES], [10; 32]);
    let review = signer.review(&again.request, &again.auth).unwrap();
    assert!(review.renews);
    let shown: Vec<&str> = review.grant_paths.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(shown, [PROFILE, FILES]);
    assert!(review.declined().is_empty());
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[PROFILE, FILES]));
}

#[tokio::test]
async fn test_grant_paths_declined_stay_out_after_a_crash_before_the_claim() {
    // The approval was committed but its version wasn't published: a reopened signer gives
    // the claim with the capabilities the user allowed, not the ones asked for.
    let world = World::new();
    let (mut signer, store) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = app.keys.app_id_bytes();
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[FEED]).unwrap();
    let request = review.request_hash();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    signer.approve(review).await.unwrap_err();
    drop(signer);
    *world.homeserver.failing_puts.lock().unwrap() = false;
    let env = world.env_with(store, protocols());
    let mut reopened = Signer::open(env, world.keyring()).await.unwrap();
    reopened.resume().await.unwrap();
    let approved = reopened.approved(&request).unwrap().unwrap();
    assert_eq!(approved.caps, caps(&id, &[PROFILE, FILES]));
}

#[tokio::test]
async fn test_grant_paths_declined_stay_out_of_a_renewal_after_a_crash() {
    let world = World::new();
    let (mut signer, store) = enrolled(&world).await;
    let first = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = first.keys.app_id_bytes();
    world.approve(&mut signer, &first).await;
    let again = app(&["media"], &[PROFILE, FILES, FEED], [10; 32]);
    let mut review = signer.review(&again.request, &again.auth).unwrap();
    review.decline(&[PROFILE, FILES]).unwrap();
    let request = review.request_hash();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    signer.approve(review).await.unwrap_err();
    drop(signer);
    *world.homeserver.failing_puts.lock().unwrap() = false;
    let env = world.env_with(store, protocols());
    let mut reopened = Signer::open(env, world.keyring()).await.unwrap();
    reopened.resume().await.unwrap();
    let approved = reopened.approved(&request).unwrap().unwrap();
    assert_eq!(approved.caps, caps(&id, &[FEED]));
}

#[tokio::test]
async fn test_grant_paths_decline_takes_only_the_exact_path() {
    let world = World::new();
    let (signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    for variant in [
        "/pub/media/feed.json/",
        "//pub/media/feed.json",
        "/pub/media/./feed.json",
        "/pub/media/../media/feed.json",
        "/pub/media/%66eed.json",
        "/PUB/media/feed.json",
        "/pub/media/feed.json:rw",
        "/pub/media/feed.json:r",
        "/pub/media/files",
        "/pub/media/",
        "/pub/media/feed",
        " /pub/media/feed.json",
        "",
    ] {
        match refusal(review.decline(&[variant]).unwrap_err()) {
            Refusal::NotDeclinable { path } => assert_eq!(path, variant),
            other => panic!("{variant}: {other:?}"),
        }
        assert!(review.declined().is_empty());
    }
}

#[tokio::test]
async fn test_grant_paths_one_covering_another_is_refused() {
    // Another protocol's folder covers the feed: declining the feed couldn't take it off the
    // grant, so the protocols' paths are refused for that app, whichever of them it asks for.
    let world = World::new();
    let (signer, _) = enrolled(&world).await;
    let app = app(&["media", "wide"], &[FEED], [9; 32]);
    let error = signer.review(&app.request, &app.auth).unwrap_err();
    assert!(
        matches!(
            error,
            SignerError::Protocol(ProtocolError::BadGrantPath {
                rule: "a path that covers another",
                ..
            })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_grant_paths_approve_refuses_a_decline_the_protocols_now_refuse() {
    // The confirmed decline no longer passes the protocols' rules at `approve`: the terms the
    // user confirmed changed, so nothing is granted and the host shows a fresh review, whose
    // decline the protocol refuses with its own rule (Dispatch spec 12.1).
    let world = World::new();
    let (signer, store) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[FEED]).unwrap();
    drop(signer);
    let env = world.env_with(store, protocols_with(true));
    let mut reopened = Signer::open(env, world.keyring()).await.unwrap();
    reopened.resume().await.unwrap();
    let request = review.request_hash();
    let original = reopened.identity_doc().unwrap().unwrap();
    let first = world.transport.requests().len();
    match reopened.approve(review).await {
        Err(error) => assert_eq!(refusal(error), Refusal::ApprovalChanged),
        Ok(approved) => panic!("approved with {}", approved.caps),
    }
    assert!(
        reopened.approved(&request).unwrap().is_none(),
        "nothing granted"
    );
    assert_eq!(
        reopened.identity_doc().unwrap().unwrap().signed(),
        original.signed(),
        "nothing signed"
    );
    assert!(
        world.transport.requests()[first..]
            .iter()
            .all(|r| r.method == "GET")
    );
    let mut fresh = reopened.review(&app.request, &app.auth).unwrap();
    match refusal(fresh.decline(&[FEED]).unwrap_err()) {
        Refusal::ProtocolRule { protocol, reason } => {
            assert_eq!(protocol, "media");
            assert_eq!(reason, "the feed is needed");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn test_grant_paths_every_owning_protocols_rule_is_applied() {
    let world = World::new();
    let (signer, _) = enrolled(&world).await;
    let asking = app(&["media", "zine"], &[PROFILE, FILES, FEED, ZA, ZB], [9; 32]);
    let mut review = signer.review(&asking.request, &asking.auth).unwrap();
    match refusal(review.decline(&[ZA]).unwrap_err()) {
        Refusal::ProtocolRule { protocol, .. } => assert_eq!(protocol, "zine"),
        other => panic!("{other:?}"),
    }
    let broken = app(&["media", "zine"], &[PROFILE, FILES, ZA], [10; 32]);
    match refusal(signer.review(&broken.request, &broken.auth).unwrap_err()) {
        Refusal::ProtocolRule { protocol, .. } => assert_eq!(protocol, "zine"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn test_grant_paths_a_kept_review_approved_again_asks_again_and_keeps_its_declines() {
    // A host that keeps a clone of the review and approves it again after the first approval
    // was delivered: the second approval would now renew, a term the user didn't confirm, so
    // it is refused until the user confirms a fresh review, which renews with the same
    // declines (Dispatch spec 12.1).
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let app = app(&["media"], &[PROFILE, FILES, FEED], [9; 32]);
    let id = app.keys.app_id_bytes();
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[FEED]).unwrap();
    let again = review.clone();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    world.join(&app, &approved);
    let original = signer.identity_doc().unwrap().unwrap();
    let first = world.transport.requests().len();
    assert_eq!(
        refusal(signer.approve(again).await.unwrap_err()),
        Refusal::ApprovalChanged
    );
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        original.signed(),
        "nothing signed"
    );
    assert!(
        world.transport.requests()[first..]
            .iter()
            .all(|r| r.method == "GET")
    );
    let mut fresh = signer.review(&app.request, &app.auth).unwrap();
    assert!(fresh.renews);
    fresh.decline(&[FEED]).unwrap();
    let approved = signer.approve(fresh).await.unwrap();
    assert_eq!(approved.caps, caps(&id, &[PROFILE, FILES]));
}

#[tokio::test]
async fn test_grant_paths_an_app_asks_for_itself_are_shown_and_granted() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    // Between two of the protocol's own, to show that each keeps its place.
    let rw = PathAccess::ReadWrite;
    let asked = [(PROFILE, rw), CHOSEN[0], CHOSEN[1], CHOSEN[2], (FILES, rw)];
    let app = app_choosing(&["media"], &asked, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let shown: Vec<AskedPath> = asked
        .iter()
        .map(|(path, access)| AskedPath {
            path: (*path).into(),
            access: *access,
            purpose: path
                .starts_with("/pub/media/")
                .then(|| "a media file".into()),
        })
        .collect();
    assert_eq!(review.grant_paths, shown);
    assert!(review.declined().is_empty());
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.caps, app.auth.caps);
    let cert = world.join(&app, &approved);
    assert_eq!(cert.scopes(), ["media"]);
}

#[tokio::test]
async fn test_grant_paths_an_app_asks_for_itself_are_declined_one_by_one() {
    let world = World::new();
    let (mut signer, _) = enrolled(&world).await;
    let rw = PathAccess::ReadWrite;
    let mut asked = CHOSEN.to_vec();
    asked.extend([(PROFILE, rw), (FILES, rw)]);
    let app = app_choosing(&["media"], &asked, [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    // No protocol's rule is asked about them, and the protocol's paths keep theirs.
    for (path, _) in CHOSEN {
        review.decline(&[path]).unwrap();
        assert_eq!(review.declined(), [path]);
    }
    assert!(matches!(
        refusal(review.decline(&[CHOSEN[0].0, PROFILE]).unwrap_err()),
        Refusal::ProtocolRule { .. }
    ));
    review.decline(&[CHOSEN[0].0, CHOSEN[2].0]).unwrap();
    let approved = signer.approve(review).await.unwrap();
    let id = app.keys.app_id_bytes();
    assert_eq!(approved.caps, caps(&id, &[CHOSEN[1].0, PROFILE, FILES]));
}

#[tokio::test]
async fn test_grant_paths_a_protocols_path_for_reading_is_the_apps_own_choice() {
    // The protocol adds its paths for reading and writing, with a purpose that says so, and its
    // rule judges only those: for reading alone, the profile has no purpose and doesn't stand
    // for the one that goes with the files.
    let world = World::new();
    let (signer, _) = enrolled(&world).await;
    let reading = (PROFILE, PathAccess::Read);
    let app = app_choosing(&["media"], &[reading], [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    assert_eq!(
        review.grant_paths,
        [AskedPath {
            path: PROFILE.into(),
            access: PathAccess::Read,
            purpose: None,
        }]
    );
    review.decline(&[PROFILE]).unwrap();
    let with_files = [reading, (FILES, PathAccess::ReadWrite)];
    let app = app_choosing(&["media"], &with_files, [10; 32]);
    let error = signer.review(&app.request, &app.auth).unwrap_err();
    assert!(matches!(refusal(error), Refusal::ProtocolRule { .. }));
}

#[tokio::test]
async fn test_grant_paths_the_user_approved_are_what_a_resumed_approval_grants() {
    // The approval was committed but its version wasn't published, from a consent the host
    // saved: the reopened signer gives the claim with the capabilities approved, each with its
    // access.
    let world = World::new();
    let (mut signer, store) = enrolled(&world).await;
    let app = app_choosing(&["media"], &CHOSEN, [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    review.decline(&[CHOSEN[1].0]).unwrap();
    let request = review.request_hash();
    let saved = serde_json::to_vec(&review.consent()).unwrap();
    let consent: ApprovalConsent = serde_json::from_slice(&saved).unwrap();
    let fresh = signer.review(&app.request, &app.auth).unwrap();
    let review = consent.apply_to(fresh).unwrap();
    assert_eq!(review.declined(), [CHOSEN[1].0]);
    *world.homeserver.failing_puts.lock().unwrap() = true;
    signer.approve(review).await.unwrap_err();
    drop(signer);
    *world.homeserver.failing_puts.lock().unwrap() = false;
    let env = world.env_with(store, protocols());
    let mut reopened = Signer::open(env, world.keyring()).await.unwrap();
    reopened.resume().await.unwrap();
    let approved = reopened.approved(&request).unwrap().unwrap();
    let id = app.keys.app_id_bytes();
    let record = format!("{}:rw", app_record_path(&id));
    let kept = [record, cap(CHOSEN[0]), cap(CHOSEN[2])].join(",");
    assert_eq!(approved.caps, kept);
    world.join(&app, &approved);
}

#[tokio::test]
async fn test_grant_paths_a_purpose_a_protocol_starts_to_give_asks_again() {
    // The user approved a path that no protocol explained. A protocol that adds it since says
    // what it is for, which the user hasn't seen (Dispatch spec 12.1 step 1).
    let world = World::new();
    let store = Arc::new(MemoryStore::new());
    let env = world.env_with(store.clone(), Protocols::new(vec![Arc::new(Zine)]).unwrap());
    let mut signer = Signer::create(env, world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    let app = app_choosing(&["zine"], &[(WIDE, PathAccess::ReadWrite)], [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    assert_eq!(review.grant_paths[0].purpose, None);
    drop(signer);

    /// [`Zine`], which adds the folder now.
    struct Zines;
    impl Protocol for Zines {
        fn name(&self) -> &str {
            Zine.name()
        }
        fn scopes(&self) -> Vec<ScopeDef> {
            Zine.scopes()
        }
        fn check_scopes(&self, scopes: &[&str]) -> Result<(), String> {
            Zine.check_scopes(scopes)
        }
        fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
            Zine.permissions(scopes)
        }
        fn grant_paths(&self, app_id: &[u8; 16], scopes: &[&str]) -> Vec<GrantPath> {
            Wide.grant_paths(app_id, scopes)
        }
    }
    let env = world.env_with(store, Protocols::new(vec![Arc::new(Zines)]).unwrap());
    let mut signer = Signer::open(env, world.keyring()).await.unwrap();
    assert_eq!(
        refusal(signer.approve(review).await.unwrap_err()),
        Refusal::ApprovalChanged
    );
    let review = signer.review(&app.request, &app.auth).unwrap();
    assert_eq!(
        review.grant_paths[0].purpose.as_deref(),
        Some("every media file")
    );
}
