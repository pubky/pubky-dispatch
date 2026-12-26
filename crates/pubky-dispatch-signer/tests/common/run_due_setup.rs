//! Apps, renewal checks and clock changes for routine runs.

use std::sync::Arc;

use crate::common::{App, World};
use pubky_dispatch_client::clock::Clock;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::DISPATCH_ORIGIN;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::{IDENTITY_PATH, Limits};
use pubky_dispatch_signer::Signer;

pub(super) const DAY_MS: u64 = 24 * 60 * 60 * 1000;
pub(super) const LIFETIME_MS: u64 = 365 * DAY_MS;

/// The `n` apps of these tests, each with keys of its own.
pub(super) fn apps(n: u8) -> Vec<App> {
    (0..n)
        .map(|i| {
            App::with_keys(
                AppKeys::from_secrets([i + 1; 32], [i + 101; 32]),
                &["notes"],
                None,
                [i + 1; 32],
            )
        })
        .collect()
}

pub(super) fn allow_many_apps(world: &World) {
    world.dispatch.set_enroll_limits(Limits {
        app_limit: 40,
        ..Limits::default()
    });
}

/// A signer enrolled at a Dispatch that lets it list up to 40 apps.
pub(super) async fn enrolled_for_many(world: &World) -> Signer {
    allow_many_apps(world);
    let store = Arc::new(MemoryStore::new());
    let mut signer = Signer::create(world.env(store), world.keyring(), DISPATCH_ORIGIN)
        .await
        .unwrap();
    signer.resume().await.unwrap();
    signer
}

/// The App IDs whose listed certificate in the newest version was issued at or after `since`.
pub(super) fn renewed_since(signer: &Signer, ids: &[[u8; 16]], since: u64) -> Vec<[u8; 16]> {
    let doc = signer.identity_doc().unwrap().unwrap();
    let certs = signer.certificates().unwrap();
    ids.iter()
        .copied()
        .filter(|id| {
            let hash = doc.listed_cert(id).unwrap();
            certs
                .iter()
                .find(|c| c.hash() == hash)
                .is_some_and(|c| c.issued_at() >= since)
        })
        .collect()
}

/// Make the run's first read of the Homeserver's copy move the device clock by `ms`, ahead
/// or, negative, back.
pub(super) fn clock_moves_at_the_first_read(world: &World, ms: i64) {
    let clock = Arc::clone(&world.clock);
    *world.homeserver.after_get.lock().unwrap() = Some((
        IDENTITY_PATH.to_owned(),
        1,
        Box::new(move || {
            let now = clock.now_ms();
            clock.set_ms(now.saturating_add_signed(ms));
        }),
    ));
}
