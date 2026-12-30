//! Fixtures for joining and changing providers with a scripted Dispatch at each origin.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use pubky_dispatch_core::records::{Freeze, FreezeBody};
use serde_json::json;

use super::{
    App, AppEnv, AppSpec, Clock, IdentityDoc, Inbox, JoinRequest, Permission, Protocol,
    ScriptedDispatch, StateStore, World, app_keys, seed,
};
use crate::testing::{self, DISPATCH_ORIGIN as ORIGIN};

/// The next service's origin.
pub(crate) const NEXT: &str = "https://next.example";

/// The public router, with the Dispatches of this account by origin.
#[derive(Clone)]
pub(crate) struct Router(Arc<testing::Router>);

impl Router {
    pub(crate) fn of(w: &World) -> Self {
        let router = testing::Router::new();
        router.add_dispatch(ORIGIN, &w.dispatch);
        Self(Arc::new(router))
    }

    /// Route `origin` to `dispatch`, in place of any Dispatch routed there.
    pub(crate) fn add(&self, origin: &str, dispatch: &Arc<ScriptedDispatch>) {
        self.0.add_dispatch(origin, dispatch);
    }

    /// Route `origin` to `transport`, in place of any Dispatch routed there.
    pub(crate) fn add_transport(
        &self,
        origin: &str,
        transport: Arc<dyn crate::transport::Transport>,
    ) {
        self.0.add(origin, transport);
    }

    /// Route nothing to `origin` any more: its service is unreachable.
    pub(crate) fn remove(&self, origin: &str) {
        self.0.remove(origin);
    }

    /// Fail every feed read after the next `reads`, so a read that never ends fails.
    pub(crate) fn limit_feeds(&self, reads: u64) {
        self.0.limit_feeds(reads);
    }

    /// Every request sent, as `"METHOD origin path"`, in order.
    pub(crate) fn log(&self) -> Vec<String> {
        self.0.log()
    }

    pub(crate) fn env(&self, w: &World, store: Arc<dyn StateStore>) -> AppEnv {
        w.signer.env_with(store, self.transport())
    }

    pub(super) fn transport(&self) -> Arc<dyn crate::transport::Transport> {
        Arc::clone(&self.0) as Arc<dyn crate::transport::Transport>
    }
}

/// The signer approves the wallet's keys for `sample-a` with `permissions`.
pub(crate) fn approve_with(w: &World, permissions: &[Permission]) -> JoinRequest {
    let app = AppSpec::new(&["sample-a"]).with_permissions(permissions);
    w.signer.approve(&app_keys("wallet"), &app).unwrap()
}

pub(super) async fn join_with_world_store() -> (World, Router, App) {
    let w = World::new();
    let router = Router::of(&w);
    let app = join(&w, &router).await;
    (w, router, app)
}

pub(crate) async fn join_on(
    w: &World,
    router: &Router,
    store: Arc<dyn StateStore>,
    protocol: Arc<dyn Protocol>,
    permissions: &[Permission],
) -> App {
    App::join(
        router.env(w, store),
        protocol,
        World::config(),
        approve_with(w, permissions),
    )
    .await
    .unwrap()
}

pub(super) async fn join_with_permissions(
    w: &World,
    router: &Router,
    permissions: &[Permission],
) -> App {
    join_on(
        w,
        router,
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        w.protocol.clone(),
        permissions,
    )
    .await
}

pub(crate) async fn join(w: &World, router: &Router) -> App {
    join_with_permissions(w, router, &[Permission::ReplyAdd]).await
}

pub(crate) fn next_key() -> SigningKey {
    SigningKey::from_bytes(&seed("service/alice/next"))
}

/// The signer's freeze naming the next service at `NEXT`.
pub(crate) fn freeze_for(w: &World, next: &SigningKey, next_generation: u64) -> Freeze {
    Freeze::sign(
        &w.alice,
        FreezeBody {
            identity: w.alice.public(),
            inbox: Inbox::new(NEXT, next.verifying_key().to_bytes()),
            next_generation,
            issued_at: w.clock.now_ms(),
            nonce: [next_generation as u8; 16],
        },
    )
    .unwrap()
}

/// The signer delivers alice's next version naming `inbox` at `generation` to `to`, and
/// publishes it.
pub(crate) fn publish_at(
    w: &World,
    to: &ScriptedDispatch,
    inbox: Inbox,
    generation: u64,
    recovery_from: Option<u64>,
) -> IdentityDoc {
    let doc = w
        .signer
        .sign_next(|body| {
            body.generation = generation;
            body.inbox = inbox;
            body.recovery_from = recovery_from;
        })
        .unwrap();
    to.deliver_identity(&doc).unwrap();
    doc
}

pub(crate) fn note_at(w: &World, dispatch: &ScriptedDispatch, to: [u8; 16], text: &str) -> u64 {
    dispatch
        .send(
            &w.bob,
            &w.bob_keys,
            &w.bob_cert,
            "sample.note",
            json!({ "text": text }),
            &[to],
        )
        .unwrap()
        .0
}

/// The same origin under a new key at generation 2, published (a key change in place).
pub(crate) fn change_key(w: &World, router: &Router) -> Arc<ScriptedDispatch> {
    let pending = SigningKey::from_bytes(&seed("service/alice/pending"));
    let changed = w.dispatch.change_key_into(pending.to_bytes());
    router.add(ORIGIN, &changed);
    publish_at(
        w,
        &changed,
        Inbox::new(ORIGIN, pending.verifying_key().to_bytes()),
        2,
        None,
    );
    changed
}

/// A third service's origin.
pub(crate) const THIRD: &str = "https://third.example";

/// A service recovering alice's account at `generation` after the loss of `from`, at
/// `THIRD`, with the signer's document naming it delivered and published.
pub(crate) fn third_recovering(
    w: &World,
    router: &Router,
    generation: u64,
    from: u64,
) -> Arc<ScriptedDispatch> {
    let key = SigningKey::from_bytes(&seed("service/alice/third"));
    let third = ScriptedDispatch::recovering(
        &w.alice,
        key.to_bytes(),
        Arc::clone(&w.clock),
        generation,
        from,
    )
    .unwrap();
    router.add(THIRD, &third);
    publish_at(
        w,
        &third,
        Inbox::new(THIRD, key.verifying_key().to_bytes()),
        generation,
        Some(from),
    );
    third
}

/// A provider loss of generation 1, declared at a new service at `NEXT`; the old service
/// still answers.
pub(super) fn declare_loss(w: &World, router: &Router) -> Arc<ScriptedDispatch> {
    let n_key = next_key();
    let next = ScriptedDispatch::recovering(&w.alice, n_key.to_bytes(), Arc::clone(&w.clock), 2, 1)
        .unwrap();
    router.add(NEXT, &next);
    publish_at(
        w,
        &next,
        Inbox::new(NEXT, n_key.verifying_key().to_bytes()),
        2,
        Some(1),
    );
    next
}
