//! Restored delivery deadlines while a lagging app prepares an append (Dispatch spec 11).
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use pubky_dispatch_client::app::{App, AppConfig, OutgoingMessage};
use pubky_dispatch_client::clock::{Clock, TestClock};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::{TestIdentity, TestProtocol};
use pubky_dispatch_client::transport::{BoxFuture, Request, Response, Transport, TransportError};
use pubky_dispatch_core::enc::pubky_id;
use pubky_dispatch_core::records::{CLOCK_TOLERANCE_MS, DAY_MS};
use pubky_dispatch_harness::parties::{Asking, NOTE_KIND, notes_protocol};
use pubky_dispatch_harness::{Backend, World};
use pubky_dispatch_signer::Signer;
use serde_json::json;

const ORIGIN: &str = "https://dispatch.example";
const DEVICE_LAG_MS: u64 = 120_000;

struct Behind(Arc<TestClock>);

impl Clock for Behind {
    fn now_ms(&self) -> u64 {
        self.0.now_ms() - DEVICE_LAG_MS
    }
}

/// The app's transport, on which the first read of `of`'s directory takes `ms` of the clock:
/// a step of a message's try after the try took its service time.
struct SlowDirectory {
    inner: Arc<dyn Transport>,
    clock: Arc<TestClock>,
    of: [u8; 32],
    ms: Mutex<Option<u64>>,
}

impl Transport for SlowDirectory {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        Box::pin(Arc::clone(&self.clock).sleep(ms))
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(async move {
            let directory = request.method == "GET"
                && request.path_and_query.contains(&pubky_id(&self.of))
                && request.path_and_query.ends_with("/directory");
            let answer = self.inner.send(request).await;
            if directory && let Some(ms) = self.ms.lock().unwrap().take() {
                self.clock.advance_ms(ms);
            }
            answer
        })
    }
}

async fn join(world: &World, who: &TestIdentity, name: &str) -> (App, Arc<TestProtocol>) {
    let mut signer = Box::pin(Signer::create(
        world.signer_env(who, Arc::new(MemoryStore::new())).unwrap(),
        world.keyring(who).unwrap(),
        ORIGIN,
    ))
    .await
    .unwrap();
    Box::pin(signer.resume()).await.unwrap();
    let asking = Asking::new(world.app_keys(who, name).unwrap()).unwrap();
    let checked = signer
        .review(asking.request.signed(), &asking.auth)
        .unwrap();
    let approved = Box::pin(signer.approve(checked)).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let protocol = notes_protocol();
    let mut app = Box::pin(App::join(
        world.app_env(Arc::new(MemoryStore::new())),
        protocol.clone(),
        AppConfig::default(),
        asking.join_request(who.public(), &approved).unwrap(),
    ))
    .await
    .unwrap();
    Box::pin(app.receive_and_look_up(None)).await.unwrap();
    (app, protocol)
}

async fn prepare_at_deadline(world: &World, elapsed: u64) {
    let alice = world.identity("alice").unwrap();
    let bob = world.identity("bob").unwrap();
    world.add_dispatch(ORIGIN, &[&alice, &bob]).await.unwrap();
    let (mut wallet, wallet_protocol) = Box::pin(join(world, &alice, "wallet")).await;
    let (mut shop, shop_protocol) = Box::pin(join(world, &bob, "shop")).await;
    Box::pin(shop.invite(&alice.public())).await.unwrap();
    let signed = wallet
        .sign_message(OutgoingMessage::new(
            bob.public(),
            NOTE_KIND,
            json!({"text": "hello"}).as_object().unwrap().clone(),
        ))
        .unwrap();
    Box::pin(wallet.queue_signed(signed.clone())).await.unwrap();
    let verified = wallet.highest_service_time().unwrap();
    let backup = Box::pin(wallet.backup()).await.unwrap();
    drop(wallet);
    let mut env = world.app_env(Arc::new(MemoryStore::new()));
    env.clock = Arc::new(Behind(world.clock().clone()));
    let directory = Arc::new(SlowDirectory {
        inner: env.transport,
        clock: world.clock().clone(),
        of: bob.public(),
        ms: Mutex::new(None),
    });
    env.transport = directory.clone();
    let mut restored = Box::pin(App::restore(
        env,
        wallet_protocol,
        AppConfig::default(),
        &backup,
    ))
    .await
    .unwrap();
    Box::pin(restored.refresh_identity()).await.unwrap();
    // The protocol, after its read, still wants the message the restore holds.
    for held in restored.restore_held_messages("notes").await.unwrap() {
        restored
            .release_restore_hold(
                "notes",
                &held,
                pubky_dispatch_client::app::ReplyGrantOnRelease::IfOwed,
            )
            .await
            .unwrap();
    }
    let deadline = verified - CLOCK_TOLERANCE_MS + 30 * DAY_MS;
    world.advance_ms(deadline - 1 - world.now_ms());
    let reads = world.files().identity_reads(&bob.public());
    *directory.ms.lock().unwrap() = Some(elapsed);
    let from = world.trace_len();
    let report = Box::pin(restored.flush_outbox()).await.unwrap();
    assert_eq!(world.files().identity_reads(&bob.public()), reads + 1);
    assert!(directory.ms.lock().unwrap().is_none());
    assert_eq!(world.now_ms(), deadline - 1 + elapsed);
    let appends = world.trace().lines[from..]
        .iter()
        .filter(|line| line.label.contains(" POST ") && line.label.ends_with("/inbox"))
        .count();
    if elapsed == 1 {
        assert_eq!(appends, 1, "equality allows the prepared append");
        assert_eq!(report.done, vec![signed.msg_id().to_owned()]);
    } else {
        assert_eq!(appends, 0, "preparation exhausted the replay window");
        assert_eq!(report.unknown, vec![signed.msg_id().to_owned()]);
    }
    Box::pin(shop.receive_and_look_up(None)).await.unwrap();
    assert_eq!(shop_protocol.received().len(), usize::from(elapsed == 1));
}

#[tokio::test]
async fn test_replay_preparation_clock_on_both_backends() {
    for backend in [Backend::Scripted, Backend::Service] {
        for elapsed in [1, 2] {
            let Some(world) = World::start(backend).unwrap() else {
                continue;
            };
            Box::pin(prepare_at_deadline(&world, elapsed)).await;
            world.close().await.unwrap();
        }
    }
}
