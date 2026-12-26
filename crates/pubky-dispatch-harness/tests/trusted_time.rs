//! What apps and signers do while a service has no trusted time for hours, and once it has it
//! again (Dispatch spec 10.1).
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::app::{App, AppConfig, AppError, OutgoingMessage, ProviderHealth};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::{TestIdentity, TestProtocol};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::DAY_MS;
use pubky_dispatch_harness::parties::{Asking, NOTE_KIND, notes_protocol};
use pubky_dispatch_harness::{Backend, World};
use pubky_dispatch_signer::{Signer, SignerError, SignerStatus, UserConfirmed};
use serde_json::json;

const ORIGIN: &str = "https://dispatch.example";
const HOUR_MS: u64 = 3_600_000;

async fn set_up(world: &World, who: &TestIdentity) -> Signer {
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

async fn join(
    world: &World,
    signer: &mut Signer,
    who: &TestIdentity,
    name: &str,
) -> (App, Arc<TestProtocol>) {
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

fn note(to: &TestIdentity, text: &str) -> OutgoingMessage {
    OutgoingMessage::new(
        to.public(),
        NOTE_KIND,
        json!({ "text": text }).as_object().unwrap().clone(),
    )
}

/// Whether the signer's call ended with the service's `503 unavailable`, checked with its key
/// or, before the signer holds one, not.
fn waits(error: &SignerError) -> bool {
    match error {
        SignerError::Dispatch(error) => {
            error.code() == Some(ErrorCode::Unavailable)
                || matches!(error, ClientError::BadServiceSignature { status: 503 })
        }
        _ => false,
    }
}

#[tokio::test]
async fn test_trusted_time_missing_for_hours_loses_nothing_and_asks_nothing() {
    // The time servers stay away until the last sample is too old, and for eight hours more.
    // An app has a message to send, a signer a revocation to make, and another identity is
    // being set up. Every request is answered `503`, and everyone asks again: no alarm, no
    // alert, no other status, nothing given up. From the first sample on, the same calls
    // finish what was pending, each once, with no confirmation asked.
    let Some(world) = World::start(Backend::Service).unwrap() else {
        return;
    };
    let alice = world.identity("alice").unwrap();
    let bob = world.identity("bob").unwrap();
    let carol = world.identity("carol").unwrap();
    world
        .add_dispatch(ORIGIN, &[&alice, &bob, &carol])
        .await
        .unwrap();
    let mut alices = set_up(&world, &alice).await;
    let mut bobs = set_up(&world, &bob).await;
    let (mut wallet, _) = Box::pin(join(&world, &mut alices, &alice, "wallet")).await;
    let (tablet, _) = Box::pin(join(&world, &mut alices, &alice, "tablet")).await;
    let tablet_id = world.app_keys(&alice, "tablet").unwrap().app_id_bytes();
    drop(tablet);
    let (mut shop, received) = Box::pin(join(&world, &mut bobs, &bob, "shop")).await;
    Box::pin(shop.invite(&alice.public())).await.unwrap();

    // Time passes and no sample comes: `World::advance_ms` would give one.
    world.clock().advance_ms(DAY_MS + 1);
    let answers: Arc<Mutex<BTreeMap<u16, usize>>> = Arc::default();
    let counted = Arc::clone(&answers);
    world.distort(move |_, response| {
        *counted.lock().unwrap().entry(response.status).or_default() += 1;
    });
    let before = wallet
        .sign_message(note(&bob, "signed as it began"))
        .unwrap();
    let before_id = Box::pin(wallet.queue_signed(before)).await.unwrap();
    let error = Box::pin(alices.revoke(tablet_id, None, UserConfirmed::shown_and_confirmed()))
        .await
        .unwrap_err();
    assert!(waits(&error), "{error:?}");
    let alerts = alices.alerts().to_vec();
    let store = Arc::new(MemoryStore::new());
    drop(
        Box::pin(Signer::create(
            world.signer_env(&carol, store.clone()).unwrap(),
            world.keyring(&carol).unwrap(),
            ORIGIN,
        ))
        .await,
    );
    let mut carols = Signer::open(
        world.signer_env(&carol, store).unwrap(),
        world.keyring(&carol).unwrap(),
    )
    .await
    .unwrap();
    let setting_up = carols.status();
    assert_ne!(setting_up, SignerStatus::Signing);

    let mut during_id = None;
    for hour in 0..8 {
        world.clock().advance_ms(HOUR_MS);
        if hour == 4 {
            let during = wallet.sign_message(note(&bob, "signed meanwhile")).unwrap();
            during_id = Some(Box::pin(wallet.queue_signed(during)).await.unwrap());
        }
        for app in [&mut wallet, &mut shop] {
            for _ in 0..3 {
                let read = Box::pin(app.receive_and_look_up(None)).await;
                assert!(
                    matches!(&read, Err(AppError::Dispatch(error)) if error.code() == Some(ErrorCode::Unavailable)),
                    "{read:?}"
                );
            }
            let sent = Box::pin(app.flush_outbox()).await.unwrap();
            assert!(
                [&sent.done, &sent.failed, &sent.undelivered, &sent.unknown]
                    .iter()
                    .all(|ended| ended.is_empty()),
                "{sent:?}"
            );
            assert_eq!(app.alarm(), None);
        }
        let error = Box::pin(alices.run_due()).await.unwrap_err();
        assert!(waits(&error), "{error:?}");
        assert_eq!(alices.status(), SignerStatus::Signing);
        assert_eq!(alices.alerts(), alerts);
        let error = Box::pin(carols.run_due()).await.unwrap_err();
        assert!(waits(&error), "{error:?}");
        assert_eq!(carols.status(), setting_up);
        assert!(carols.alerts().is_empty(), "{:?}", carols.alerts());
    }
    assert!(matches!(
        wallet.provider_health(),
        ProviderHealth::Unreachable { .. }
    ));
    let refused = std::mem::take(&mut *answers.lock().unwrap());
    assert_eq!(refused.keys().copied().collect::<Vec<_>>(), vec![503]);

    // The first sample: the same calls go on.
    world.advance_ms(1_000);
    Box::pin(alices.run_due()).await.unwrap();
    let doc = alices.identity_doc().unwrap().unwrap();
    assert!(doc.listed_cert(&tablet_id).is_none());
    assert_eq!(alices.status(), SignerStatus::Signing);
    Box::pin(carols.run_due()).await.unwrap();
    assert_eq!(carols.status(), SignerStatus::Signing);
    for _ in 0..2 {
        Box::pin(wallet.receive_and_look_up(None)).await.unwrap();
        Box::pin(wallet.flush_outbox()).await.unwrap();
        Box::pin(shop.receive_and_look_up(None)).await.unwrap();
    }
    let during_id = during_id.unwrap();
    assert_ne!(before_id, during_id);
    let delivered = received.received();
    assert_eq!(delivered.len(), 2);
    for id in [before_id, during_id] {
        assert!(
            delivered.iter().any(|m| m.message.msg_id == id),
            "missing {id}"
        );
    }
    assert_eq!(wallet.provider_health(), ProviderHealth::Ok);
    assert_eq!(shop.provider_health(), ProviderHealth::Ok);
    world.close().await.unwrap();
}
