//! Every answer to an own app's record read and list page carries the head it is current at
//! (Dispatch wire 7.1, 7.4.9), on the service and on the scripted Dispatch alike: at a serving
//! account, and after a provider loss before any write at the new service.

use std::sync::Arc;

use crate::common::{ORIGIN, app_client, approve_and_join, enroll};
use pubky_dispatch_client::app::{App, AppConfig, RecordTarget};
use pubky_dispatch_client::client::DispatchClient;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::TestIdentity;
use pubky_dispatch_harness::parties::{notes_collection, notes_protocol_with_records};
use pubky_dispatch_harness::{Backend, World};
use pubky_dispatch_signer::{Signer, UserConfirmed};

const RECOVERY: &str = "https://recovery.example";

/// alice's wallet, joined at [`ORIGIN`], with her signer.
async fn wallet(
    world: &World,
) -> (
    TestIdentity,
    Signer,
    App,
    pubky_dispatch_core::keys::AppKeys,
) {
    let who = world.identity("alice").unwrap();
    world.add_dispatch(ORIGIN, &[&who]).await.unwrap();
    let mut signer = Box::pin(enroll(world, &who)).await;
    let (mut app, keys) = Box::pin(approve_and_join(
        world,
        &mut signer,
        &who,
        "wallet",
        None,
        notes_protocol_with_records(),
        AppConfig::default(),
        Arc::new(MemoryStore::new()),
    ))
    .await;
    Box::pin(app.receive(None)).await.unwrap();
    (who, signer, app, keys)
}

/// A record read and a list page each carry the head, of the generation the account serves.
async fn read_and_page_carry_the_head(
    client: &DispatchClient,
    who: &TestIdentity,
    key: &[u8; 32],
    generation: u64,
) {
    let answer = client.record(key).await.unwrap();
    assert_eq!(answer.head.generation, generation);
    assert!(answer.head.seq >= answer.view.seq);
    let page = client
        .records(
            &notes_collection().id(&who.public(), &who.key().naming_key()),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(page.head.generation, generation);
    assert_eq!(page.records.len(), 1);
}

async fn heads_on_record_reads(world: &World) {
    let (who, mut signer, mut app, keys) = wallet(world).await;
    let target = RecordTarget::new(notes_collection(), b"shared");
    let key = app.record_key(&target).unwrap();
    app.put_record(&target, br#"{"n":1}"#, Vec::new())
        .await
        .unwrap();
    let client = app_client(world, &who, &keys, &app, ORIGIN);
    read_and_page_carry_the_head(&client, &who, &key, 1).await;
    // After a provider loss, before any write at the new service: the record the wallet
    // uploaded is read with the new generation's head.
    world.lose_dispatch(ORIGIN);
    world.add_dispatch(RECOVERY, &[&who]).await.unwrap();
    Box::pin(signer.declare_provider_loss(RECOVERY, UserConfirmed::shown_and_confirmed()))
        .await
        .unwrap();
    Box::pin(signer.end_staged_admission()).await.unwrap();
    Box::pin(app.refresh_identity()).await.unwrap();
    Box::pin(app.follow_provider()).await.unwrap();
    let client = app_client(world, &who, &keys, &app, RECOVERY);
    read_and_page_carry_the_head(&client, &who, &key, 2).await;
}

#[tokio::test]
async fn test_record_heads_on_reads_and_pages_service() {
    let Some(world) = World::start(Backend::Service).unwrap() else {
        return;
    };
    Box::pin(heads_on_record_reads(&world)).await;
    world.close().await.unwrap();
}

#[tokio::test]
async fn test_record_heads_on_reads_and_pages_scripted() {
    let Some(world) = World::start(Backend::Scripted).unwrap() else {
        return;
    };
    Box::pin(heads_on_record_reads(&world)).await;
    world.close().await.unwrap();
}
