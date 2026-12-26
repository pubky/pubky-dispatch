//! Two identities at one Dispatch: one saves the other as a kept peer, the other sends it a
//! message, and the recipient reads and applies it (Dispatch spec 7, 8, Dispatch wire 7.4.3 to
//! 7.4.5, 7.4.10).

use std::sync::Arc;

use pubky_dispatch_client::app::{App, AppConfig, OutgoingMessage};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::{TestIdentity, TestProtocol};
use pubky_dispatch_signer::Signer;
use serde_json::json;

use super::enrollment::{enroll, status};
use super::join::{app_status, events};
use super::{ORIGIN, STEP_MS};
use crate::parties::{Asking, NOTE_KIND, notes_protocol, notes_protocol_with_records};
use crate::{FlowResult, World};

/// alice's wallet saves bob as a kept peer; bob's shop looks alice up, delivers bob's
/// `identity.json` to her Dispatch and appends a message to her inbox; alice's wallet reads it
/// from its feed, applies it and moves its cursor.
///
/// Calls, beyond the join's: `POST /v1/{id}/ops` (`allow.put`, the cursor move), `GET
/// /v1/{id}/directory`, `PUT /v1/{id}/peers`, `POST /v1/{id}/inbox`, `GET /v1/{id}/feed`
/// with an entry.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn messaging(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let bob = world.identity("bob")?;
    world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
    let mut alice_signer = enroll(world, &alice, ORIGIN).await?;
    let mut bob_signer = enroll(world, &bob, ORIGIN).await?;
    let (mut wallet, wallet_protocol) = joined(world, &alice, &mut alice_signer, "wallet").await?;
    let (mut shop, _) = joined(world, &bob, &mut bob_signer, "shop").await?;

    // alice admits bob.
    wallet.keep_peer(&bob.public()).await?;
    world.outcome("kept peer saved", &app_status(&mut wallet));
    world.advance_ms(STEP_MS);

    // bob's shop sends alice a note.
    let mut body = serde_json::Map::new();
    body.insert("text".into(), json!("hello"));
    let (_, delivery) = shop
        .send(OutgoingMessage::new(alice.public(), NOTE_KIND, body))
        .await?;
    world.outcome(
        "sent",
        &json!({
            "delivery": format!("{delivery:?}").split(' ').next(),
            "app": app_status(&mut shop),
        }),
    );
    world.advance_ms(STEP_MS);

    // alice's wallet reads its feed, applies the message and moves its cursor.
    let report = wallet.receive_and_look_up(None).await?;
    wallet.flush_cursor().await?;
    let received = wallet_protocol.received();
    world.outcome(
        "received",
        &json!({
            "events": events(&report.events),
            "stopped": report.stopped,
            "messages": received.len(),
            "kinds": received.iter().map(|message| message.message.kind.clone()).collect::<Vec<_>>(),
            "app": app_status(&mut wallet),
        }),
    );
    world.advance_ms(STEP_MS);

    // Both signers' routine runs: each sees its app, and alice's the entry read.
    alice_signer.run_due().await?;
    world.outcome("alice's signer ran what is due", &status(&alice_signer)?);
    bob_signer.run_due().await?;
    world.outcome("bob's signer ran what is due", &status(&bob_signer)?);
    Ok(())
}

/// `identity`'s app `name`, approved by `signer` for the [`NOTES`](crate::parties::NOTES)
/// scope and joined, with its protocol.
pub(crate) async fn joined(
    world: &World,
    identity: &TestIdentity,
    signer: &mut Signer,
    name: &str,
) -> Result<(App, Arc<TestProtocol>), Box<dyn std::error::Error>> {
    let asking = Asking::new(world.app_keys(identity, name)?)?;
    joined_as(world, identity, signer, asking, notes_protocol()).await
}

/// Join a notes app with the records collection and default configuration.
pub(super) async fn joined_with_records(
    world: &World,
    identity: &TestIdentity,
    signer: &mut Signer,
    name: &str,
) -> Result<(App, Arc<TestProtocol>), Box<dyn std::error::Error>> {
    let asking = Asking::new(world.app_keys(identity, name)?)?;
    Box::pin(joined_as(
        world,
        identity,
        signer,
        asking,
        notes_protocol_with_records(),
    ))
    .await
}

/// The app that asks with `asking`, approved by `identity`'s `signer` and joined with
/// `protocol`.
pub(crate) async fn joined_as(
    world: &World,
    identity: &TestIdentity,
    signer: &mut Signer,
    asking: Asking,
    protocol: Arc<TestProtocol>,
) -> Result<(App, Arc<TestProtocol>), Box<dyn std::error::Error>> {
    joined_with(
        world,
        identity,
        signer,
        asking,
        protocol,
        AppConfig::default(),
    )
    .await
}

/// As [`joined_as`], with the integrator's choices `config`.
pub(crate) async fn joined_with(
    world: &World,
    identity: &TestIdentity,
    signer: &mut Signer,
    asking: Asking,
    protocol: Arc<TestProtocol>,
    config: AppConfig,
) -> Result<(App, Arc<TestProtocol>), Box<dyn std::error::Error>> {
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    let approved = Box::pin(signer.approve(review)).await?;
    signer.claim_delivered(&approved.request).await?;
    world.advance_ms(STEP_MS);
    let mut app = Box::pin(App::join(
        world.app_env(Arc::new(MemoryStore::new())),
        protocol.clone(),
        config,
        asking.join_request(identity.public(), &approved)?,
    ))
    .await?;
    Box::pin(app.receive_and_look_up(None)).await?;
    world.outcome("joined", &app_status(&mut app));
    world.advance_ms(STEP_MS);
    Ok((app, protocol))
}
