//! Approving an app, and its join (Dispatch spec 12.1, Dispatch wire 3.9, 3.10).

use std::sync::Arc;

use pubky_dispatch_client::app::{App, AppConfig, AppEvent};
use pubky_dispatch_client::store::MemoryStore;
use serde_json::{Value, json};

use super::enrollment::{enroll, status};
use super::{ORIGIN, STEP_MS, debug_word};
use crate::parties::{Asking, notes_protocol};
use crate::{FlowResult, World};

/// An enrolled identity's signer approves an app, which joins: it delivers its record and
/// registers its first receive key, reads the lists, follows its feed and asks for its key
/// bundle (none is stored: the approval carried its keys); the signer's routine run then
/// sees it among the account's apps.
///
/// Calls, beyond the enrollment's: `PUT /v1/{id}/identity` (the listing version), `POST
/// /v1/{id}/ops` (`app.put`, `receive_key.put`), `GET /v1/{id}/allow`, `GET /v1/{id}/feed`,
/// `GET /v1/{id}/apps/{app_id}/keys`, `GET /v1/{id}/apps`.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn join(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let mut signer = enroll(world, &alice, ORIGIN).await?;

    let asking = Asking::new(world.app_keys(&alice, "wallet")?)?;
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    let approved = signer.approve(review).await?;
    world.outcome("approved", &status(&signer)?);
    signer.claim_delivered(&approved.request).await?;
    world.advance_ms(STEP_MS);

    let request = asking.join_request(alice.public(), &approved)?;
    let store = Arc::new(MemoryStore::new());
    let env = world.app_env(store);
    let config = AppConfig::default();
    let homeserver = Arc::clone(&env.homeserver);
    let publishes_record = config.publishes_record;
    let mut app = App::join(env, notes_protocol(), config, request).await?;
    if !Arc::ptr_eq(&app.homeserver_reader(), &homeserver)
        || app.publishes_record() != publishes_record
    {
        return Err("the joined app does not expose its own read settings".into());
    }
    world.outcome("joined", &app_status(&mut app));
    world.advance_ms(STEP_MS);

    let report = app.receive(None).await?;
    world.outcome(
        "received",
        &json!({
            "events": events(&report.events),
            "stopped": report.stopped,
            "app": app_status(&mut app),
        }),
    );
    world.advance_ms(STEP_MS);
    app.fetch_key_bundle().await?;
    world.outcome("keys fetched", &app_status(&mut app));
    world.advance_ms(STEP_MS);

    // The signer's routine run: it reads the account's apps, the new one among them with
    // its record, and finds nothing due.
    signer.run_due().await?;
    world.outcome("signer ran what is due", &status(&signer)?);
    Ok(())
}

/// What an app shows of itself, for the trace.
pub(crate) fn app_status(app: &mut App) -> Value {
    let raised = events(&app.take_events());
    json!({
        "data_epoch": app.data_epoch(),
        "keys_through": app.keys_through(),
        "cursor_generation": app.cursor().generation,
        "cursor_seq": app.cursor().seq,
        "service_cursor_seq": app.service_cursor().seq,
        "receive_keys": app.receive_key_numbers(),
        "identity_version": app.own_identity().version(),
        "alarm": app.alarm().is_some(),
        "reconcile_mode": app.reconcile_mode(),
        "events": raised,
    })
}

/// The events' names, in order, each with the claim key it is about, if any. What else an
/// event carries differs from run to run.
pub(crate) fn events(events: &[AppEvent]) -> Vec<String> {
    events
        .iter()
        .map(|event| {
            let name = debug_word(event);
            match event {
                AppEvent::ClaimChanged { claim_key }
                | AppEvent::ClaimPinDiffers { claim_key, .. } => {
                    format!("{name} {}", pubky_dispatch_core::enc::b64(claim_key))
                }
                _ => name,
            }
        })
        .collect()
}
