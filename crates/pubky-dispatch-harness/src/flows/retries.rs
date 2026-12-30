//! Retries: a call whose answer was lost, or that never reached the Dispatch, made again
//! (Dispatch wire 6.4 step 5, 7.4.1, 7.4.2, 7.4.3). The faults are the transport's
//! ([`World::lose_answer`], [`World::unreachable`]), so each retry meets the Dispatch as it
//! really is after the first try.

use std::sync::Arc;

use pubky_dispatch_client::app::{
    App, AppConfig, ClaimOp, LeaveMode, ObligationDeadline, OutgoingMessage,
};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_signer::{CertChange, Signer, UserConfirmed};
use serde_json::{Value, json};

use super::enrollment::{enroll, status};
use super::join::{app_status, events};
use super::messaging::joined;
use super::{ORIGIN, STEP_MS};
use crate::parties::{Asking, NOTE_KIND, notes_protocol};
use crate::{FlowResult, World};

/// How a call ended, for the trace: nothing of an error but its kind, which names no key
/// and no time.
fn ended<T, E: std::fmt::Debug>(result: &Result<T, E>) -> Value {
    match result {
        Ok(_) => json!({ "ok": true }),
        Err(error) => {
            let shown = format!("{error:?}");
            // The variants' names, without what they carry.
            let kinds: Vec<&str> = shown
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|word| word.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
                .take(4)
                .collect();
            json!({ "ok": false, "error": kinds.join(" ") })
        }
    }
}

/// The signer's calls, each failed once and made again: the enrollment's answer is lost;
/// the first `identity.json` never reaches the Dispatch; an approval's delivery is answered
/// and the answer lost; a renewal's batch is answered and the answer lost.
///
/// Calls: `POST /v1/enroll` twice with the same enrollment; `PUT /v1/{id}/identity` again
/// after a failed connection, and again with the same bytes after a lost answer; the
/// signer's `POST /v1/{id}/ops` again with the same batch.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn signer_retries(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let store = Arc::new(crate::store::KeptCommits::new());
    let env = world.signer_env(&alice, store.clone())?;
    let mut signer = Signer::create(env, world.keyring(&alice)?, ORIGIN).await?;

    world.lose_answer("POST", "/v1/enroll");
    let lost = signer.resume().await;
    world.outcome("the enrollment's answer was lost", &ended(&lost));
    let pending_enrollment = store.as_of(store.commits())?;
    world.advance_ms(STEP_MS);
    world.unreachable("PUT", "/identity");
    let unreached = signer.resume().await;
    world.outcome(
        "enrolled again, the first delivery didn't arrive",
        &ended(&unreached),
    );
    world.advance_ms(STEP_MS);
    signer.resume().await?;
    world.outcome("enrolled and delivered", &status(&signer)?);
    world.advance_ms(STEP_MS);

    // The saved install still holds its opening enrollment. The delivery has since given
    // the account a positive count and head (Dispatch account binding 3).
    let from = world.trace_len();
    let env = world.signer_env(&alice, Arc::new(pending_enrollment))?;
    let mut restored = Signer::open(env, world.keyring(&alice)?).await?;
    world.unreachable("PUT", "/identity");
    let resumed = restored.resume().await;
    let confirmed = world.trace().lines.iter().skip(from).any(|line| {
        line.label == "{alice} POST /v1/enroll"
            && line
                .facts
                .get("status")
                .is_some_and(|status| status == "200")
    });
    if !confirmed {
        return Err(
            "the saved opening enrollment did not recover its receipt after delivery".into(),
        );
    }
    world.outcome(
        "the restored signer recovered its opening receipt",
        &ended(&resumed),
    );
    drop(restored);

    // An approval whose delivery the Dispatch took, and whose answer was lost.
    let asking = Asking::new(world.app_keys(&alice, "wallet")?)?;
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    let request = review.request_hash();
    world.lose_answer("PUT", "/identity");
    let lost = signer.approve(review).await;
    world.outcome(
        "the approval's delivery was answered and the answer lost",
        &ended(&lost),
    );
    world.advance_ms(STEP_MS);
    signer.resume().await?;
    world.outcome("the approval's delivery sent again", &status(&signer)?);
    let approved = signer
        .approved(&request)?
        .ok_or("the approval isn't kept after its delivery")?;
    signer.claim_delivered(&request).await?;
    let mut wallet = App::join(
        world.app_env(Arc::new(MemoryStore::new())),
        notes_protocol(),
        AppConfig::default(),
        asking.join_request(alice.public(), &approved)?,
    )
    .await?;
    wallet.receive(None).await?;
    world.outcome("joined", &app_status(&mut wallet));
    world.advance_ms(STEP_MS);

    // A renewal whose first batch the Dispatch took, and whose answer was lost.
    world.lose_answer("POST", "/ops");
    let lost = signer.renew(wallet.app_id(), CertChange::default()).await;
    world.outcome(
        "the renewal's batch was answered and the answer lost",
        &ended(&lost),
    );
    world.advance_ms(STEP_MS);
    signer.resume().await?;
    world.outcome("the renewal finished", &status(&signer)?);
    let report = wallet.receive(None).await?;
    world.outcome(
        "the wallet after the renewal",
        &json!({ "events": events(&report.events), "app": app_status(&mut wallet) }),
    );
    if world.faults_left() != 0 {
        return Err("a fault met no request".into());
    }
    Ok(())
}

/// An app's batches, each failed once: its registration when it joins, a kept peer it saves,
/// a cursor move alone, and a batch that never reaches the Dispatch.
///
/// After a lost answer the app keeps the batch. The registration is sent again when the
/// app is loaded and reads. A later batch is sent again, as it was, by the next read before
/// its feed, and the Dispatch answers with the original proofs (Dispatch wire 6.4 step 5); the
/// read then finds the operation in its feed, and the next write sends only its own batch.
///
/// Calls: `POST /v1/{id}/ops` again with the same batch after a lost answer (the
/// registration; an `allow.put`, by the next read; a `cursor.set` alone), and again after a
/// failed connection, by the next write.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn app_retries(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let bob = world.identity("bob")?;
    let carol = world.identity("carol")?;
    let dave = world.identity("dave")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let mut signer = enroll(world, &alice, ORIGIN).await?;

    // The registration's answer is lost: the join fails, and the app is loaded from its
    // store and sends the registration again at its next read.
    let asking = Asking::new(world.app_keys(&alice, "wallet")?)?;
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    let approved = signer.approve(review).await?;
    signer.claim_delivered(&approved.request).await?;
    world.advance_ms(STEP_MS);
    let store = Arc::new(MemoryStore::new());
    world.lose_answer("POST", "/ops");
    let lost = App::join(
        world.app_env(store.clone()),
        notes_protocol(),
        AppConfig::default(),
        asking.join_request(alice.public(), &approved)?,
    )
    .await;
    world.outcome("the registration's answer was lost", &ended(&lost));
    drop(lost);
    world.advance_ms(STEP_MS);
    let mut wallet = App::load(
        world.app_env(store),
        notes_protocol(),
        AppConfig::default(),
        asking.keys.app_id_bytes(),
    )
    .await?;
    let report = wallet.receive_and_look_up(None).await?;
    world.outcome(
        "loaded, and the registration sent again",
        &json!({ "events": events(&report.events), "app": app_status(&mut wallet) }),
    );
    world.advance_ms(STEP_MS);

    // A kept peer whose batch the Dispatch took, and whose answer was lost. The next read sends
    // the kept batch again first, then finds the kept peer in the feed.
    world.lose_answer("POST", "/ops");
    let lost = wallet.keep_peer(&bob.public()).await;
    world.outcome(
        "the kept peer's batch was answered and the answer lost",
        &json!({ "ended": ended(&lost), "admits": wallet.admits(&bob.public()).await? }),
    );
    world.advance_ms(STEP_MS);
    let report = wallet.receive_and_look_up(None).await?;
    world.outcome(
        "the wallet finds its kept peer in its feed",
        &json!({
            "events": events(&report.events),
            "admits": wallet.admits(&bob.public()).await?,
            "app": app_status(&mut wallet),
        }),
    );
    world.advance_ms(STEP_MS);

    // The read settled the kept batch: the next write sends only its own.
    wallet.keep_peer(&carol.public()).await?;
    world.outcome(
        "the next write",
        &json!({
            "admits": wallet.admits(&carol.public()).await?,
            "app": app_status(&mut wallet),
        }),
    );
    world.advance_ms(STEP_MS);

    // A cursor move alone, answered and the answer lost. The signer delivers a version the
    // wallet reads from its feed, which leaves the wallet's cursor to move.
    signer.set_record_max_age(Some(7 * 24 * 3_600)).await?;
    world.advance_ms(STEP_MS);
    let report = wallet.receive_and_look_up(None).await?;
    world.outcome(
        "the wallet read a new version",
        &json!({ "events": events(&report.events), "app": app_status(&mut wallet) }),
    );
    world.lose_answer("POST", "/ops");
    let lost = wallet.flush_cursor().await;
    world.outcome(
        "the cursor move was answered and the answer lost",
        &ended(&lost),
    );
    world.advance_ms(STEP_MS);
    let again = wallet.flush_cursor().await;
    world.outcome(
        "the cursor move sent again",
        &json!({ "ended": ended(&again), "app": app_status(&mut wallet) }),
    );
    world.advance_ms(STEP_MS);

    // A kept peer whose batch never reached the Dispatch, saved again.
    world.unreachable("POST", "/ops");
    let unreached = wallet.keep_peer(&dave.public()).await;
    world.outcome(
        "a kept peer's batch didn't arrive",
        &json!({ "ended": ended(&unreached), "admits": wallet.admits(&dave.public()).await? }),
    );
    world.advance_ms(STEP_MS);
    let again = wallet.keep_peer(&dave.public()).await;
    world.outcome(
        "the kept peer saved again",
        &json!({
            "ended": ended(&again),
            "admits": wallet.admits(&dave.public()).await?,
            "app": app_status(&mut wallet),
        }),
    );
    if world.faults_left() != 0 {
        return Err("a fault met no request".into());
    }
    Ok(())
}

/// A message whose append the recipient's Dispatch took, and whose answer was lost: the
/// sender sends the same envelope again, and the recipient gets the message once.
///
/// Calls: `POST /v1/{id}/inbox` twice with the same envelope (the retry by content of
/// Dispatch wire 7.4.3), and the recipient's `GET /v1/{id}/feed`.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn append_retry(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let bob = world.identity("bob")?;
    world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
    let mut alice_signer = enroll(world, &alice, ORIGIN).await?;
    let mut bob_signer = enroll(world, &bob, ORIGIN).await?;
    let (mut wallet, wallet_protocol) = joined(world, &alice, &mut alice_signer, "wallet").await?;
    let (mut shop, _) = joined(world, &bob, &mut bob_signer, "shop").await?;
    wallet.keep_peer(&bob.public()).await?;
    world.advance_ms(STEP_MS);

    let mut body = serde_json::Map::new();
    body.insert("text".into(), json!("hello"));
    world.lose_answer("POST", "/inbox");
    let (msg_id, delivery) = shop
        .send(OutgoingMessage::new(alice.public(), NOTE_KIND, body))
        .await?;
    world.outcome(
        "the append was answered and the answer lost",
        &json!({
            "delivery": format!("{delivery:?}").split(' ').next(),
            "events": events(&shop.take_events()),
        }),
    );
    world.advance_ms(STEP_MS);
    let flushed = shop.flush_outbox().await?;
    let delivery = shop.delivery(&msg_id).await?;
    world.outcome(
        "the append sent again",
        &json!({
            "done": flushed.done.len(),
            "delivery": delivery.map(|delivery| format!("{delivery:?}").split(' ').next().map(str::to_owned)),
            "events": events(&shop.take_events()),
        }),
    );
    world.advance_ms(STEP_MS);

    let report = wallet.receive_and_look_up(None).await?;
    wallet.flush_cursor().await?;
    world.outcome(
        "the recipient reads its feed",
        &json!({
            "events": events(&report.events),
            "messages": wallet_protocol.received().len(),
            "app": app_status(&mut wallet),
        }),
    );
    if world.faults_left() != 0 {
        return Err("a fault met no request".into());
    }
    Ok(())
}

/// Two revocations and a departure whose answers were lost.
///
/// The signer doesn't send a revocation again while it can read the Dispatch: in the same
/// call it reads the account's apps, finds the app revoked, and goes on to the rotation and
/// the removing version. Where that read fails too, the call fails with the revocation
/// pending, and the signer's next run sends it again: the Dispatch answers the repeat with no
/// proof and its head. The app sends its leave again; the Dispatch refuses it as no longer
/// current, and the app takes that as having left.
///
/// Calls: `POST /v1/{id}/apps/{app_id}/revoke` with its answer lost, then `GET
/// /v1/{id}/apps` showing the revocation; the same with that read unreachable, then the
/// revocation again (`200`, no proofs); `POST /v1/{id}/apps/{app_id}/leave` with its answer
/// lost, then again by an app already departed (`403 not_current`).
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn removal_retries(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let mut signer = enroll(world, &alice, ORIGIN).await?;
    let (mut wallet, _) = joined(world, &alice, &mut signer, "wallet").await?;
    let (phone, _) = joined(world, &alice, &mut signer, "phone").await?;
    let (mut tablet, _) = joined(world, &alice, &mut signer, "tablet").await?;
    let (laptop, _) = joined(world, &alice, &mut signer, "laptop").await?;

    // The revocation reaches the Dispatch, and its answer is lost.
    world.lose_answer("POST", "/revoke");
    let lost = signer
        .revoke(phone.app_id(), None, UserConfirmed::shown_and_confirmed())
        .await;
    world.outcome(
        "the revocation's answer was lost, and the signer went on",
        &json!({ "ended": ended(&lost), "signer": status(&signer)? }),
    );
    world.advance_ms(STEP_MS);
    let again = signer.run_due().await;
    world.outcome(
        "the signer's next run",
        &json!({ "ended": ended(&again), "signer": status(&signer)? }),
    );
    world.advance_ms(STEP_MS);

    // A revocation whose answer is lost and whose signer can't read the apps either: the
    // call fails, and the signer's next run sends the revocation again.
    world.lose_answer("POST", "/revoke");
    world.unreachable_after("GET", "/apps", 1);
    let lost = signer
        .revoke(laptop.app_id(), None, UserConfirmed::shown_and_confirmed())
        .await;
    world.outcome(
        "a revocation's answer was lost, and the Dispatch couldn't be read",
        &json!({ "ended": ended(&lost), "signer": status(&signer)? }),
    );
    world.advance_ms(STEP_MS);
    let again = signer.run_due().await;
    world.outcome(
        "the signer's next run, with the revocation pending",
        &json!({ "ended": ended(&again), "signer": status(&signer)? }),
    );
    world.advance_ms(STEP_MS);

    // The leave reaches the Dispatch, and its answer is lost.
    world.lose_answer("POST", "/leave");
    let lost = tablet.leave(LeaveMode::TwoStep).await;
    world.outcome("the leave's answer was lost", &ended(&lost));
    world.advance_ms(STEP_MS);
    let again = tablet.leave(LeaveMode::TwoStep).await;
    world.outcome(
        "the app leaves again",
        &json!({
            "ended": ended(&again),
            "report": again.as_ref().ok().map(|report| format!("{report:?}")),
        }),
    );
    world.advance_ms(STEP_MS);
    let run = signer.run_due().await;
    world.outcome(
        "the signer's run after the departure",
        &json!({ "ended": ended(&run), "signer": status(&signer)? }),
    );
    world.advance_ms(STEP_MS);

    let report = wallet.receive(None).await?;
    wallet.fetch_key_bundle().await?;
    world.outcome(
        "the app that stays",
        &json!({ "events": events(&report.events), "app": app_status(&mut wallet) }),
    );
    if world.faults_left() != 0 {
        return Err("a fault met no request".into());
    }
    Ok(())
}

/// A claim attempt whose answer was lost, and the caller attempting again; a peer delivery
/// whose answer was lost; a feed read whose answer was lost.
///
/// The caller's second attempt first sends the kept batch again, which gets the original
/// proof, and then its own, which the Dispatch refuses with `409 conflict` and the claim in
/// `current`: the first attempt holds it. The claim shows the app's own attempt at the step
/// asked for, so the call returns that attempt's outcome, marked repeated, instead of the
/// conflict.
///
/// Calls: `POST /v1/{id}/ops` (`claim`) again as it was; a second `attempt` at the step the
/// first one took (`409 conflict`); `PUT /v1/{id}/peers` again; `GET /v1/{id}/feed` again.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn claim_and_read_retries(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let bob = world.identity("bob")?;
    world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
    let mut alice_signer = enroll(world, &alice, ORIGIN).await?;
    let mut bob_signer = enroll(world, &bob, ORIGIN).await?;
    let (mut wallet, wallet_protocol) = joined(world, &alice, &mut alice_signer, "wallet").await?;
    let (mut shop, _) = joined(world, &bob, &mut bob_signer, "shop").await?;

    // An attempt the Dispatch took, and whose answer was lost. The caller, who only saw the
    // failure, attempts again.
    let attempt = || ClaimOp::attempt(RETRIED_CLAIM, 0, [4; 16], 3_600, None);
    world.lose_answer("POST", "/ops");
    let lost = wallet
        .write_claim(attempt(), Vec::new(), ObligationDeadline::NotKnown)
        .await;
    world.outcome(
        "the attempt's answer was lost",
        &json!({ "ended": ended(&lost), "events": events(&wallet.take_events()) }),
    );
    world.advance_ms(STEP_MS);
    let again = wallet
        .write_claim(attempt(), Vec::new(), ObligationDeadline::NotKnown)
        .await;
    world.outcome(
        "the caller attempts again",
        &json!({
            "ended": ended(&again),
            "code": again.as_ref().err().and_then(pubky_dispatch_client::app::AppError::code).map(|code| code.as_str().to_owned()),
            "status": again.as_ref().ok().map(|written| format!("{:?}", written.view.status)),
            "repeated": again.as_ref().ok().map(|written| written.repeated),
            "events": events(&wallet.take_events()),
        }),
    );
    let read = wallet.read_claim(&RETRIED_CLAIM).await?;
    world.outcome(
        "the claim after both tries",
        &json!({
            "status": read.as_ref().map(|read| format!("{:?}", read.view.status)),
            "step": read.as_ref().map(|read| read.view.step),
            "attempts": read.as_ref().map(|read| read.view.attempts.len()),
            "entries": read.as_ref().map(|read| read.entries.len()),
            "events": events(&wallet.take_events()),
        }),
    );
    world.advance_ms(STEP_MS);

    // A message whose peer delivery was answered and the answer lost.
    wallet.keep_peer(&bob.public()).await?;
    world.advance_ms(STEP_MS);
    let mut body = serde_json::Map::new();
    body.insert("text".into(), json!("hello"));
    world.lose_answer("PUT", "/peers");
    let (msg_id, delivery) = shop
        .send(OutgoingMessage::new(alice.public(), NOTE_KIND, body))
        .await?;
    world.outcome(
        "the peer delivery's answer was lost",
        &json!({ "delivery": format!("{delivery:?}").split(' ').next() }),
    );
    world.advance_ms(STEP_MS);
    let flushed = shop.flush_outbox().await?;
    let delivery = shop.delivery(&msg_id).await?;
    world.outcome(
        "the message sent again",
        &json!({
            "done": flushed.done.len(),
            "delivery": delivery.map(|delivery| format!("{delivery:?}").split(' ').next().map(str::to_owned)),
        }),
    );
    world.advance_ms(STEP_MS);

    // A feed read whose answer was lost.
    world.lose_answer("GET", "/feed");
    let lost = wallet.receive_and_look_up(None).await;
    world.outcome("the feed read's answer was lost", &ended(&lost));
    let report = wallet.receive_and_look_up(None).await?;
    wallet.flush_cursor().await?;
    world.outcome(
        "the feed read again",
        &json!({
            "events": events(&report.events),
            "messages": wallet_protocol.received().len(),
            "app": app_status(&mut wallet),
        }),
    );
    if world.faults_left() != 0 {
        return Err("a fault met no request".into());
    }
    Ok(())
}

/// The key of the claim attempted twice.
const RETRIED_CLAIM: [u8; 32] = [0x7c; 32];

/// A claim's `attempt` and its `done`, each answered by the Dispatch with the answer lost: what
/// the app can tell about its own entry before it writes again, and what the Dispatch answers
/// when the caller makes the same call again.
///
/// After each lost answer the app follows its feed: the read sends the kept batch again
/// first, which gets its original proof, and the flow notes what the app then holds of the
/// claim ([`App::claim_evidence`]) without asking. Then the caller repeats the call, and its
/// second entry meets the step the first one took: the `409 conflict` shows the app's own
/// entry there, so the call returns that entry's outcome, marked repeated.
///
/// Calls: `POST /v1/{id}/ops` (`claim`: `attempt`, then `done`) with the answer lost; `GET
/// /v1/{id}/feed` after each; each batch again as it was; a second `attempt` and a second
/// `done` at a step already taken (`409 conflict`); `GET /v1/{id}/claims/{claim_key}`.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn claim_retries(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch(ORIGIN, &[&alice]).await?;
    let mut signer = enroll(world, &alice, ORIGIN).await?;
    let (mut wallet, _) = joined(world, &alice, &mut signer, "wallet").await?;
    let own = pubky_dispatch_core::enc::zbase32_encode(&wallet.app_id());

    let entries = [
        (
            "attempt",
            ClaimOp::attempt(LOST_CLAIM, 0, [5; 16], 3_600, None),
        ),
        (
            "done",
            ClaimOp::done(
                LOST_CLAIM,
                1,
                [5; 16],
                pubky_dispatch_core::claims::Basis::Owner,
                None,
            )?,
        ),
    ];
    for (name, entry) in entries {
        world.lose_answer("POST", "/ops");
        let lost = wallet
            .write_claim(entry, Vec::new(), ObligationDeadline::NotKnown)
            .await;
        world.outcome(
            &format!("the {name}'s answer was lost"),
            &json!({
                "ended": ended(&lost),
                "events": events(&wallet.take_events()),
                "held": held(&wallet, &own).await?,
            }),
        );
        world.advance_ms(STEP_MS);

        // What the app holds after its next read, which sends the kept batch first.
        let report = wallet.receive(None).await?;
        world.outcome(
            &format!("after the lost {name}, the app follows its feed"),
            &json!({
                "events": events(&report.events),
                "held": held(&wallet, &own).await?,
            }),
        );
        world.advance_ms(STEP_MS);

        // The caller, who saw only the failure, makes the same call again.
        let again = wallet
            .write_claim(entry, Vec::new(), ObligationDeadline::NotKnown)
            .await;
        world.outcome(
            &format!("the caller writes the {name} again"),
            &json!({
                "ended": ended(&again),
                "code": again
                    .as_ref()
                    .err()
                    .and_then(pubky_dispatch_client::app::AppError::code)
                    .map(|code| code.as_str().to_owned()),
                "repeated": again.as_ref().ok().map(|written| written.repeated),
                "events": events(&wallet.take_events()),
                "held": held(&wallet, &own).await?,
            }),
        );
        world.advance_ms(STEP_MS);

        let read = wallet.read_claim(&LOST_CLAIM).await?;
        world.outcome(
            &format!("the claim read after the {name}"),
            &json!({
                "status": read.as_ref().map(|read| format!("{:?}", read.view.status)),
                "step": read.as_ref().map(|read| read.view.step),
                "attempts": read.as_ref().map(|read| read.view.attempts.len()),
                "tombstone": read.as_ref().map(|read| read.view.tombstone),
                "entries": read.as_ref().map(|read| read.entries.len()),
                "events": events(&wallet.take_events()),
                "held": held(&wallet, &own).await?,
            }),
        );
        world.advance_ms(STEP_MS);
    }
    if world.faults_left() != 0 {
        return Err("a fault met no request".into());
    }
    Ok(())
}

/// What `app` holds of [`LOST_CLAIM`] without asking the Dispatch, and whether the claim's
/// current attempt is its own (`own` is its App ID as text).
async fn held(app: &App, own: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let evidence = app.claim_evidence(&LOST_CLAIM).await?;
    Ok(json!({
        "held": evidence.is_some(),
        "status": evidence.as_ref().map(|held| format!("{:?}", held.view.status)),
        "step": evidence.as_ref().map(|held| held.view.step),
        "own_attempt": evidence.as_ref().map(|held| {
            held.view
                .owner
                .is_some_and(|owner| pubky_dispatch_core::enc::zbase32_encode(&owner) == own)
        }),
        "attempts": evidence.as_ref().map(|held| held
            .view
            .attempts
            .iter()
            .map(|attempt| format!("{:?}", attempt.outcome))
            .collect::<Vec<_>>()),
        "settled_proof": evidence.as_ref().map(|held| held.settled_proof.is_some()),
    }))
}

/// The key of the claim whose entries' answers are lost.
const LOST_CLAIM: [u8; 32] = [0x2e; 32];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Backend, run_here};
    use pubky_dispatch_client::app::{AppError, OpBatch, server_time_in};

    async fn guarded_claim(world: &World) -> FlowResult {
        use std::time::Duration;
        use tokio::time::{sleep, timeout};

        const LIMIT: Duration = Duration::from_secs(15);
        let alice = world.identity("alice")?;
        world.add_dispatch(ORIGIN, &[&alice]).await?;
        let mut signer = enroll(world, &alice, ORIGIN).await?;
        let (mut wallet, _) = joined(world, &alice, &mut signer, "wallet").await?;
        let batch = |end| {
            OpBatch::new()
                .op_if(
                    ClaimOp::attempt(LOST_CLAIM, 0, [4; 16], 3600, Some(end)).kind(),
                    vec![server_time_in(None, Some(end))],
                )
                .first_send_before(end)
        };
        world.hold_back("POST", "/ops");
        let mut pending = Box::pin(wallet.submit_batch(batch(world.now_ms() + 60_000)));
        let held = tokio::select! {
            result = &mut pending => Err(format!("batch ended before the hold: {result:?}")),
            () = sleep(LIMIT) => Err("POST /ops did not reach the hold".to_owned()),
            () = async { while world.held_back_now() == 0 { tokio::task::yield_now().await; } } => {
                world.advance_ms(60_000);
                Ok(())
            }
        };
        world.let_go();
        held?;
        let ended = timeout(LIMIT, pending)
            .await
            .map_err(|_| "POST /ops did not finish after release")?;
        assert!(matches!(ended, Err(AppError::ExpiredUnsent)));
        assert!(wallet.read_claim(&LOST_CLAIM).await?.is_none());

        let result = wallet.submit_batch(batch(world.now_ms() + 60_000)).await?;
        assert_eq!(result.proofs.len(), 1);
        let claim = wallet
            .read_claim(&LOST_CLAIM)
            .await?
            .ok_or("missing claim")?;
        assert_eq!(claim.view.attempts.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_deadline_after_held_request_on_each_transport() -> FlowResult {
        for backend in [Backend::Scripted, Backend::Service] {
            run_here(backend, guarded_claim).await?;
        }
        Ok(())
    }
}
