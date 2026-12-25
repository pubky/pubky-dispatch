//! Full limits (Dispatch spec 6.3, 6.4 "Full limits"; Dispatch wire 6.4 step 9, 9.3): a write
//! refused for one is over, the app's other writes go on, the one that frees the limit
//! included, and the same write built again is taken once there is room.

use pubky_dispatch::limits::Limits;
use pubky_dispatch_client::app::{App, AppError, ClaimOp, OpBatch, RecordTarget};
use pubky_dispatch_client::error::ClientError;
use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::ops::{InviteCodePut, OpKind};
use serde_json::json;

use super::enrollment::enroll;
use super::join::events;
use super::messaging::joined_as;
use super::records::shown;
use super::{ORIGIN, STEP_MS};
use crate::parties::{Asking, notes_collection, notes_protocol_with_records};
use crate::{FlowResult, World};

const HOUR_MS: u64 = 3_600_000;

/// Limits a few writes fill: two records and about one large value, one kept peer, one reply
/// grant, one invite code, and for one app two claims, each with one attempt, one of them open.
/// The deny list's limit is fixed (Dispatch wire 9.2), so no flow fills it.
fn small() -> Limits {
    Limits {
        max_record_keys: 2,
        record_quota_bytes: 20_000,
        max_kept_peers: 1,
        max_reply_peers: 1,
        max_invite_codes: 1,
        max_claims: 4,
        claim_share_percent: 50,
        max_attempts_per_claim: 1,
        open_attempts_per_app: 1,
        ..Limits::default()
    }
}

/// `batch` is taken.
async fn taken(world: &World, name: &str, app: &mut App, batch: OpBatch) -> FlowResult {
    app.submit_batch(batch)
        .await
        .map_err(|error| format!("{name}: {error}"))?;
    world.outcome(name, &json!({ "events": events(&app.take_events()) }));
    world.advance_ms(STEP_MS);
    Ok(())
}

/// `batch` is refused because `limit` is full: the refusal is the call's own and names the
/// limit. A batch the app kept to send again would fail the call as `AppError::Kept`.
async fn refused(
    world: &World,
    name: &str,
    app: &mut App,
    batch: OpBatch,
    limit: &str,
) -> FlowResult {
    let named = match app.submit_batch(batch).await {
        Err(AppError::Dispatch(ClientError::Dispatch { code, current, .. })) => {
            json!({ "code": code.as_str(), "limit": current["limit"] })
        }
        Err(error) => return Err(format!("{name}: {error}").into()),
        Ok(_) => return Err(format!("{name}: the write was taken").into()),
    };
    world.outcome(
        name,
        &json!({ "refused": named, "events": events(&app.take_events()) }),
    );
    world.advance_ms(STEP_MS);
    if named == json!({ "code": "quota_exceeded", "limit": limit }) {
        Ok(())
    } else {
        Err(format!("{name}: {named}, not a full {limit}").into())
    }
}

/// A write of the record `name`, its value about `bytes` long; `None` deletes it.
async fn record(
    app: &mut App,
    name: &str,
    bytes: Option<usize>,
) -> Result<OpBatch, Box<dyn std::error::Error>> {
    let target = RecordTarget::new(notes_collection(), name.as_bytes());
    let value = bytes.map(|bytes| json!({ "text": "a".repeat(bytes) }).to_string());
    let write = app
        .record_op(&target, value.as_deref().map(str::as_bytes), Vec::new())
        .await?;
    Ok(OpBatch::new().entry(write))
}

fn attempt(claim: u8, step: u64, attempt: u8) -> OpBatch {
    OpBatch::new().op(ClaimOp::attempt([claim; 32], step, [attempt; 16], 3_600, None).kind())
}

fn failed(claim: u8, step: u64, attempt: u8) -> OpBatch {
    OpBatch::new().op(ClaimOp::failed([claim; 32], step, [attempt; 16]).kind())
}

/// alice's wallet fills each limit a batch is checked against, and the next write that needs
/// room is refused, naming the limit. The write that frees it goes at once, and the refused
/// write, built again, is taken. At the two limits of claims that only time frees, her other
/// writes go on all the same. Her phone then reads what was taken, and nothing of what was
/// refused.
///
/// Calls: `POST /v1/{id}/ops` refused with `429 quota_exceeded` for `record_keys`, `storage`,
/// `kept_peers`, `reply_peers`, `invite_codes`, `open_attempts`, `claim_share` and `attempts`.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails, a full limit takes a write or
/// is named otherwise, or a refused batch is kept.
pub async fn full_limits(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    world.add_dispatch_with(ORIGIN, &[&alice], small()).await?;
    let mut signer = enroll(world, &alice, ORIGIN).await?;
    let mut join = async |name: &str| -> Result<App, Box<dyn std::error::Error>> {
        let asking = Asking::new(world.app_keys(&alice, name)?)?;
        let protocol = notes_protocol_with_records();
        let (app, _) = joined_as(world, &alice, &mut signer, asking, protocol).await?;
        Ok(app)
    };
    let mut wallet = join("wallet").await?;
    let mut phone = join("phone").await?;

    let batch = record(&mut wallet, "large", Some(10_000)).await?;
    taken(world, "a large record", &mut wallet, batch).await?;
    let batch = record(&mut wallet, "grows", Some(10)).await?;
    taken(world, "a second record", &mut wallet, batch).await?;
    let batch = record(&mut wallet, "third", Some(10)).await?;
    refused(world, "a third record", &mut wallet, batch, "record_keys").await?;
    let batch = record(&mut wallet, "grows", Some(10_000)).await?;
    refused(
        world,
        "the second record grows",
        &mut wallet,
        batch,
        "storage",
    )
    .await?;
    let batch = record(&mut wallet, "large", None).await?;
    taken(world, "the large record deleted", &mut wallet, batch).await?;
    let batch = record(&mut wallet, "third", Some(10)).await?;
    taken(world, "the third record again", &mut wallet, batch).await?;
    let batch = record(&mut wallet, "grows", Some(10_000)).await?;
    taken(world, "the second record grows again", &mut wallet, batch).await?;

    let code = |hash: u8| {
        OpKind::InviteCodePut(InviteCodePut {
            code_hash: [hash; 32],
            expires_at: world.now_ms() + HOUR_MS,
            max_uses: 1,
        })
    };
    let peer = |peer: u8, reason| OpKind::AllowPut {
        pubky: [peer; 32],
        reason,
    };
    let gone = |peer: u8, reason| OpKind::AllowDelete {
        pubky: [peer; 32],
        reason,
    };
    for (what, limit, first, second, frees) in [
        (
            "a kept peer",
            "kept_peers",
            peer(1, PeerReason::Kept),
            peer(2, PeerReason::Kept),
            gone(1, PeerReason::Kept),
        ),
        (
            "a reply grant",
            "reply_peers",
            peer(3, PeerReason::Reply),
            peer(4, PeerReason::Reply),
            gone(3, PeerReason::Reply),
        ),
        (
            "an invite code",
            "invite_codes",
            code(5),
            code(6),
            OpKind::InviteCodeDelete { code_hash: [5; 32] },
        ),
    ] {
        let one = |kind: OpKind| OpBatch::new().op(kind);
        taken(world, what, &mut wallet, one(first)).await?;
        let name = format!("{what}, one too many");
        refused(world, &name, &mut wallet, one(second.clone()), limit).await?;
        let name = format!("{what}, one removed");
        taken(world, &name, &mut wallet, one(frees)).await?;
        let name = format!("{what}, again");
        taken(world, &name, &mut wallet, one(second)).await?;
    }

    taken(world, "an attempt", &mut wallet, attempt(1, 0, 1)).await?;
    let name = "an attempt with one open";
    refused(world, name, &mut wallet, attempt(2, 0, 2), "open_attempts").await?;
    taken(world, "the open one failed", &mut wallet, failed(1, 1, 1)).await?;
    let name = "the second attempt again";
    taken(world, name, &mut wallet, attempt(2, 0, 2)).await?;
    taken(world, "it failed", &mut wallet, failed(2, 1, 2)).await?;
    let name = "a claim past the app's share";
    refused(world, name, &mut wallet, attempt(3, 0, 3), "claim_share").await?;
    let name = "an attempt past the claim's";
    refused(world, name, &mut wallet, attempt(1, 2, 4), "attempts").await?;
    let batch = record(&mut wallet, "third", Some(20)).await?;
    taken(world, "another write goes on", &mut wallet, batch).await?;

    for (app, name) in [(&mut wallet, "wallet"), (&mut phone, "phone")] {
        let report = app.receive(None).await?;
        let mut held = Vec::new();
        for record in ["large", "grows", "third"] {
            let target = RecordTarget::new(notes_collection(), record.as_bytes());
            let key = app.record_key(&target)?;
            held.push(shown(app.shared_record(&key).await?.as_ref()));
        }
        world.outcome(
            &format!("the {name} at the end"),
            &json!({
                "events": events(&report.events),
                "stopped": report.stopped,
                "records": held,
            }),
        );
        world.advance_ms(STEP_MS);
    }
    Ok(())
}
