//! Pure size budgeting and removal-entry selection for `identity.json` versions
//! (Dispatch spec 12.5, 12.6, 19 question 26; Dispatch wire 3.3, 3.7, 7.1).

use std::collections::BTreeSet;

use pubky_dispatch_core::http::IdentityDelivery;
use pubky_dispatch_core::records::{Enrollment, IdentityBody, IdentityDoc};
use pubky_dispatch_core::sig::SignedDoc;

use crate::error::{RecordsFault, Refusal, Result, SignerError, SizedBody};
use crate::state::SignerState;

/// One body a version must fit in, measured (Dispatch wire 3.7, 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Measure {
    /// The body.
    pub(super) body: SizedBody,
    /// Its size with the version in it, in bytes.
    pub(super) bytes: usize,
    /// Its cap, in bytes.
    pub(super) limit: usize,
}

/// Full-width `prev` hash (43 base64url characters) used to price deliveries conservatively
/// so a later version building on a document never grows past the budget through `prev`
/// changing from `null` to a hash (Dispatch wire 3.3).
pub(super) const FULL_PREV: Option<[u8; 32]> = Some([0; 32]);

/// Room kept under the cap on top of conservative counter and `prev` pricing so a later
/// removal, closing, or generation increment never crosses the cap through comma or base64
/// padding changes (Dispatch spec 19 question 26; Dispatch wire 3.3, 3.7).
pub(super) const CAP_HEADROOM: usize = 16;

/// What size rules a version must satisfy before the signer signs it
/// (Dispatch spec 12.5, 12.6, 19 question 26; Dispatch wire 3.3, 3.7, 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SizeCheck {
    /// A version that grows the document (or a cooperative move): both the conservatively priced
    /// delivery and a future move's enrollment keep [`CAP_HEADROOM`] under their caps.
    Growing,
    /// A non-growing version (a closing of renewals, an epoch completion, a restore's next
    /// version, an at-service key recovery, a purge, a hand-over offer): the conservatively
    /// priced delivery keeps [`CAP_HEADROOM`] under its cap so any subsequent removal fits,
    /// without requiring room for a future cooperative move's enrollment. A removal, and a
    /// version that only moves a removed app's time earlier, whatever it purges besides, are
    /// sized as a removal instead ([`sized_as_removal`]).
    LeaveRemovalRoom,
}

fn too_large(measure: Measure) -> SignerError {
    Refusal::IdentityTooLarge {
        body: measure.body,
        bytes: u64::try_from(measure.bytes).unwrap_or(u64::MAX),
        limit: u64::try_from(measure.limit).unwrap_or(u64::MAX),
    }
    .into()
}

/// `body`, once checked against `check` for the records `state`. Nothing is signed.
pub(super) fn measured(
    state: &SignerState,
    body: IdentityBody,
    check: SizeCheck,
) -> Result<IdentityBody> {
    if let Some(measure) = over_limit(state, &body, check)? {
        return Err(too_large(measure));
    }
    Ok(body)
}

/// `body` for a provider-loss recovery, judged only by its own two requests: its loss
/// enrollment without `identity_doc` against `POST /enroll`'s cap, and its own
/// `PUT /identity` delivery (`prev: None`) against `PUT /identity`'s cap; never by a
/// projected cooperative move or reserved removal room (Dispatch spec 12.6 step 1, 19
/// question 26; Dispatch wire 3.3, 3.7, 7.1). If the delivered version leaves no removal
/// room, `Signer::delivered` raises `Alert::IdentityNearLimit`.
pub(super) fn measured_recovery(state: &SignerState, body: IdentityBody) -> Result<IdentityBody> {
    if let Some(measure) = loss_enrollment_measure(state, &body)?
        && over_cap(measure.bytes, measure.limit, 0)
    {
        return Err(too_large(measure));
    }
    if let Some(measure) = delivery_measure(&body, None)?
        && over_cap(measure.bytes, measure.limit, 0)
    {
        return Err(too_large(measure));
    }
    Ok(body)
}

/// The first body over its budget under `check`, with conservative pricing: full `prev`
/// hash, `version` and `data_epoch` at `2^53 - 1`, open renewals closed, and
/// [`CAP_HEADROOM`] under each checked cap (Dispatch spec 19 question 26; Dispatch wire
/// 3.3, 3.7, 7.1).
pub(super) fn over_limit(
    state: &SignerState,
    body: &IdentityBody,
    check: SizeCheck,
) -> Result<Option<Measure>> {
    let priced = priced_for_removal(body);
    if let Some(measure) = delivery_measure(&priced, FULL_PREV)?
        && over_cap(measure.bytes, measure.limit, CAP_HEADROOM)
    {
        return Ok(Some(measure));
    }
    if check == SizeCheck::Growing
        && let Some(measure) = move_enrollment_measure(state, &priced)?
        && over_cap(measure.bytes, measure.limit, CAP_HEADROOM)
    {
        return Ok(Some(measure));
    }
    Ok(None)
}

/// Keep the longest history that fits after removal, dropping the earliest closures of
/// removed apps and preserving the signed order of the rest (Dispatch wire 3.3, 3.7, 7.1).
/// First tries to fit both the conservatively priced delivery and a future move's
/// enrollment with [`CAP_HEADROOM`]. If dropping every eligible closed entry still leaves
/// a future move's enrollment over cap, drops only as many entries as needed for the
/// conservatively priced delivery (or, failing that, the removal's own `PUT /identity`
/// delivery) to fit, rather than discarding history that buys no fit: missing move room is
/// an alert (`IdentityNearLimit`), never a refusal.
pub(super) fn select_removal_entries(
    state: &SignerState,
    mut body: IdentityBody,
    prev: [u8; 32],
) -> Result<IdentityBody> {
    let fits_growing = |body: &IdentityBody| -> Result<bool> {
        Ok(over_limit(state, body, SizeCheck::Growing)?.is_none())
    };
    if fits_growing(&body)? {
        return Ok(body);
    }
    let removed: BTreeSet<_> = body.removed.iter().map(|r| r.app_id).collect();
    let entries = std::mem::take(&mut body.renewed);
    let mut order: Vec<_> = entries
        .iter()
        .enumerate()
        .filter(|(_, r)| removed.contains(&r.app_id))
        .filter_map(|(index, r)| Some((r.until?, r.app_id, r.cert, index)))
        .collect();
    order.sort_unstable();
    let keep_after = |body: &mut IdentityBody, count: usize| {
        let dropped: BTreeSet<_> = order
            .iter()
            .take(count)
            .map(|&(_, _, _, index)| index)
            .collect();
        body.renewed.clear();
        body.renewed.extend(
            entries
                .iter()
                .enumerate()
                .filter_map(|(index, r)| (!dropped.contains(&index)).then_some(*r)),
        );
    };
    // Dropping one more entry can only shorten both bodies. Find the smallest drop count
    // that satisfies `fits`, returning `true` when one exists.
    let min_drops =
        |body: &mut IdentityBody, fits: &dyn Fn(&IdentityBody) -> Result<bool>| -> Result<bool> {
            let (mut low, mut high) = (0, order.len());
            while low < high {
                let mid = low.midpoint(high);
                keep_after(body, mid);
                if fits(body)? {
                    high = mid;
                } else {
                    low = mid + 1;
                }
            }
            keep_after(body, low);
            fits(body)
        };
    if min_drops(&mut body, &fits_growing)? {
        return Ok(body);
    }
    // A future move's enrollment can't be brought under its cap even with every eligible
    // closed entry dropped. Keep as much history as fits the removal's own conservatively
    // priced delivery (often dropping nothing) and sign with `IdentityNearLimit` (Dispatch
    // spec 19 question 26; Dispatch wire 3.3).
    let fits_delivery = |body: &IdentityBody| -> Result<bool> {
        Ok(over_limit(state, body, SizeCheck::LeaveRemovalRoom)?.is_none())
    };
    if min_drops(&mut body, &fits_delivery)? {
        return Ok(body);
    }
    // If even the conservatively priced delivery doesn't fit, keep as much history as fits
    // the removal's actual `PUT /identity` cap.
    let fits_actual_delivery = |body: &IdentityBody| -> Result<bool> {
        Ok(!delivery_measure(body, Some(prev))?.is_some_and(|m| over_cap(m.bytes, m.limit, 0)))
    };
    if min_drops(&mut body, &fits_actual_delivery)? {
        return Ok(body);
    }
    if let Some(measure) = delivery_measure(&body, Some(prev))?
        && over_cap(measure.bytes, measure.limit, 0)
    {
        return Err(too_large(measure));
    }
    Ok(body)
}

/// `body` priced conservatively for a future removal: `version` and `data_epoch` at the widest
/// JSON integer (`2^53 - 1`) and every open `renewed` entry closed (Dispatch spec 19 question
/// 26; Dispatch wire 3.3).
pub(super) fn priced_for_removal(body: &IdentityBody) -> IdentityBody {
    let mut priced = body.clone();
    priced.version = pubky_dispatch_core::json::MAX_INT;
    priced.data_epoch = pubky_dispatch_core::json::MAX_INT;
    for entry in &mut priced.renewed {
        // Every time is written at the same length, three fraction digits (wire 1.6).
        entry.until.get_or_insert(0);
    }
    priced
}

/// A signed form of `body`, as long as a real signed one: every signature is 64 bytes.
fn signed_placeholder(body: &IdentityBody) -> Result<SignedDoc> {
    Ok(SignedDoc {
        body: pubky_dispatch_core::enc::b64(&body.to_json()?),
        sig: pubky_dispatch_core::enc::b64(&[0; 64]),
    })
}

/// The delivery (`PUT /identity`) measure of `body` built on `prev`, byte for byte.
pub(super) fn delivery_measure(
    body: &IdentityBody,
    prev: Option<[u8; 32]>,
) -> Result<Option<Measure>> {
    let Some(limit) = identity_limit() else {
        return Ok(None);
    };
    let doc = signed_placeholder(body)?;
    let delivery = IdentityDelivery {
        identity: doc,
        prev,
    };
    Ok(Some(Measure {
        body: SizedBody::Delivery,
        bytes: delivery.to_json().len(),
        limit,
    }))
}

/// The future cooperative move's enrollment (`POST /enroll`) measure carrying `body` and every
/// revoked App ID (those in `state.revocation.tombstones`, `body.removed`, and `body.apps` as if
/// revoked already), at the longest origin a Dispatch may have (Dispatch wire 3.7, 7.1).
pub(super) fn move_enrollment_measure(
    state: &SignerState,
    body: &IdentityBody,
) -> Result<Option<Measure>> {
    let Some(limit) = enrollment_limit() else {
        return Ok(None);
    };
    let doc = signed_placeholder(body)?;
    let mut revoked = state.revocation.tombstones.clone();
    revoked.extend(body.removed.iter().map(|removed| removed.app_id));
    // And every app the version lists, as if revoked already: a later removal moves its
    // App ID into `revoked_apps`, which an enrollment carries whatever the version shrinks
    // to, and a tombstone committed before its removal is signed, as a revocation commits
    // it, adds nothing then. So the measure is an upper bound, by these IDs.
    revoked.extend(body.apps.iter().map(|listed| listed.app_id));
    revoked.sort_unstable();
    revoked.dedup();
    Ok(Some(Measure {
        body: SizedBody::Enrollment,
        bytes: Enrollment::max_request_len(&body.policy, Some(&doc), &revoked)?,
        limit,
    }))
}

/// A provider-loss enrollment (`POST /enroll`) measure without `identity_doc`: tombstones not
/// listed in `body.apps`, matching what recovery actually sends (Dispatch spec 12.6 step 1;
/// Dispatch wire 3.7, 7.1).
pub(super) fn loss_enrollment_measure(
    state: &SignerState,
    body: &IdentityBody,
) -> Result<Option<Measure>> {
    let Some(limit) = enrollment_limit() else {
        return Ok(None);
    };
    let mut revoked: Vec<[u8; 16]> = state
        .revocation
        .tombstones
        .iter()
        .copied()
        .filter(|app| body.apps.iter().all(|listed| listed.app_id != *app))
        .collect();
    revoked.sort_unstable();
    revoked.dedup();
    Ok(Some(Measure {
        body: SizedBody::Enrollment,
        bytes: Enrollment::max_request_len(&body.policy, None, &revoked)?,
        limit,
    }))
}

/// Every body the version `body`, built on `prev`, may carry, for the records `state`, each
/// with its own cap (Dispatch wire 3.7, 7.1): its delivery, `PUT /identity`, and a move's
/// enrollment carrying it, `POST /enroll`.
pub(super) fn measures(
    state: &SignerState,
    body: &IdentityBody,
    prev: Option<[u8; 32]>,
) -> Result<Vec<Measure>> {
    let mut measured = Vec::new();
    if let Some(delivery) = delivery_measure(body, prev)? {
        measured.push(delivery);
    }
    if let Some(enrollment) = move_enrollment_measure(state, body)? {
        measured.push(enrollment);
    }
    Ok(measured)
}

/// The measure of the verified version `doc`, priced conservatively with [`priced_for_removal`]
/// and [`FULL_PREV`], that comes nearest its cap, for the near-limit alert ([`measures`]).
pub(super) fn version_size(state: &SignerState, doc: &IdentityDoc) -> Result<Measure> {
    let priced = priced_for_removal(doc.body());
    measures(state, &priced, FULL_PREV)?
        .into_iter()
        // The larger share of its cap, compared without division.
        .max_by(|a, b| {
            a.bytes
                .saturating_mul(b.limit)
                .cmp(&b.bytes.saturating_mul(a.limit))
        })
        .ok_or(SignerError::Records(RecordsFault::Invariant(
            "no body to measure the version in",
        )))
}

/// Whether `body`, the next version on `base` under `check`, is sized as a removal is, in the
/// room every other version leaves for it (Dispatch wire 3.3): it does nothing but trust apps
/// less and grows nothing. That is a version that removes apps or moves a removed app's
/// `distrust_from` earlier, or both, whatever it purges besides; one that only purges is
/// sized by its own check, as is every other. Every member but these is the base's, compared
/// whole so that a member added later counts by construction: `version` and `signer`, which
/// every version sets; `apps`, which only loses apps it removes; `data_epoch`, one higher
/// only with a removal's rotation; `removed`, whose entries only appear for apps no longer
/// listed, move earlier, or go in a purge; and `renewed`, which only loses entries. A growing
/// step never is one, whatever earlier time it carries along. Signing (`Signer::body_on`)
/// and the repair that rebuilds what was signed both decide by this.
pub(super) fn sized_as_removal(base: &IdentityBody, body: &IdentityBody, check: SizeCheck) -> bool {
    if check == SizeCheck::Growing {
        return false;
    }
    let mut rest = body.clone();
    rest.version = base.version;
    rest.signer = base.signer;
    rest.apps.clone_from(&base.apps);
    rest.data_epoch = base.data_epoch;
    rest.removed.clone_from(&base.removed);
    rest.renewed.clone_from(&base.renewed);
    if rest != *base {
        return false;
    }
    let (mut added, mut earlier, mut grows) = (false, false, false);
    for removed in &body.removed {
        match base.removed.iter().find(|was| was.app_id == removed.app_id) {
            Some(was) => {
                earlier |= removed.distrust_from < was.distrust_from;
                grows |= removed.distrust_from > was.distrust_from;
            }
            None => {
                added = true;
                grows |= body.apps.iter().any(|app| app.app_id == removed.app_id);
            }
        }
    }
    let apps = body.apps.iter().all(|app| base.apps.contains(app))
        && base.apps.iter().all(|app| {
            body.apps.contains(app) || body.removed.iter().any(|r| r.app_id == app.app_id)
        });
    let epoch = body.data_epoch == base.data_epoch
        || (added && base.data_epoch.checked_add(1) == Some(body.data_epoch));
    let renewed = body
        .renewed
        .iter()
        .all(|entry| base.renewed.contains(entry));
    !grows && apps && epoch && renewed && (added || earlier)
}

/// Whether `bytes` exceeds `limit` after reserving `headroom` bytes (Dispatch wire 7.1).
pub(super) fn over_cap(bytes: usize, limit: usize, headroom: usize) -> bool {
    bytes.saturating_add(headroom) > limit
}

/// The body cap of `PUT /identity` (Dispatch wire 7.1).
pub(crate) fn identity_limit() -> Option<usize> {
    pubky_dispatch_core::http::body_cap("PUT", "/v1/id/identity")
}

/// The body cap of `POST /enroll` (Dispatch wire 3.7, 7.1).
pub(super) fn enrollment_limit() -> Option<usize> {
    pubky_dispatch_core::http::body_cap("POST", "/v1/enroll")
}
