//! Copy reconciliation, certificate/client selection, and removal merging for key-only
//! recovery (Dispatch spec 12.8; wire 3.3, 3.8, 3.13).

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_core::records::{
    AppCert, AppClient, CLOCK_TOLERANCE_MS, Enrollment, IdentityBody, IdentityDoc, ListedApp,
    RemovedApp, RenewedCert,
};

use super::survey::KeyRecoveryKind;
use crate::alert::Alert;
use crate::error::Result;
use crate::key::BackupView;
use crate::signer::restore::{KeptCopy, RestoreLocal};
use crate::signer::{CAP_HEADROOM, enrollment_limit};
use crate::state::{self, SignerState};

/// What the copies seen show beside the one a recovery builds on, which it takes only to trust
/// an app less (Dispatch spec 12.8).
#[derive(Clone, Debug, Default)]
pub(super) struct OtherCopies {
    /// The listed apps for which a copy shows another certificate that isn't surely older.
    pub(super) disputed: Vec<[u8; 16]>,
    /// The earlier certificates the copy built on names, with each end a copy shows for one.
    pub(super) ends: Vec<RenewedCert>,
    /// The highest data epoch a copy shows. An app removed may hold its keys.
    pub(super) epochs: u64,
}

impl OtherCopies {
    /// What `docs`, every copy seen, show beside `base`, the one built on, with `certs` the
    /// certificates found.
    pub(super) fn of(base: &IdentityDoc, docs: &[&IdentityDoc], certs: &[AppCert]) -> Self {
        let issued = |cert: [u8; 32]| {
            let found = certs.iter().find(|found| found.hash() == cert);
            found.map(AppCert::issued_at)
        };
        // Issued by devices whose clocks may differ: only one older by more than the tolerance
        // was surely replaced by the listed one. One nobody holds has no time: it counts where
        // its copy isn't surely older.
        let may_be_newer = |doc: &IdentityDoc, other: [u8; 32], listed: [u8; 32]| match (
            issued(other),
            issued(listed),
        ) {
            (Some(other), Some(listed)) => other.saturating_add(CLOCK_TOLERANCE_MS) >= listed,
            _ => doc.version() >= base.version() || doc.data_epoch() > base.data_epoch(),
        };
        let disputed = base.body().apps.iter().filter(|listed| {
            docs.iter().any(|doc| {
                doc.listed_cert(&listed.app_id)
                    .is_some_and(|cert| cert != listed.cert && may_be_newer(doc, cert, listed.cert))
            })
        });
        let ends = docs.iter().flat_map(|doc| &doc.body().renewed);
        Self {
            disputed: disputed.map(|listed| listed.app_id).collect(),
            ends: ends.filter(|end| end.until.is_some()).copied().collect(),
            epochs: docs.iter().map(|doc| doc.data_epoch()).max().unwrap_or(0),
        }
    }
}

/// End each earlier certificate `body` names at the earliest of its own end and those `ends`
/// show for it (Dispatch spec 12.8), as a removed app is distrusted from the earliest time.
pub(in crate::signer) fn take_earliest_ends(body: &mut IdentityBody, ends: &[RenewedCert]) {
    for entry in &mut body.renewed {
        let shown = ends
            .iter()
            .filter(|end| end.app_id == entry.app_id && end.cert == entry.cert)
            .filter_map(|end| end.until);
        entry.until = entry.until.into_iter().chain(shown).min();
    }
}

/// The client IDs known of the apps `copy` lists (Dispatch wire 3.12 `clients`): from the backup
/// `backed_up`, then from the records `kept`. No copy and no service shows one, so an app that
/// neither names has none.
pub(super) fn known_clients(
    copy: &IdentityDoc,
    backed_up: Option<&BackupView>,
    kept: &SignerState,
) -> Vec<AppClient> {
    let mut known: Vec<AppClient> = Vec::new();
    for client in backed_up
        .iter()
        .flat_map(|view| &view.clients)
        .chain(&kept.clients)
    {
        if copy.listed_cert(&client.app_id).is_some()
            && !known.iter().any(|k| k.app_id == client.app_id)
        {
            known.push(client.clone());
        }
    }
    known
}

/// The certificate `answer` shows for the app `listed` (Dispatch wire 7.4.12 `listed_cert`),
/// taken only where the identity key signed it and its hash is the one the copy lists: a
/// service can withhold a certificate, never plant one (Dispatch spec 12.8). Any other counts
/// as none. A provider loss's answer can hold several statuses of one app.
pub(super) fn served_cert(
    answer: &AppsAnswer,
    listed: &ListedApp,
    identity: &[u8; 32],
) -> Option<AppCert> {
    answer
        .apps
        .iter()
        .filter(|status| status.app_id == listed.app_id)
        .filter_map(|status| AppCert::verify(status.listed_cert.as_ref()?, identity).ok())
        .find(|cert| cert.hash() == listed.cert)
}

/// The App IDs revoked for good, ascending, and the earliest time picked to distrust each
/// listed one from (Dispatch spec 12.2, 12.8): the removals [`verified_removals`] gathers,
/// and the IDs the Dispatch shows revoked, departed, or kept with no record of an app, that
/// `copy` neither lists nor removes, as many as a move's enrollment carrying `copy` can still
/// hold.
pub(super) fn revoked_for_good(
    copy: &IdentityDoc,
    docs: &[&IdentityDoc],
    backed_up: Option<&BackupView>,
    kept: &SignerState,
    answer: &AppsAnswer,
    kind: KeyRecoveryKind,
) -> Result<(Vec<[u8; 16]>, Vec<RemovedApp>)> {
    let listed = |app: &[u8; 16]| copy.listed_cert(app).is_some();
    let (mut revoked, picked) = verified_removals(copy, docs, backed_up, kept);
    let mut extras: Vec<[u8; 16]> = answer
        .apps
        .iter()
        .filter(|s| !listed(&s.app_id) && !revoked.contains(&s.app_id))
        .filter(|s| {
            s.revoked_at.is_some()
                || s.departed_at.is_some()
                || (!s.current && s.record_cert.is_none() && s.last_seen.is_none())
        })
        .map(|s| s.app_id)
        .collect();
    extras.sort_unstable();
    extras.dedup();
    let mut carried: Vec<[u8; 16]> = revoked
        .iter()
        .copied()
        .chain(copy.body().apps.iter().map(|a| a.app_id))
        .collect();
    carried.sort_unstable();
    carried.dedup();
    extras.truncate(enrollment_room(copy, &carried, &extras, kind)?);
    revoked.extend(extras);
    revoked.sort_unstable();
    revoked.dedup();
    Ok((revoked, picked))
}

/// The App IDs every verified source shows revoked for good, unsorted and possibly repeated,
/// and the earliest time picked to distrust each one `copy` lists or removes from (Dispatch
/// spec 12.2, 12.8): every copy's `removed`, the backup's revoked App IDs and picked times,
/// and the records `kept`, their revocations and earlier times picked included. Each source is
/// a document the identity key signed or the install's own records: nothing else removes an
/// app.
pub(in crate::signer) fn verified_removals(
    copy: &IdentityDoc,
    docs: &[&IdentityDoc],
    backed_up: Option<&BackupView>,
    kept: &SignerState,
) -> (Vec<[u8; 16]>, Vec<RemovedApp>) {
    let listed = |app: &[u8; 16]| copy.listed_cert(app).is_some();
    let mut revoked: Vec<[u8; 16]> = kept.revoked().copied().collect();
    let mut times: Vec<RemovedApp> = kept
        .revocation
        .revoking
        .iter()
        .filter_map(|r| {
            r.distrust_from.map(|distrust_from| RemovedApp {
                app_id: r.app_id,
                distrust_from,
            })
        })
        .collect();
    // Earlier times the records hold for apps a version already removes.
    revoked.extend(kept.revocation.earlier_distrust.iter().map(|r| r.app_id));
    times.extend(kept.revocation.earlier_distrust.iter().copied());
    if let Some(view) = backed_up {
        revoked.extend(view.revoked_apps.iter().copied());
        times.extend(view.pending_distrust.iter().copied());
    }
    for doc in docs {
        revoked.extend(doc.body().removed.iter().map(|r| r.app_id));
        times.extend(doc.body().removed.iter().copied());
    }
    let mut picked: Vec<RemovedApp> = Vec::new();
    // For an app the copy lists, and one it removes: an earlier time than its `removed`
    // entry's is a time the user picked, and the version signed takes it.
    let removes = |app: &[u8; 16]| copy.body().removed.iter().any(|r| &r.app_id == app);
    for time in times
        .into_iter()
        .filter(|t| listed(&t.app_id) || removes(&t.app_id))
    {
        match picked.iter_mut().find(|p| p.app_id == time.app_id) {
            Some(earlier) => earlier.distrust_from = earlier.distrust_from.min(time.distrust_from),
            None => picked.push(time),
        }
    }
    (revoked, picked)
}

/// How many of `extras`, the first ones, a move's enrollment carrying `copy` and the App IDs
/// `carried` can still hold, with the headroom every version keeps (Dispatch wire 3.7, 7.1),
/// and within an eighth of that enrollment's cap: App IDs taken on a Dispatch's word alone never
/// take the room the identity's own later versions need.
pub(super) fn enrollment_room(
    copy: &IdentityDoc,
    carried: &[[u8; 16]],
    extras: &[[u8; 16]],
    kind: KeyRecoveryKind,
) -> Result<usize> {
    let Some(limit) = enrollment_limit() else {
        return Ok(extras.len());
    };
    let policy = copy.body().policy;
    let size = |taken: usize| -> Result<usize> {
        let ids: Vec<[u8; 16]> = carried.iter().chain(&extras[..taken]).copied().collect();
        Ok(Enrollment::max_request_len(
            &policy,
            Some(copy.signed()),
            &ids,
        )?)
    };
    let without = size(0)?;
    // At a serving account all previously held IDs stay, so each addition must leave room
    // for later versions. A provider loss applies its reserve to the combined sources in
    // `enrollable` (Dispatch spec 12.8).
    let available = match kind {
        KeyRecoveryKind::AtService => limit - limit / 8,
        KeyRecoveryKind::ProviderLoss { .. } => limit,
    };
    let fits = |taken: usize| -> Result<bool> {
        let bytes = size(taken)?;
        Ok(bytes.saturating_add(CAP_HEADROOM) <= available
            && bytes.saturating_sub(without) <= limit / 8)
    };
    if fits(extras.len())? {
        return Ok(extras.len());
    }
    // The size grows with every App ID taken: the most that fit, found by halving.
    let (mut fitting, mut over) = (0, extras.len());
    if !fits(0)? {
        return Ok(0);
    }
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if fits(middle)? {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    Ok(fitting)
}

/// The account's service key, and the alert for an `existing` enrollment's answer naming
/// another (Dispatch spec 12.5, 12.8): the account is served under the key its copy names, so
/// that one is kept and the other is shown, never followed.
pub(super) fn account_key(
    origin: &str,
    copy: [u8; 32],
    answered: [u8; 32],
) -> ([u8; 32], Option<Alert>) {
    let changed = (answered != copy).then(|| Alert::ServiceKeyNotFollowed {
        origin: origin.to_owned(),
        kept: copy,
        answered,
    });
    (copy, changed)
}

/// The copies the records `state` hold: the newest version and a declared recovery's base.
pub(in crate::signer) fn marks_of(state: &SignerState) -> Result<Vec<IdentityDoc>> {
    let mut marks: Vec<IdentityDoc> = state.newest_doc()?.into_iter().collect();
    if let Some(base) = &state.recovery.base {
        marks.push(state::stored_identity(base, &state.identity)?);
    }
    Ok(marks)
}

/// The copies unusable records still verify.
pub(super) fn copies_of(local: &RestoreLocal) -> Vec<IdentityDoc> {
    local
        .copies
        .iter()
        .filter_map(|copy| match copy {
            KeptCopy::Verified(doc) => Some(doc.as_ref().clone()),
            _ => None,
        })
        .collect()
}

/// The records a recovery with the key alone starts from over the unusable ones `local`: the
/// new ones `state` ([`state::fresh`]), with the versions and epochs `local` spent and, from a
/// state that still reads, its revocations, earlier times picked, owed deletions, client IDs and
/// the certificates that verify, which bind it as this install's own records would.
pub(super) fn fresh_records(mut state: SignerState, local: &RestoreLocal) -> SignerState {
    let identity = state.identity;
    state.signed_through = state.signed_through.max(local.signed_through.unwrap_or(0));
    state.epoch_through = local.epoch_through.unwrap_or(0);
    if let Some(kept) = &local.state {
        state.records_behind = kept.records_behind;
        state.restore_alerts(kept);
        state.revocation.tombstones = kept.revoked().copied().collect();
        state
            .revocation
            .revoking
            .clone_from(&kept.revocation.revoking);
        state
            .revocation
            .cleanup
            .clone_from(&kept.revocation.cleanup);
        state
            .revocation
            .earlier_distrust
            .clone_from(&kept.revocation.earlier_distrust);
        state.clients.clone_from(&kept.clients);
        state.certs = kept
            .certs
            .iter()
            .filter(|cert| AppCert::verify(cert, &identity).is_ok())
            .cloned()
            .collect();
    }
    if local.unusable {
        state.alert(Alert::RecordsReplaced);
    }
    for app in &local.flow_revoked {
        if !state.revocation.tombstones.contains(app) {
            state.revocation.tombstones.push(*app);
        }
    }
    // The removals of a version a damaged flow or a take-over signed, kept as the records' own:
    // as removed App IDs and their times, never as a copy a service must have reached.
    if let Some(signed) = &local.flow_signed {
        for removed in &signed.body().removed {
            if !state.revocation.tombstones.contains(&removed.app_id) {
                state.revocation.tombstones.push(removed.app_id);
            }
            match state
                .revocation
                .earlier_distrust
                .iter_mut()
                .find(|r| r.app_id == removed.app_id)
            {
                Some(r) => r.distrust_from = r.distrust_from.min(removed.distrust_from),
                None => state.revocation.earlier_distrust.push(*removed),
            }
        }
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_recovery_caps_the_dispatchs_revoked_ids_at_a_moves_enrollment() {
        // However many App IDs a Dispatch shows, the recovery takes no more than an eighth of a
        // move's enrollment carrying the copy, nor more than it can still hold.
        use pubky_dispatch_core::keys::IdentityKey;
        use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};
        let key = IdentityKey::from_secret([11; 32]);
        let body = IdentityBody::first(
            key.public(),
            [1; 16],
            Inbox::new("https://dispatch.example", [2; 32]),
            IdentityPolicy::default(),
        );
        let copy = IdentityDoc::sign(&key, body).unwrap();
        let carried = [[3; 16]];
        let extras: Vec<[u8; 16]> = (0..20_000u64)
            .map(|i| {
                let mut id = [0; 16];
                id[..8].copy_from_slice(&(i + 10).to_be_bytes());
                id
            })
            .collect();
        let at_service = KeyRecoveryKind::AtService;
        let room = enrollment_room(&copy, &carried, &extras, at_service).unwrap();
        assert!(room > 0 && room < extras.len());
        let policy = copy.body().policy;
        let measure = |n: usize| {
            let ids: Vec<[u8; 16]> = carried.iter().chain(&extras[..n]).copied().collect();
            Enrollment::max_request_len(&policy, Some(copy.signed()), &ids).unwrap()
        };
        let limit = enrollment_limit().unwrap();
        // Within an eighth of the cap, and the most that fit there.
        assert!(measure(room) - measure(0) <= limit / 8);
        assert!(measure(room + 1) - measure(0) > limit / 8);
        assert!(measure(room) + CAP_HEADROOM <= limit);
        assert_eq!(
            enrollment_room(&copy, &carried, &extras[..5], at_service).unwrap(),
            5
        );
        // A serving account reserves the last eighth immediately. A provider loss still
        // gathers IDs up to the cap before choosing which fit across all its sources.
        let loss = KeyRecoveryKind::ProviderLoss { lost: Some(1) };
        for (kind, held, budget) in [
            (at_service, room * 6, limit - limit / 8),
            (loss, room * 7, limit),
        ] {
            let (carried, remaining) = extras.split_at(held);
            let near = enrollment_room(&copy, carried, remaining, kind).unwrap();
            assert!(near > 0 && near < room);
            let total = |n| {
                Enrollment::max_request_len(&policy, Some(copy.signed()), &extras[..held + n])
                    .unwrap()
                    + CAP_HEADROOM
            };
            assert!(total(near) <= budget);
            assert!(total(near + 1) > budget);
        }
    }

    #[test]
    fn test_key_recovery_keeps_the_copys_service_key() {
        let (kept, changed) = account_key("https://dispatch.example", [1; 32], [1; 32]);
        assert_eq!((kept, changed), ([1; 32], None));
        let (kept, changed) = account_key("https://dispatch.example", [1; 32], [2; 32]);
        assert_eq!(kept, [1; 32]);
        assert_eq!(
            changed,
            Some(Alert::ServiceKeyNotFollowed {
                origin: "https://dispatch.example".into(),
                kept: [1; 32],
                answered: [2; 32],
            })
        );
    }
}
