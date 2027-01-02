//! Forensic corruption micro-repair helpers for local restore (Dispatch spec 3.2, 4.3, 12.8;
//! Dispatch account binding 2).

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{IdentityDoc, SIGNER_BACKUP_PATH};

use super::{RestoreLocal, owe_again_where_not_taken};
use crate::error::{RecordsFault, Refusal, Result, SignerError};
use crate::key::BackupView;
use crate::signer::{Signer, gate};
use crate::state::{self, Flow, RenewBatch, SignerState};

/// What a version without a certificate renewal does on the backup's version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rotation {
    /// It removes apps, with a rotation to the next epoch.
    Removal,
    /// It raises the data epoch to the one a rotation sent keys for. A version at the same
    /// epoch that moves no time is taken as one too, and its epoch check refuses it.
    EpochCompletion,
    /// It only moves removed apps' times earlier, to the times picked: no batch, and the same
    /// epoch (Dispatch spec 12.2).
    Correction,
}

impl Rotation {
    /// What `successor` does on `predecessor`. Every version takes the earlier times picked,
    /// so an epoch completion can move a removed app's time too: only the removed App IDs and
    /// the epoch tell the three apart.
    fn of(predecessor: &IdentityDoc, successor: &IdentityDoc) -> Self {
        let ids = |doc: &IdentityDoc| {
            doc.body()
                .removed
                .iter()
                .map(|r| r.app_id)
                .collect::<Vec<_>>()
        };
        if ids(successor) != ids(predecessor) {
            Self::Removal
        } else if successor.data_epoch() == predecessor.data_epoch()
            && successor.body().removed != predecessor.body().removed
        {
            Self::Correction
        } else {
            Self::EpochCompletion
        }
    }
}

/// Verify a rotation before repairing its predecessor. An epoch completion requires all
/// batches stored. A removal can still owe the original signed batches to surviving apps.
/// A correction sends no keys, so only its document is checked (Dispatch spec 3.2, 3.5, 12.2,
/// 12.3, wire 7.4.12).
fn confirm_rotation(
    left_out: &[[u8; 16]],
    state: &SignerState,
    backup: &BackupView,
    successor: &IdentityDoc,
    batches: &[RenewBatch],
    sent: usize,
    answer: &AppsAnswer,
) -> Result<()> {
    let predecessor = &backup.identity_doc;
    let epoch = successor.data_epoch();
    let mut expected = predecessor.body().clone();
    expected.version = successor.version();
    expected.data_epoch = epoch;
    let rotation = Rotation::of(predecessor, successor);
    match rotation {
        Rotation::Correction => {
            // It sends no keys, so the epoch kept must be the one the keys sent show: at
            // its epoch, or one above after a given-up rotation, with no key held past it
            // (Dispatch spec 3.2, 3.5). The revocations the backup holds for apps still
            // listed are kept, and every time it holds, none later: the next backup is sealed
            // from these records (Dispatch wire 3.12).
            let kept_times = state.picked_distrust(predecessor);
            let through = state.epoch_through;
            let past = |last: u64| last > through;
            if !batches.is_empty()
                || through < epoch
                || through > epoch.saturating_add(1)
                || state
                    .bundle_parts
                    .iter()
                    .chain(&backup.bundle_parts)
                    .any(|part| past(part.last_epoch))
                || answer.apps.iter().any(|status| {
                    status.keys_through.is_some_and(past)
                        || status.bundle_ranges.iter().any(|range| past(range.last))
                })
                || backup.revoked_apps.iter().any(|id| {
                    successor.listed_cert(id).is_some()
                        && !state.revocation.revoking.iter().any(|r| &r.app_id == id)
                })
                || backup.pending_distrust.iter().any(|pending| {
                    !kept_times.iter().any(|kept| {
                        kept.app_id == pending.app_id && kept.distrust_from <= pending.distrust_from
                    })
                })
            {
                return Err(Refusal::FlowInProgress.into());
            }
        }
        Rotation::Removal => {
            let found = Signer::removals(state, predecessor, &answer.apps, answer.server_time);
            if found.apps.is_empty() {
                return Err(Refusal::FlowInProgress.into());
            }
            for removed in &found.apps {
                let id = &removed.app_id;
                let status = answer.apps.iter().find(|status| &status.app_id == id);
                if !state.revoked().any(|kept| kept == id)
                    || !state.revocation.cleanup.contains(id)
                    || status.is_none_or(|s| {
                        (s.revoked_at.is_none() && s.departed_at.is_none())
                            || s.keys_through.is_some_and(|through| through >= epoch)
                            || s.bundle_ranges.iter().any(|range| range.last >= epoch)
                    })
                    || state
                        .bundle_parts
                        .iter()
                        .chain(&backup.bundle_parts)
                        .any(|part| &part.app_id == id && part.last_epoch >= epoch)
                {
                    return Err(Refusal::FlowInProgress.into());
                }
            }
            crate::signer::revocation::remove_from_document(&mut expected, &found.apps);
        }
        Rotation::EpochCompletion => {
            if batches.is_empty() || sent != batches.len() {
                return Err(Refusal::FlowInProgress.into());
            }
        }
    }
    Signer::apply_earlier_distrust(state, &mut expected);
    // Sized as it was signed: every rotation's version is signed leaving a removal its room,
    // and the one decision of whether it is sized as a removal is taken again on what it was
    // built from (Dispatch wire 3.3).
    if crate::signer::sized_as_removal(
        predecessor.body(),
        &expected,
        crate::signer::SizeCheck::LeaveRemovalRoom,
    ) {
        expected = Signer::select_removal_entries(state, expected, predecessor.hash())?;
    }
    let next_epoch = if rotation == Rotation::Correction {
        Some(predecessor.data_epoch())
    } else {
        predecessor.data_epoch().checked_add(1)
    };
    if next_epoch != Some(epoch)
        || successor.body() != &expected
        || backup
            .revoked_apps
            .iter()
            .any(|id| !state.revoked().any(|kept| kept == id))
        || backup
            .certs
            .iter()
            .any(|cert| !state.certs.contains(cert.signed()))
    {
        return Err(Refusal::FlowInProgress.into());
    }
    if rotation == Rotation::Correction {
        return Ok(());
    }
    if epoch != state.epoch_through
        || state
            .bundle_parts
            .iter()
            .chain(&backup.bundle_parts)
            .any(|p| p.last_epoch > epoch)
    {
        return Err(Refusal::FlowInProgress.into());
    }
    for (index, batch) in batches.iter().enumerate() {
        let signed = batch.read(&state.identity)?;
        if signed.ops().len() != batch.parts.len() {
            return Err(Refusal::FlowInProgress.into());
        }
        for (op, part) in signed.ops().iter().zip(&batch.parts) {
            let OpKind::KeyBundlePut(put) = &op.body().kind else {
                return Err(Refusal::FlowInProgress.into());
            };
            if op.body().generation != predecessor.generation()
                || put.target_app_id != part.app_id
                || put.first_epoch != part.first_epoch
                || put.last_epoch != part.last_epoch
                || put.last_epoch > epoch
                || successor.listed_cert(&part.app_id) != Some(part.cert)
                || (index < sent && !state.bundle_parts.contains(part))
            {
                return Err(Refusal::FlowInProgress.into());
            }
        }
    }
    for listed in &successor.body().apps {
        let status = answer
            .apps
            .iter()
            .find(|s| s.app_id == listed.app_id)
            .ok_or(Refusal::FlowInProgress)?;
        if !status.current
            || status.revoked_at.is_some()
            || status.departed_at.is_some()
            || state.revoked().any(|kept| *kept == listed.app_id)
            || state
                .revocation
                .revoking
                .iter()
                .any(|r| r.app_id == listed.app_id)
        {
            return Err(Refusal::FlowInProgress.into());
        }
        if status.keys_through.is_some_and(|held| held > epoch)
            || status.bundle_ranges.iter().any(|range| range.last > epoch)
        {
            return Err(Refusal::FlowInProgress.into());
        }
        // Approval lists the app before it joins: the service has never taken a record of it
        // (wire 7.4.12). The rotation gives it its part like the others (spec 3.2, 12.2 step
        // 2).
        if status.record_cert.is_none() {
            if status.record_at.is_some()
                || status.last_seen.is_some()
                || status.full_bundle_requested.is_some()
                || status.keys_through.is_some_and(|held| held >= epoch)
            {
                return Err(Refusal::FlowInProgress.into());
            }
        } else if status.record_cert != Some(listed.cert) {
            return Err(Refusal::FlowInProgress.into());
        }
        // The rotation gave it no part on purpose, as one whose certificate had expired. Where
        // the records show a part of the epoch for it all the same, as one stored by a rotation
        // given up before, that part is required.
        let given = batches
            .iter()
            .flat_map(|batch| &batch.parts)
            .chain(&state.bundle_parts)
            .chain(&backup.bundle_parts)
            .any(|part| {
                part.app_id == listed.app_id && part.cert == listed.cert && part.last_epoch >= epoch
            });
        if !given && left_out.contains(&listed.app_id) {
            continue;
        }
        let (held, mut parts) =
            crate::signer::renewal::listed_bundle_ranges(&state.bundle_parts, listed, status);
        // On acknowledgement a new range replaces overlapping parts for this app (wire 6.2).
        // Count only keys that will remain when the signed suffix has been accepted.
        for pending in batches
            .iter()
            .skip(sent)
            .flat_map(|batch| &batch.parts)
            .filter(|part| part.app_id == listed.app_id)
        {
            parts
                .retain(|(first, last)| *last < pending.first_epoch || pending.last_epoch < *first);
            parts.push((pending.first_epoch, pending.last_epoch));
        }
        let held = held
            .filter(|_| status.full_bundle_requested.is_none())
            .unwrap_or(0);
        if held < epoch
            && !pubky_dispatch_core::records::missing_ranges(&parts, held + 1, epoch).is_empty()
        {
            return Err(Refusal::FlowInProgress.into());
        }
    }
    Ok(())
}

impl Signer {
    /// Restore only the missing original account of this install's own signed document.
    /// The holder must still acknowledge the alarm (Dispatch spec 4.3, account binding 2).
    pub(super) async fn repair_alarmed_account(&mut self, mut state: SignerState) -> Result<()> {
        let held = gate::held_alarm(&state)
            .cloned()
            .ok_or(RecordsFault::Incomplete)?;
        let newest = state.newest.as_mut().ok_or(RecordsFault::Incomplete)?;
        let bytes = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?
            .ok_or(Refusal::NoBackup)?;
        let view = self.open_backup(&bytes)?.ok_or(Refusal::UnreadableBackup)?;
        let account = view.service();
        let doc = &view.identity_doc;
        if doc.signed() != &newest.doc
            || doc.body().signer != state.install
            || doc.version() != state.signed_through
            || state.service.as_ref() != Some(&account)
            || view.prev != newest.prev
        {
            return Err(SignerError::Alarm(held));
        }
        let client = self.account_client(&account)?;
        newest.account = Some(account);
        state.check_stored_copies()?;
        let current = client.apps().await?;
        if current.identity.as_ref() != Some(doc.signed()) {
            return Err(SignerError::Alarm(held));
        }
        let verified = self.check_published_restore_doc(doc, None).await?;
        let here = state.sending_to();
        verified.and_backup(view.clone()).keep_in(&mut state)?;
        owe_again_where_not_taken(&mut state, &current, doc, here.as_ref(), Some(doc));
        // No flow completed. Keep the saved approvals and certificates with their alarm, and
        // its alerts with their numbers, as read.
        state::save(&mut self.store, &mut state, None).await?;
        self.state = state;
        Ok(())
    }

    /// Recover the binding of the exact predecessor from its sealed backup. The original
    /// install still owns the renewal and retries the batches it signed (Dispatch spec 3.2,
    /// 12.8, Dispatch account-binding 2).
    pub(super) async fn bind_renewal_predecessor(
        &self,
        state: &mut SignerState,
        flow: &Flow,
    ) -> Result<()> {
        let Flow::Renew {
            account,
            prev: Some(prev),
            doc,
            batches,
            sent,
            left_out,
        } = flow
        else {
            return Err(Refusal::FlowInProgress.into());
        };
        // A certificate renewal starts with cert.put. A rotation has only key bundles and
        // may need none if no app remains to receive keys (Dispatch spec 3.2, 12.2).
        let first = batches
            .first()
            .map(|batch| batch.read(&state.identity))
            .transpose()?;
        let certificate = match first
            .as_ref()
            .and_then(|batch| batch.ops().first())
            .map(|op| &op.body().kind)
        {
            Some(OpKind::CertPut {
                target_app_id,
                cert,
            }) => Some((
                *target_app_id,
                cert.doc_hash().map_err(|_| Refusal::FlowInProgress)?,
            )),
            Some(OpKind::KeyBundlePut(_)) | None => None,
            _ => return Err(Refusal::FlowInProgress.into()),
        };
        let successor = state::stored_identity(doc, &state.identity)?;
        if certificate.is_some_and(|(target, replacement)| {
            successor.listed_cert(&target) != Some(replacement)
        }) {
            return Err(Refusal::FlowInProgress.into());
        }
        let local = RestoreLocal::from_state(Some(state.clone()), &state.identity);
        let newest = state.newest.as_ref().ok_or(Refusal::FlowInProgress)?;
        let bytes = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?
            .ok_or(Refusal::FlowInProgress)?;
        let view = self.open_backup(&bytes)?.ok_or(Refusal::FlowInProgress)?;
        let predecessor = &view.identity_doc;
        if let Some((target, replacement)) = certificate {
            let original = predecessor
                .listed_cert(&target)
                .ok_or(Refusal::FlowInProgress)?;
            if original == replacement
                || !successor.body().renewed.iter().any(|renewed| {
                    renewed.app_id == target && renewed.cert == original && renewed.until.is_none()
                })
            {
                return Err(Refusal::FlowInProgress.into());
            }
        }
        if predecessor.signed() != &newest.doc
            || predecessor.hash() != *prev
            || predecessor.body().signer != state.install
            || view.service() != *account
            || state.service.as_ref() != Some(account)
            || successor.body().signer != state.install
            || successor.generation() != predecessor.generation()
            || successor.version() <= predecessor.version()
            || successor.version() != state.signed_through
            || *sent > batches.len()
        {
            return Err(Refusal::FlowInProgress.into());
        }
        let answer = self.account_client(account)?.apps().await?;
        if answer.identity.as_ref() != Some(&newest.doc) {
            return Err(Refusal::FlowInProgress.into());
        }
        if certificate.is_none() {
            // A correction stays at its predecessor's epoch, which a given-up rotation may
            // have sent keys above: the records' epoch kept must agree with their copies, and
            // `confirm_rotation` bounds it. A rotation goes to the epoch kept (Dispatch spec
            // 3.2, 12.2).
            let epoch = successor.data_epoch();
            let epoch_kept = match Rotation::of(predecessor, &successor) {
                Rotation::Correction => local.epoch_through == Some(state.epoch_through),
                Rotation::Removal | Rotation::EpochCompletion => local.epoch_through == Some(epoch),
            };
            if newest.prev != view.prev || !epoch_kept {
                return Err(Refusal::FlowInProgress.into());
            }
            confirm_rotation(left_out, state, &view, &successor, batches, *sent, &answer)?;
        }
        let (_, verified) = self
            .check_restore(&view, answer.identity.as_ref(), Some(&local), None)
            .await?;
        // Before the renewal goes on: one renewing an app a verified copy removed is cut off,
        // and its removal is pending again (Dispatch spec 3.2, 12.2).
        verified.and_backup(view.clone()).keep_in(state)?;
        let here = state.sending_to();
        owe_again_where_not_taken(
            state,
            &answer,
            predecessor,
            here.as_ref(),
            Some(predecessor),
        );
        state
            .newest
            .as_mut()
            .ok_or(Refusal::FlowInProgress)?
            .account = Some(view.service());
        state.check_stored_copies()
    }
}
