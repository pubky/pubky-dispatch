//! Restoring the signer from its backup (Dispatch spec 12.8; Dispatch wire 3.13).
//!
//! On the user's confirmation, an install reads the backup on the Homeserver, opens it with the
//! identity key, and checks it as wire 3.13 "Restoring" says:
//!
//! - the Dispatch's copy of `identity.json` is the backup's version, or the version it builds on
//!   (`prev`), as when the signer stopped between writing the backup and delivering: that
//!   version is then delivered first. A Dispatch with no copy counts only under a backup of the
//!   account's first version, or of a recovery's version. A recovery declared in place, at
//!   the service that served the lost generation, names that service's one key again, and
//!   every answer there is checked with it; after a service key change, an answer the key
//!   the version names didn't sign is read again under the key the Homeserver's copy of the
//!   lost generation names, at that origin and below the backup's version, and under no
//!   other key. Either way its copy of the lost generation or an earlier one below the
//!   backup's version, or a signed `503 recovery_required` naming a generation up to the
//!   backup's, counts as no copy. Any other copy makes the backup stale, and the restore is
//!   refused;
//! - the Homeserver's copy is neither newer than the backup's version nor another document at
//!   it.
//!
//! In place, the install's own records are checked too: no alarm stands, since a restore never
//! clears one, and the backup isn't below the mark (wire 3.3 "Never back").
//!
//! The install then takes the backup's records as its own, with these additions:
//! - the App IDs `GET /apps` shows revoked or departed join the tombstones, and, in place, so
//!   do this install's own, with the revocations it asked for and the deletions it owes;
//! - the epoch floor is the highest epoch whose keys the records or the Dispatch show were
//!   sent, at most one past `data_epoch`;
//! - the removed apps are left for the routine run to check, whose record still on the
//!   Homeserver owes its deletion again, with its grant reminder raised once more.
//!
//! It delivers the next version naming this install as the signer, publishes it, and owes its
//! own backup, which `resume` writes once that delivery has won (wire 3.13 "When it is
//! written"). Records behind their own newer version, or an install another took over from,
//! are restored in place this way.

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::store::OwnedStoreHandle;
use pubky_dispatch_client::{ClientError, StoreError};
use pubky_dispatch_core::enc::random_bytes;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    IDENTITY_PATH, IdentityDoc, RemovedApp, SIGNER_BACKUP_PATH, SignerBackup, app_record_path,
};
use pubky_dispatch_core::sig::SignedDoc;

use super::SignerEnv;
use super::clients::{RequestClient, Target};
use super::key_recovery::{Found, KeyRecoveryConfirmed, RestoreConfirmed, verified_removals};
use super::recovery::lost_generations_key;
use super::role::check_own;
use super::{Signer, gate};
use crate::alert::Alert;
use crate::error::{KeyRecoveryStop, RecordsFault, Refusal, Result, SignerError};
use crate::key::{BackupView, IdentityKeyring};
use crate::state::{
    self, BackedUp, DeliverStep, Flow, Newest, RenewBatch, Revoking, Service, SignerState, TakenAt,
};

impl BackupView {
    pub(super) fn holds_delivery(
        &self,
        doc: &SignedDoc,
        prev: Option<[u8; 32]>,
        account: &Service,
    ) -> bool {
        self.identity_doc.signed() == doc && self.prev == prev && self.service() == *account
    }

    /// Whether this backup holds every removal the records `state` hold
    /// ([`BackedUp::holds_removals_of`]). One sealed before may lack a removal the records
    /// took since (Dispatch spec 12.8).
    pub(super) fn holds_removals_of(&self, state: &SignerState) -> bool {
        BackedUp::of(self).holds_removals_of(state, &self.identity_doc)
    }

    fn service(&self) -> Service {
        Service {
            origin: self.identity_doc.inbox().url.clone(),
            service_key: self.identity_doc.inbox().service_key,
            limits: self.limits,
            created: self.account_created,
        }
    }
}

/// Confirmation that the user chose restoration after seeing what unusable local records
/// may lose: claims, undelivered changes, pending effects and local history (Dispatch spec 12.8).
/// This is the host's attestation, not verification that a user interface was shown.
#[derive(Clone, Debug)]
pub struct RecordsDiscarded(Option<KeyRecoveryConfirmed>);

impl RecordsDiscarded {
    /// Made by the host only after showing the losses and obtaining confirmation to restore.
    #[must_use]
    pub fn shown_and_confirmed() -> Self {
        Self(None)
    }

    /// The same, with the user's confirmation of a recovery with the key alone, for a backup
    /// that is missing, unreadable or stale ([`Signer::survey_key_recovery_new`]).
    #[must_use]
    pub fn and_key_recovery(self, confirmed: KeyRecoveryConfirmed) -> Self {
        Self(Some(confirmed))
    }
}

/// Whether `error` is a refusal of the backup itself, which a recovery with the key alone
/// is the way past (Dispatch spec 12.8): none, one that doesn't open, or a stale one.
pub(super) fn backup_refused(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Refused(Refusal::NoBackup | Refusal::UnreadableBackup | Refusal::StaleBackup)
    )
}

/// Whether `error`, met restoring from a backup in the place of a key recovery pending on
/// this store, may pass when the same call is made again, so that it is the error and the
/// recovery is kept as it was (Dispatch spec 12.8): a read at the Homeserver or the
/// service, which the recovery needs too, a key's vault, a document from the network that
/// doesn't verify, or the store failing in a way a retry may pass. The rest hold on
/// every call: the recovery answers them as its own survey's refusal, ending as it would with
/// no backup ([`Signer::end_key_recovery`]).
pub(super) fn backup_unknown(error: &SignerError) -> bool {
    match error {
        SignerError::Homeserver(_)
        | SignerError::Key(_)
        | SignerError::HandoverKey(_)
        | SignerError::Dispatch(_)
        | SignerError::InvalidData(_)
        | SignerError::HandedOver { .. } => true,
        // Not writes over the store's sizes, refused however often they are sent, nor a
        // stored value that is corrupt.
        SignerError::Store(error) => {
            !matches!(error, StoreError::TooLarge { .. } | StoreError::Corrupt)
        }
        SignerError::Refused(_)
        | SignerError::Protocol(_)
        | SignerError::Records(_)
        | SignerError::StoredData(_)
        | SignerError::NotNamed { .. }
        | SignerError::Alarm(_) => false,
    }
}

// A missing copy in readable current state is different from a copy whose evidence was lost.
pub(super) enum KeptCopy {
    Absent,
    Verified(Box<IdentityDoc>),
    Unusable,
}

impl KeptCopy {
    fn read(signed: Option<&SignedDoc>, identity: &[u8; 32]) -> Self {
        match signed {
            None => Self::Absent,
            Some(signed) => match state::stored_identity(signed, identity) {
                Ok(doc) => Self::Verified(Box::new(doc)),
                Err(_) => Self::Unusable,
            },
        }
    }
}

/// A signed successor whose backup was saved before its delivery (Dispatch wire 3.13).
struct PendingDelivery {
    account: Service,
    doc: SignedDoc,
    prev: [u8; 32],
    backup: SignerBackup,
}

impl PendingDelivery {
    fn from_flow(flow: Flow) -> Option<Box<Self>> {
        match flow {
            Flow::Deliver {
                account,
                doc,
                prev: Some(prev),
                backup: Some(backup),
                ..
            } => Some(Box::new(Self {
                account,
                doc,
                prev,
                backup,
            })),
            _ => None,
        }
    }

    /// Open the backup at the Homeserver only when it covers the entire saved delivery.
    fn open(&self, keyring: &IdentityKeyring, bytes: Option<&[u8]>) -> Result<BackupView> {
        let found = bytes.and_then(|bytes| serde_json::from_slice::<SignerBackup>(bytes).ok());
        if found.as_ref() != Some(&self.backup) {
            return Err(Refusal::FlowInProgress.into());
        }
        let view = keyring
            .open_backup(&self.backup)?
            .ok_or(Refusal::FlowInProgress)?;
        if !view.holds_delivery(&self.doc, Some(self.prev), &self.account) {
            return Err(Refusal::FlowInProgress.into());
        }
        Ok(view)
    }
}

// Retained restrictions, never a ready signer or permission to sign. Only a whole decoded
// current state for the requested identity contributes its scalar and collection members.
pub(super) struct RestoreLocal {
    pending_delivery: Option<Box<PendingDelivery>>,
    repair_on_install: Option<Box<Flow>>,
    pub(super) state: Option<SignerState>,
    pub(super) copies: [KeptCopy; 2],
    /// A verified first discovery can locate a service when no signed copy names one.
    pub(super) first_account_origin: Option<String>,
    pub(super) signed_through: Option<u64>,
    pub(super) epoch_through: Option<u64>,
    /// The version a damaged flow or a take-over signed, when it verifies: a source of removals
    /// only. It may never have reached a service, so it is no floor for a backup or a copy.
    pub(super) flow_signed: Option<Box<IdentityDoc>>,
    /// The App IDs the enrollment of a provider loss in progress names revoked for good.
    pub(super) flow_revoked: Vec<[u8; 16]>,
    /// Whether these are what is left of records that don't read or verify, whose replacement
    /// raises [`Alert::RecordsReplaced`].
    pub(super) unusable: bool,
}

/// Whether a take-over from a hand-over, in the records a restore replaces, holds it back.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SavedTakeOver {
    /// It does, as any operation with calls of its own.
    Binds,
    /// It doesn't, unless it has won and its records read: [`Signer::resume_take_over`] always
    /// goes on with that one, while any other may have lost the one-time key it needs. Nor does
    /// a recovery in records that don't read ([`recovers`]). For the calls the user makes with
    /// the identity key in hand ([`Signer::restore_own`], [`Signer::take_over_signing`]).
    GivenUp,
}

impl RestoreLocal {
    pub(super) fn from_state(state: Option<SignerState>, identity: &[u8; 32]) -> Self {
        let copies = match &state {
            Some(state) => [
                KeptCopy::read(state.newest.as_ref().map(|newest| &newest.doc), identity),
                KeptCopy::read(state.recovery_base.as_ref(), identity),
            ],
            None => [KeptCopy::Unusable, KeptCopy::Unusable],
        };
        let mut local = Self {
            signed_through: state.as_ref().map(|state| state.signed_through),
            epoch_through: state.as_ref().map(|state| state.epoch_through),
            state,
            copies,
            pending_delivery: None,
            repair_on_install: None,
            first_account_origin: None,
            flow_signed: None,
            flow_revoked: Vec::new(),
            unusable: false,
        };
        for copy in &local.copies {
            if let KeptCopy::Verified(doc) = copy {
                local.signed_through = Some(local.signed_through.unwrap_or(0).max(doc.version()));
                local.epoch_through = Some(local.epoch_through.unwrap_or(0).max(doc.data_epoch()));
            }
        }
        local
    }

    pub(super) fn intact(state: SignerState) -> Result<Self> {
        state.check_stored_copies()?;
        let identity = state.identity;
        Ok(Self::from_state(Some(state), &identity))
    }

    /// Whether these records show that their install signed `doc` itself, and still signs: it
    /// is the newest version they hold, a recovery's base or the one signed last. Its number
    /// shows nothing: another copy of this install can sign its own under one spent here.
    fn signed_here(&self, doc: &IdentityDoc) -> bool {
        let hash = doc.hash();
        self.state.as_ref().is_some_and(|state| {
            state.records_behind.is_none()
                && state.managed_by.is_none()
                && doc.body().signer == state.install
                && (state.signed_last == Some(hash)
                    || self.copies.iter().any(
                        |copy| matches!(copy, KeptCopy::Verified(kept) if kept.hash() == hash),
                    ))
        })
    }

    pub(super) fn unusable(
        records: state::ReadRecords,
        identity: &[u8; 32],
        take_over: SavedTakeOver,
    ) -> Result<Self> {
        let local = Self::unusable_for_backup(records, identity, take_over)?;
        if local.pending_delivery.is_some() || local.repair_on_install.is_some() {
            return Err(Refusal::FlowInProgress.into());
        }
        Ok(local)
    }

    pub(super) fn unusable_for_backup(
        records: state::ReadRecords,
        identity: &[u8; 32],
        take_over: SavedTakeOver,
    ) -> Result<Self> {
        records.check_version()?;
        let given_up = take_over == SavedTakeOver::GivenUp;
        let mut damaged = false;
        let flow = match records.flow {
            Ok(flow) => flow,
            Err(error) => {
                local_damage(error)?;
                damaged = true;
                None
            }
        };
        let intact_flow = match flow.as_ref().map(|flow| flow.check_copies(identity)) {
            // An unreadable origin can still be a valid URL. An independent backup must
            // bind the original signed creation before this installation can use it again.
            Some(Err(_)) if matches!(flow, Some(Flow::Enroll { .. })) => {
                let state = records.state?.ok_or(RecordsFault::Incomplete)?;
                check_local_restore(&state, false)?;
                // Repairing the original route signs nothing and leaves a retained alarm
                // for the holder. The ordinary recovery and signing gates still check it.
                if let Some(error) = gate::refusal(&state)
                    && !matches!(error, SignerError::Alarm(_))
                {
                    return Err(error);
                }
                if !state.before_first_version() {
                    return Err(Refusal::FlowInProgress.into());
                }
                let mut local = Self::intact(state)?;
                local.repair_on_install = flow.map(Box::new);
                return Ok(local);
            }
            Some(Err(error)) => {
                local_damage(error)?;
                damaged = true;
                false
            }
            Some(Ok(())) => true,
            None => false,
        };
        let state = match records.state {
            Ok(state) => state,
            Err(error) => {
                local_damage(error)?;
                damaged = true;
                None
            }
        };
        if let Some(state) = &state {
            if let Err(error) = state.check_stored_copies() {
                local_damage(error)?;
                damaged = true;
            }
        } else if flow.is_some() {
            damaged = true;
        }
        if intact_flow
            && let (Some(state), Some(flow)) = (&state, &flow)
            && let Err(error) = flow.check_state(state)
        {
            local_damage(error)?;
            damaged = true;
        }
        if !damaged && !(given_up && flow.as_ref().is_some_and(Flow::is_undecided_take_over)) {
            return Err(if state.is_some() {
                Refusal::AlreadySetUp
            } else {
                Refusal::NotSetUp
            }
            .into());
        }
        let verified_flow = flow.as_ref().filter(|_| intact_flow);
        let pending = verified_flow.is_some_and(|flow| {
            let replaced = matches!(flow, Flow::TakingOver { .. }) || recovers(flow, identity);
            flow.blocks_restore() && !(given_up && replaced)
        });
        let mut local = Self::from_state(state, identity);
        if given_up && let Some(state) = &mut local.state {
            state.taking_over = false;
        }
        local.unusable = damaged;
        local.first_account_origin = verified_flow
            .and_then(Flow::first_account_origin)
            .map(str::to_owned);
        // A valid signed version in a flow that is replaced still spent that version
        // and may have sent its epoch's keys. It is not proof that a service accepted it. Its
        // removals, which the identity key signed, count all the same: the state that held
        // them may be the part that no longer reads.
        if let Some(signed) = flow.as_ref().and_then(Flow::signed)
            && let Ok(doc) = state::stored_identity(signed, identity)
        {
            local.signed_through = Some(local.signed_through.unwrap_or(0).max(doc.version()));
            local.epoch_through = Some(local.epoch_through.unwrap_or(0).max(doc.data_epoch()));
            local.flow_signed = Some(Box::new(doc));
        }
        if let Some(flow) = &flow {
            local.flow_revoked = flow.enrolled_revoked(identity);
        }
        if pending
            && local.state.as_ref().is_none_or(|state| {
                !state.recovering
                    && !state.dispatch_unconfirmed
                    && state.managed_by.is_none()
                    && gate::held_alarm(state).is_none()
            })
        {
            match flow {
                Some(renewal @ Flow::Renew { .. })
                    if local.state.as_ref().is_some_and(|state| {
                        state.handed_over_to.is_none()
                            && gate::refusal(state).is_none()
                            && state.newest.as_ref().is_some_and(|n| n.account.is_none())
                    }) =>
                {
                    local.repair_on_install = Some(Box::new(renewal));
                }
                other => local.pending_delivery = other.and_then(PendingDelivery::from_flow),
            }
        }
        let blocked =
            pending && local.pending_delivery.is_none() && local.repair_on_install.is_none();
        if let Some(state) = &local.state {
            check_local_restore(state, blocked)?;
        } else if blocked {
            return Err(Refusal::FlowInProgress.into());
        }
        Ok(local)
    }
}

/// Whether `flow` is a recovery's, of a provider loss or with the key alone: its enrollment, or
/// the delivery of the start it signed. These calls replace one in usable records too, and with
/// records that don't read nothing else goes on with it (Dispatch spec 12.8).
fn recovers(flow: &Flow, identity: &[u8; 32]) -> bool {
    match flow {
        Flow::Recover { .. } | Flow::KeyRecover { .. } => true,
        Flow::Deliver {
            doc, prev: None, ..
        } => state::stored_identity(doc, identity).is_ok_and(|start| is_recovery_doc(&start)),
        _ => false,
    }
}

/// `Ok` where `error` shows records that don't read or verify; else `error` itself, such as a
/// read the store failed, which says nothing about them, or the records of another version.
pub(super) fn local_damage(error: SignerError) -> Result<()> {
    if is_local_damage(&error) {
        Ok(())
    } else {
        Err(error)
    }
}

/// Whether `error` shows records that don't read or verify, which a restore replaces. Those
/// of another version of the signer ([`RecordsFault::InvalidHeader`]) are not damaged: that
/// version reads them, so nothing here writes over them (Dispatch spec 12.8).
pub(super) fn is_local_damage(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::StoredData(_)
            | SignerError::Records(
                RecordsFault::Undecodable { .. }
                    | RecordsFault::OtherIdentity
                    | RecordsFault::Incomplete
                    | RecordsFault::Damaged(_),
            )
    )
}

pub(super) fn restored_alerts(state: &SignerState) -> Vec<Alert> {
    state
        .alerts
        .iter()
        .filter(|alert| {
            !matches!(
                alert,
                Alert::FirstEnrollmentHeld
                    | Alert::RecordsBehind { .. }
                    | Alert::ManagedByOtherInstall { .. }
                    | Alert::RenewalsStopped { .. }
                    | Alert::LapsingWithOpenAttempts { .. }
                    | Alert::RenewalRefused { .. }
                    | Alert::AdmissionNotEnded
                    | Alert::TakeOverRefused
                    | Alert::KeyNotInstalled
            )
        })
        .cloned()
        .collect()
}

pub(super) fn check_local_restore(state: &SignerState, has_flow: bool) -> Result<()> {
    if state.erased {
        return Err(Refusal::Erased.into());
    }
    if has_flow {
        return Err(Refusal::FlowInProgress.into());
    }
    if let Some(handing) = &state.handing_over {
        return Err(Refusal::HandingOver {
            to_app: handing.to_app,
        }
        .into());
    }
    if state.taking_over {
        return Err(Refusal::TakingOver.into());
    }
    if let Some(install) = state.handed_over_to {
        return Err(SignerError::NotNamed { install });
    }
    Ok(())
}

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
                        && !state.revoking.iter().any(|r| &r.app_id == id)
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
                    || !state.cleanup.contains(id)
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
            super::revocation::remove_from_document(&mut expected, &found.apps);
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
    if super::sized_as_removal(
        predecessor.body(),
        &expected,
        super::SizeCheck::LeaveRemovalRoom,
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
            || state.revoking.iter().any(|r| r.app_id == listed.app_id)
        {
            return Err(Refusal::FlowInProgress.into());
        }
        if status.keys_through.is_some_and(|held| held > epoch)
            || status.bundle_ranges.iter().any(|range| range.last > epoch)
        {
            return Err(Refusal::FlowInProgress.into());
        }
        // Approval lists the app before it joins. The removal sends no rotation bundle
        // to an app for which the service has never taken a record (wire 3.5, 7.4.12).
        if rotation == Rotation::Removal && status.record_cert.is_none() {
            if status.record_at.is_some()
                || status.last_seen.is_some()
                || status.full_bundle_requested.is_some()
                || !status.bundle_ranges.is_empty()
                || status.keys_through.is_some_and(|held| held >= epoch)
                || batches
                    .iter()
                    .flat_map(|b| &b.parts)
                    .chain(&state.bundle_parts)
                    .chain(&backup.bundle_parts)
                    .any(|part| part.app_id == listed.app_id)
            {
                return Err(Refusal::FlowInProgress.into());
            }
            continue;
        }
        if status.record_cert != Some(listed.cert) {
            return Err(Refusal::FlowInProgress.into());
        }
        let (held, mut parts) =
            super::renewal::listed_bundle_ranges(&state.bundle_parts, listed, status);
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
    /// Set up this install from the signer backup on the Homeserver, for an identity whose
    /// key `keyring` holds and whose records this store doesn't hold, as on a new device
    /// (Dispatch spec 12.8, Dispatch wire 3.13). This install gets a signer ID of its own.
    ///
    /// This takes the role from whichever install signs, and only the user starts it: an app
    /// that restores by itself calls [`Signer::restore_own`], which checks whose install the
    /// version it builds on names. Once this returns, the host saves [`Signer::install_id`]
    /// in the app's own backup (Dispatch spec 12.8).
    ///
    /// With the user's [`KeyRecoveryConfirmed`] in `confirmed`, a backup that is missing,
    /// unreadable or stale is recovered from with the key alone instead
    /// ([`Signer::survey_key_recovery_new`]), and a recovery a crash left on this store goes
    /// on; a backup the Dispatch's copy matches is restored from as without it.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`.
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadySetUp`] when the store holds records for this identity, but those of
    /// a recovery with the key alone in progress under a key confirmation; otherwise as
    /// [`Signer::open`] and [`Signer::restore`].
    pub async fn restore_new(
        env: SignerEnv,
        keyring: IdentityKeyring,
        confirmed: impl Into<RestoreConfirmed>,
    ) -> Result<Self> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let key = confirmed.into().0;
        // A provider loss's confirmation is no confirmation of a restore (Dispatch spec 12.8).
        if key
            .as_ref()
            .is_some_and(KeyRecoveryConfirmed::is_provider_loss)
        {
            return Err(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged).into());
        }
        if state::set_up(&store, &identity).await? {
            return match key {
                Some(key) => Box::pin(Self::continue_fresh(env, keyring, store, key)).await,
                None => Err(Refusal::AlreadySetUp.into()),
            };
        }
        let mut signer = Self::restore_target(env, keyring, store).await?;
        let asked = key.as_ref().and_then(KeyRecoveryConfirmed::asked);
        match (
            signer
                .restore_records(None, key.is_some(), asked, None)
                .await,
            key,
        ) {
            (Err(error), Some(key)) if backup_refused(&error) => {
                Box::pin(signer.recover_with_key(Found::Fresh(None), key)).await?;
            }
            (result, _) => drop(result?),
        }
        Ok(signer)
    }

    /// Restore over records this call itself proves unusable, after the user accepts the
    /// losses (Dispatch spec 12.8, Dispatch wire 3.13). Readable local restrictions remain binding.
    /// A renewal whose predecessor lost only its account binding resumes on the original
    /// install when its backup and serving account verify the predecessor.
    /// A spent epoch can finish its signed delivery on that install once every key batch was
    /// stored and the original account confirms the listed apps' coverage.
    /// An interrupted app removal can resume its original bundles for the remaining apps
    /// when the signed removal matches the service's cutoffs and the saved cleanup.
    /// A damaged origin in a signed first creation can be repaired from a current backup at
    /// that original account. The same installation keeps its pending creation for the user.
    /// On an idle signing installation with a held alarm, the backup and original account
    /// may confirm the missing binding of its high-water document. The alarm stays held.
    /// The same namespace owner is retained through the first atomic replacement and retry.
    /// No record is deleted before the verified replacement is committed.
    ///
    /// [`Signer::restore_own`] and [`Signer::take_over_signing`] make the same repair with no
    /// question asked. A replacement raises [`Alert::RecordsReplaced`]. The host saves the
    /// [`Signer::install_id`] this returns: a replacement has a new one, a repair in place
    /// keeps its own.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`.
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadySetUp`] for usable records, [`Refusal::NotSetUp`] for an empty store;
    /// a host read failure never permits replacement, nor do records of another version of the
    /// signer ([`RecordsFault::InvalidHeader`]), which the updated app opens. Intact flows,
    /// erasure, hand-over, take-over, security alarms and known version or epoch floors still
    /// constrain it.
    /// A completed hand-over refuses with [`SignerError::NotNamed`]. Otherwise as
    /// [`Signer::restore`]. An unknown write requires reopening the actual stored result;
    /// repeating this entry cannot replace a successfully committed usable candidate. With
    /// a key recovery confirmed too ([`RecordsDiscarded::and_key_recovery`]), as
    /// [`Signer::restore_new`] with one: the versions and epochs the readable records spent bind it.
    pub async fn restore_over_unusable(
        env: SignerEnv,
        keyring: IdentityKeyring,
        confirmed: RecordsDiscarded,
    ) -> Result<Self> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        if confirmed
            .0
            .as_ref()
            .is_some_and(KeyRecoveryConfirmed::is_provider_loss)
        {
            return Err(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged).into());
        }
        let records = state::read(&store, &identity).await?;
        let idle = matches!(records.flow, Ok(None));
        let mut local = match (
            RestoreLocal::unusable_for_backup(records, &identity, SavedTakeOver::Binds),
            confirmed.0.clone(),
        ) {
            (Err(SignerError::Refused(Refusal::AlreadySetUp)), Some(key)) => {
                return Box::pin(Self::continue_fresh(env, keyring, store, key)).await;
            }
            (local, _) => local?,
        };
        let mut signer = Self::restore_target(env, keyring, store).await?;
        if signer.repair_signed_step(&mut local, None).await? {
            return Ok(signer);
        }
        let key_confirmed = confirmed.0.is_some();
        let asked = confirmed.0.as_ref().and_then(KeyRecoveryConfirmed::asked);
        let restored = signer
            .restore_over(local, idle, key_confirmed, asked, None)
            .await;
        match (restored, confirmed.0) {
            (Err(error), Some(key)) if backup_refused(&error) => {
                let records = state::read(&signer.store, &identity).await?;
                let local = RestoreLocal::unusable(records, &identity, SavedTakeOver::Binds)?;
                let local = Some(Box::new(local));
                Box::pin(signer.recover_with_key(Found::Fresh(local), key)).await?;
            }
            (result, _) => drop(result?),
        }
        Ok(signer)
    }

    /// Repair the unusable records `local` was read from as this install's own, where a step
    /// it signed can go on: a first creation or a renewal. `false` where there is none. A
    /// renewal goes on only while its own install is named; for a first creation, `own` says
    /// which may be, as [`Signer::restore_records`] takes it.
    pub(super) async fn repair_signed_step(
        &mut self,
        local: &mut RestoreLocal,
        own: Option<[[u8; 16]; 2]>,
    ) -> Result<bool> {
        let Some(flow) = local.repair_on_install.take() else {
            return Ok(false);
        };
        let state = local.state.take().ok_or(Refusal::FlowInProgress)?;
        if matches!(*flow, Flow::Enroll { .. }) {
            Box::pin(self.repair_first_origin(state, *flow, own)).await?;
        } else {
            Box::pin(self.restore_renewal(state, *flow)).await?;
        }
        Ok(true)
    }

    /// Restore over the unusable records `local` was read from, with `idle` whether no flow
    /// was among them, and `key_confirmed`, `asked` and `own` as [`Signer::restore_records`]
    /// takes them. `false` where a held alarm keeps the records: only their account is repaired.
    pub(super) async fn restore_over(
        &mut self,
        mut local: RestoreLocal,
        idle: bool,
        key_confirmed: bool,
        asked: Option<&str>,
        own: Option<[[u8; 16]; 2]>,
    ) -> Result<bool> {
        if idle
            && let Some(state) = local.state.take_if(|state| {
                state
                    .newest
                    .as_ref()
                    .is_some_and(|newest| newest.account.is_none())
                    && matches!(gate::refusal(state), Some(SignerError::Alarm(_)))
            })
        {
            Box::pin(self.repair_alarmed_account(state)).await?;
            return Ok(false);
        }
        Box::pin(self.restore_records(Some(local), key_confirmed, asked, own)).await?;
        Ok(true)
    }

    /// Restore only the missing original account of this install's own signed document.
    /// The holder must still acknowledge the alarm (Dispatch spec 4.3, account binding 2).
    async fn repair_alarmed_account(&mut self, mut state: SignerState) -> Result<()> {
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

    async fn restore_renewal(&mut self, mut state: SignerState, flow: Flow) -> Result<()> {
        // The records as read are what this repair's commit replaces: their alerts keep their
        // numbers.
        self.state.clone_from(&state);
        Box::pin(self.bind_renewal_predecessor(&mut state, &flow)).await?;
        self.commit(state, Some(flow)).await?;
        Box::pin(self.resume()).await
    }

    /// Recover the binding of the exact predecessor from its sealed backup. The original
    /// install still owns the renewal and retries the batches it signed (Dispatch spec 3.2,
    /// 12.8, Dispatch account-binding 2).
    async fn bind_renewal_predecessor(&self, state: &mut SignerState, flow: &Flow) -> Result<()> {
        let Flow::Renew {
            account,
            prev: Some(prev),
            doc,
            batches,
            sent,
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
            confirm_rotation(state, &view, &successor, batches, *sent, &answer)?;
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

    /// A signer with new records for the identity ([`state::fresh`]), over a store that holds
    /// none, or records the caller replaces. Nothing is written.
    pub(super) async fn restore_target(
        env: SignerEnv,
        keyring: IdentityKeyring,
        store: OwnedStoreHandle,
    ) -> Result<Self> {
        let identity = keyring.public_key();
        let state = state::fresh(&store, identity, random_bytes()?).await?;
        Ok(Self {
            store,
            env,
            keyring,
            state,
            flow: None,
            unsure: false,
            restores_next: false,
            conflict_judged: false,
            left: super::RunDue::default(),
            run: std::sync::Arc::default(),
        })
    }

    /// Restore this install's records from the signer backup on the Homeserver, in place:
    /// when they are behind a newer version of its own ([`Alert::RecordsBehind`]), or when
    /// another install signs, or set the identity up before this one's first version
    /// ([`Alert::FirstEnrollmentHeld`]), and the user has this one take over (Dispatch spec
    /// 12.8, Dispatch wire 3.13). Returns the version this install delivers as the signer. A
    /// backup written mid-recovery, holding the recovery's version, restores as that recovery
    /// in progress (Dispatch spec 12.6 step 1): its version is delivered first, and when the
    /// service it names doesn't take it, the restore returns it, the recovery to be resumed or
    /// declared again ([`crate::SignerStatus::Recovering`],
    /// [`crate::SignerStatus::RecoveryRefused`]).
    ///
    /// Unless this install still signs and these records show that it signed the version
    /// restored itself, as in a recovery in progress, it gets a new signer ID
    /// ([`Signer::install_id`]), which the host saves in the app's own backup. So another copy of this install, as one put back from a
    /// device backup, finds another install named and stops, and the two never take the role
    /// from each other in turns.
    ///
    /// # Errors
    ///
    /// [`Refusal::Erased`] once the account is erased; [`Refusal::FlowInProgress`] while a
    /// flow is in progress, a first setup included unless the Homeserver shows the identity set
    /// up elsewhere (Dispatch account binding 3); [`Refusal::HandingOver`] or
    /// [`Refusal::TakingOver`] while a hand-over is in progress, which the abort or the
    /// take-over ends; [`Refusal::NoBackup`] when the
    /// Homeserver holds none; [`Refusal::UnreadableBackup`] for one that doesn't open or
    /// verify; [`Refusal::WrittenByLaterVersion`] for one a later version of the signer wrote;
    /// [`Refusal::StaleBackup`] when the Dispatch's or the Homeserver's copy is past it;
    /// otherwise as [`Signer::resume`].
    ///
    /// With the user's [`KeyRecoveryConfirmed`] in `confirmed`, a backup that is missing,
    /// unreadable or stale is recovered from with the key alone instead
    /// ([`Signer::survey_key_recovery`]), and such a recovery in progress goes on with it; a
    /// backup the Dispatch's copy matches is restored from as without it. Over a recovery in
    /// progress, that backup is restored from in its place when the recovery's own survey is
    /// the one confirmed and shows it matching, keeping every removal and earliest time a
    /// source it can verify shows, as any restore keeps them.
    pub async fn restore(&mut self, confirmed: impl Into<RestoreConfirmed>) -> Result<IdentityDoc> {
        self.refresh().await?;
        let key = confirmed.into().0;
        // A provider loss's confirmation is no confirmation of a restore (Dispatch spec 12.8).
        if key
            .as_ref()
            .is_some_and(KeyRecoveryConfirmed::is_provider_loss)
        {
            return Err(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged).into());
        }
        if let (Some(key), Some(Flow::KeyRecover { .. })) = (&key, &self.flow) {
            return Box::pin(self.restore_or_key_recovery(key.clone(), None)).await;
        }
        self.hold_where_set_up_elsewhere().await?;
        check_local_restore(&self.state, self.flow_blocks_restore())?;
        let local = RestoreLocal::intact(self.state.clone())?;
        let asked = key.as_ref().and_then(KeyRecoveryConfirmed::asked);
        match (
            self.restore_records(Some(local), key.is_some(), asked, None)
                .await,
            key,
        ) {
            (Err(error), Some(key)) if backup_refused(&error) => {
                Box::pin(self.recover_with_key(Found::InPlace, key)).await
            }
            (result, _) => result,
        }
    }

    /// The restore from the backup, the doc of [`Signer::restore`]. Under the user's
    /// confirmation of a recovery with the key alone, `key_confirmed`, a backup its own
    /// service can't check is refused as stale, and the recovery goes on without it
    /// ([`Signer::unchecked_backup`], with `asked` the origin the user gave for it). The
    /// service failing for now fails the recovery too: that error is returned, and the
    /// restore tried again.
    ///
    /// With `own`, the version restored must name one of those installs ([`check_own`]).
    pub(super) async fn restore_records(
        &mut self,
        local: Option<RestoreLocal>,
        key_confirmed: bool,
        asked: Option<&str>,
        own: Option<[[u8; 16]; 2]>,
    ) -> Result<IdentityDoc> {
        let identity = self.state.identity;
        let bytes = self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        let view = match local
            .as_ref()
            .and_then(|local| local.pending_delivery.as_deref())
        {
            Some(delivery) => delivery.open(&self.keyring, bytes.as_deref())?,
            None => self
                .open_backup(&bytes.ok_or(Refusal::NoBackup)?)?
                .ok_or(Refusal::UnreadableBackup)?,
        };
        let service = view.service();
        let target = Target {
            origin: &service.origin,
            pinned: Some(service.service_key),
            created: Some(service.created),
            identity,
        };
        let mut serving = None;
        let mut read = None;
        let mut undelivered = is_recovery(&view);
        if !undelivered && view.prev.is_none() && view.identity_doc.check_first().is_ok() {
            // A first version the Homeserver shows was published once delivered. A service
            // that waits for one has lost it, and isn't given it again (Dispatch spec 6.5).
            let published = self.published_identity().await?;
            undelivered = published
                .as_ref()
                .is_none_or(|copy| copy.signed() != view.identity_doc.signed());
            read = Some(published);
        }
        let apps = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .apps()
            .await;
        // Asked before the answers a backup written mid-recovery allows for below: the
        // recovery the user confirmed doesn't wait for that backup's service either.
        if key_confirmed
            && let Err(error) = &apps
            && self
                .unchecked_backup(&view, error, local.as_ref(), asked)
                .await?
        {
            return Err(Refusal::StaleBackup.into());
        }
        let answer = match apps {
            Ok(answer) => answer,
            // A staged account holds no document, so a version that builds on none is delivered
            // first: an identity's first version its install never delivered, or a recovery's
            // (Dispatch spec 12.6 step 1, wire 3.13, 7.3).
            Err(ClientError::Dispatch {
                code: ErrorCode::Staged,
                ..
            }) if undelivered => no_copy(),
            // A recovery's version is in progress again also where the service the recovery
            // went to can't be reached (Dispatch spec 12.6 step 1, wire 3.13).
            Err(ClientError::Transport(_)) if is_recovery(&view) => no_copy(),
            // In place, before the service takes the version, its notice for a generation up to
            // the version's counts as no copy (Dispatch wire 3.13).
            Err(ClientError::Dispatch {
                code: ErrorCode::RecoveryRequired,
                current,
                ..
            }) if notice_before_the_recovery(&view, &current) => no_copy(),
            // A recovery declared at the service that served the lost generation, after that
            // service changed its key (Dispatch spec 12.5): the version names the new key, and
            // the service answers under the key it served with until it takes the version
            // (Dispatch wire 3.13, 7.4.1, 7.4.2).
            // The Homeserver's copy is read once, for the key and as the restore's copy.
            Err(error @ ClientError::BadServiceSignature { .. }) if is_recovery(&view) => {
                let published = self.published_identity().await?;
                match serving_key_in_place(&view, published.as_ref()) {
                    Some(key) => {
                        serving = Some(key);
                        read = Some(published);
                        self.apps_under_serving_key(&view, key).await?
                    }
                    None => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        };
        Box::pin(self.restore_from_copy(view, answer, local, serving, read, own)).await
    }

    /// Restore the opened backup against the answer authenticated for its original account.
    pub(super) async fn restore_from_copy(
        &mut self,
        view: BackupView,
        answer: AppsAnswer,
        mut local: Option<RestoreLocal>,
        serving: Option<[u8; 32]>,
        read: Option<Option<IdentityDoc>>,
        own: Option<[[u8; 16]; 2]>,
    ) -> Result<IdentityDoc> {
        let identity = self.state.identity;
        let doc = view.identity_doc.clone();
        let service = view.service();
        // The service's copy, verified, before a lost generation's is set aside below: either
        // is a copy the identity key signed, whose removals count.
        let served = answer
            .identity
            .as_ref()
            .and_then(|signed| IdentityDoc::verify(signed, &identity).ok());
        // In place, the service still serves the lost generation or an earlier one until it
        // takes the version: its copy counts as no copy (Dispatch wire 3.13).
        let answer = without_the_lost_copy(&view, answer, &identity);
        let (first, verified) = self
            .check_restore(&view, answer.identity.as_ref(), local.as_ref(), read)
            .await?;
        // Only now, as the backup of a delivery that lost can name any install: this is the
        // version the next one builds on, which the Dispatch takes only while it holds it.
        check_own(own, doc.body().signer)?;
        // The backup on the Homeserver is the one restored from: where it lacks a removal
        // another source shows, it is behind the records until one sealed from them is
        // confirmed written, and nothing is written over a copy meanwhile (Dispatch spec 12.8).
        let backed_up = BackedUp::of(&view);
        let view = self.keeping_verified_removals(view, local.as_ref(), verified.and(served));
        // Verified by `check_restore`: the backup's version or the one before it.
        let held = answer
            .identity
            .as_ref()
            .map(|signed| IdentityDoc::verify(signed, &identity))
            .transpose()?;
        let mut state = self.rebuilt_records(
            &view,
            &answer,
            service.clone(),
            local.as_ref(),
            held.as_ref(),
            true,
        )?;
        state.backed_up = backed_up;
        // The backup's version goes first, built on the Dispatch's copy: each app it removes
        // that this copy lists is revoked there before that version is delivered, whatever
        // the service's list shows, as one set back to an earlier copy of its database may
        // serve the app again (Dispatch spec 12.2). Both copies are verified, so the records
        // answer this without another read.
        if first.is_some()
            && let Some(held) = held.as_ref()
        {
            for removed in &doc.body().removed {
                let app = removed.app_id;
                if held.listed_cert(&app).is_none() {
                    continue;
                }
                // One the records hold already is owed there again too: whatever a service
                // answered for it before, this copy still lists the app.
                match state.revoking.iter_mut().find(|r| r.app_id == app) {
                    Some(revoking) => revoking.owed_again_at_service(),
                    None => state.revoking.push(Revoking {
                        app_id: app,
                        distrust_from: None,
                        revoked_at: None,
                        taken_at: None,
                    }),
                }
            }
        }
        let kept = local.as_ref().and_then(|local| local.state.as_ref());
        // A backup written mid-recovery holds the recovery's version, which the service it
        // names doesn't hold yet: the recovery is in progress again, delivered first, and
        // declared again elsewhere if that service refuses it (Dispatch spec 12.6 step 1).
        if first == Some(None)
            && is_recovery(&view)
            && let Some(lost) = doc.body().recovery_from
        {
            state.recovering = true;
            state.recovery_base = Some(doc.signed().clone());
            state.lost_generation = Some(lost);
            // The services this recovery enrolled at, kept in place for the same lost
            // generation, and the one the backup's version names, under its key: declared
            // again at one, it is read under that key first.
            if let Some(kept) = kept
                && kept.recovering
                && kept.lost_generation == Some(lost)
            {
                state.recovery_services.clone_from(&kept.recovery_services);
            }
            if let Some(service) = state.service.clone()
                && !state.recovery_services.contains(&service)
            {
                state.recovery_services.push(service);
            }
            // In place after a service key change, the service answers under the key it
            // served the lost generation with until it takes the version: that key is pinned
            // for it meanwhile (Dispatch wire 3.13, 7.4.2).
            state.recovery_serving = serving.and_then(|key| {
                state.service.clone().map(|service| Service {
                    service_key: key,
                    ..service
                })
            });
        }
        state.newest = Some(Newest {
            account: Some(service.clone()),
            doc: doc.signed().clone(),
            prev: view.prev,
            published: false,
            delivered_at: None,
        });
        // The Dispatch's copy is the version restored, so that version is in force. A
        // recovery's version naming this install settles the restore from the first commit on,
        // as its replay does once a service takes it. So does any version naming this install
        // while the next can't be signed. A version the backup holds ahead of the Dispatch is in
        // force only once the Dispatch takes it ([`Signer::sign_own_version`] reads its copy
        // then).
        if first.is_none() {
            if is_recovery(&view) && doc.body().signer == state.install {
                Self::own_recovery_in_force(&mut state, &doc);
            }
            gate::end_debt_that_cant_be_paid(&mut state)?;
        }
        // The version the backup holds goes first when the Dispatch is at the one before.
        let deliver_first = first.map(|prev| Flow::Deliver {
            account: service,
            doc: doc.signed().clone(),
            prev,
            backup: local
                .as_mut()
                .and_then(|local| local.pending_delivery.take())
                .map(|delivery| delivery.backup),
            step: DeliverStep::BackupWritten,
        });
        let recovering = state.recovering;
        self.commit(state, deliver_first).await?;
        match Box::pin(self.finish_flow()).await {
            Ok(()) => {}
            // The recovery's version wasn't taken: the restore is done, the recovery in
            // progress, resumed or declared again at another service from here.
            Err(_) if recovering => return Ok(doc),
            Err(error) => return Err(error),
        }
        // A recovery's version of this install's own that a service holds settled the restore,
        // and leaves no version owed: nothing more is signed, and that version is the one this
        // install delivers (Dispatch wire 3.13).
        if !self.state.owes_own_version {
            Box::pin(self.resume()).await?;
            return Ok(doc);
        }
        self.revoke_first().await?;
        let next = self.sign_own_version().await?;
        Box::pin(self.resume()).await?;
        Ok(next)
    }

    /// Whether the backup `view` can't be checked at the service it names, which answered
    /// `error`, with `local` what in-place or unusable records keep (Dispatch wire 3.13):
    ///
    /// - the service refuses it for good;
    /// - the service can't be reached, fails for now or gave an answer its key didn't sign,
    ///   and the account is served elsewhere: at `asked`, the origin the user gave for the
    ///   recovery, or at the service or key the newest copy the install reads names, as
    ///   for a backup from before a move;
    /// - the service answers under another key now. An answer its key didn't sign doesn't show
    ///   that by itself, since it may be an intermediary's: only an account discovery that
    ///   verifies under the key it names does.
    ///
    /// Otherwise `error` says nothing about the backup, and the restore is tried again.
    async fn unchecked_backup(
        &self,
        view: &BackupView,
        error: &ClientError,
        local: Option<&RestoreLocal>,
        asked: Option<&str>,
    ) -> Result<bool> {
        let transient = matches!(
            error,
            ClientError::Transport(_)
                | ClientError::BadServiceSignature { .. }
                | ClientError::Dispatch {
                    status: 429 | 500..,
                    ..
                }
                | ClientError::Dispatch {
                    code: ErrorCode::StaleTimestamp,
                    ..
                }
                | ClientError::BodyUnread { .. }
        ) || matches!(error, ClientError::UnknownCode { .. } if error.retry().is_some());
        let inbox = view.identity_doc.inbox();
        if !transient || asked.is_some_and(|origin| origin != inbox.url) {
            return Ok(true);
        }
        let identity = self.state.identity;
        let published = self
            .env
            .homeserver
            .get(IDENTITY_PATH)
            .await
            .map_err(SignerError::Homeserver)?
            .and_then(|bytes| serde_json::from_slice::<SignedDoc>(&bytes).ok())
            .and_then(|signed| IdentityDoc::verify(&signed, &identity).ok());
        let kept = local
            .into_iter()
            .flat_map(|local| &local.copies)
            .filter_map(|copy| match copy {
                KeptCopy::Verified(doc) => Some(doc.as_ref()),
                _ => None,
            });
        let newest = published
            .iter()
            .chain(std::iter::once(&view.identity_doc))
            .chain(kept)
            .max_by_key(|doc| (doc.generation(), doc.version()));
        if newest.is_some_and(|doc| doc.inbox() != inbox) {
            return Ok(true);
        }
        // A server error is no answer for now, whichever key signed it.
        if !matches!(error, ClientError::BadServiceSignature { status: ..500 }) {
            return Ok(false);
        }
        let now = self.discovery(&inbox.url, None).await?;
        Ok(now.is_ok_and(|now| now.body().service_key != inbox.service_key))
    }

    /// The records a restore takes from `view`, the backup's or those a recovery with the
    /// key alone found, the Dispatch's `GET /apps` answer `answer`, and, in place or over
    /// unusable records, what `local` keeps binding (Dispatch wire 3.13 "Restoring"). The
    /// caller sets `newest`; the version naming this install is owed. With `epochs_bound`,
    /// local epochs past the one after `view`'s refuse it as stale; a provider loss, which
    /// builds on the highest copy there is, keeps them as its floor instead. They keep the
    /// signer ID only where `local` shows that this install signed `view`'s version itself.
    ///
    /// `held` is the copy the Dispatch of `service` is known to hold, verified: `view`'s
    /// version or the one it builds on. A revocation of an app neither lists is done, and its
    /// alerts go (Dispatch spec 12.2). Any other copy, the Homeserver's, a backup's, or one of
    /// a lost generation, is no proof of that, and is never passed here.
    pub(super) fn rebuilt_records(
        &self,
        view: &BackupView,
        answer: &AppsAnswer,
        service: Service,
        local: Option<&RestoreLocal>,
        held: Option<&IdentityDoc>,
        epochs_bound: bool,
    ) -> Result<SignerState> {
        let doc = &view.identity_doc;
        // Revoked for good besides what the backup removes, which [`Signer::taken_records`]
        // keeps: what the Dispatch shows and, in place, this install's own, with the
        // revocations it asked for and the deletions it owes: one whose record is gone already
        // still owes its grant reminder, which `deletion_checks`, finding no record, wouldn't
        // raise.
        let mut tombstones: Vec<[u8; 16]> = removed_at_dispatch(answer, doc).collect();
        let kept = local.and_then(|local| local.state.as_ref());
        let cleanup = if let Some(kept) = kept {
            tombstones.extend(kept.revoked().copied());
            kept.cleanup.clone()
        } else {
            Vec::new()
        };
        let (service_origin, service_created) = (service.origin.clone(), service.created);
        let mut state = self.taken_records(view, answer, service, tombstones, cleanup);
        if let Some(local) = local {
            // Another copy of this install may go on from a version these records don't show
            // as signed here: this one is another install from now on (Dispatch spec 12.8).
            if !local.signed_here(doc) {
                state.install = random_bytes()?;
            }
            if local.unusable {
                state.alert(Alert::RecordsReplaced);
            }
            if let Some(epoch) = local.epoch_through {
                if epochs_bound && epoch > doc.data_epoch().saturating_add(1) {
                    return Err(Refusal::StaleBackup.into());
                }
                state.epoch_through = state.epoch_through.max(epoch);
            }
            if let Some(version) = local.signed_through {
                state.signed_through = state.signed_through.max(version);
            }
        }
        if let Some(kept) = kept {
            for alert in restored_alerts(kept) {
                state.alert(alert);
            }
            // The alerts it keeps keep their numbers, and its counter goes on.
            state.number_alerts(kept);
        }
        // The first commit must also tell a restart to finish taking over (Dispatch wire 3.13).
        state.owes_own_version = true;
        // Where the restored records send to: the account restored, at the backup's version's
        // generation.
        let here = TakenAt {
            origin: service_origin,
            created: service_created,
            generation: doc.generation(),
        };
        // In place, the revocations this install asked for stay as they were, with their
        // alerts, and with where they were taken: one taken at another account or generation
        // is sent again ([`SignerState::revocation_taken`]); those only the backup names are
        // added. Where both picked a time to distrust
        // an app from, the earlier wins: after a compromise it trusts less, and two installs
        // that disagree never trust more than either asked (Dispatch wire 3.12).
        if let Some(kept) = kept {
            for carried in &kept.revoking {
                let app = carried.app_id;
                if let Some(rebuilt) = state.revoking.iter_mut().find(|r| r.app_id == app) {
                    let backed_up = rebuilt.distrust_from;
                    rebuilt.clone_from(carried);
                    rebuilt.distrust_from = match (carried.distrust_from, backed_up) {
                        (Some(own), Some(theirs)) => Some(own.min(theirs)),
                        (own, theirs) => own.or(theirs),
                    };
                    // The alert stays unless the records already show it pending at the
                    // service, which the restored alerts keep.
                    let at_service = Alert::RevocationPending {
                        app_id: app,
                        at_dispatch: true,
                    };
                    if kept.alerts.contains(&at_service) {
                        state.alerts.retain(|alert| {
                            !matches!(alert, Alert::RevocationPending { app_id, at_dispatch: false }
                                if *app_id == app)
                        });
                    }
                } else {
                    state.revoking.push(carried.clone());
                }
            }
        }
        owe_again_where_not_taken(&mut state, answer, doc, Some(&here), held);
        // An app `view`'s version lists and the one before it doesn't is one that version adds,
        // which the Dispatch never removed: only one neither lists is done.
        if let Some(held) = held {
            state.alerts.retain(|alert| match alert {
                Alert::RevocationPending { app_id, .. }
                | Alert::RevocationUnconfirmed { app_id } => {
                    held.listed_cert(app_id).is_some() || doc.listed_cert(app_id).is_some()
                }
                _ => true,
            });
        }
        Ok(state)
    }

    /// The next version, naming this install as the signer, committed for delivery: a
    /// restore's, or a restore's recovery taken later (Dispatch wire 3.13). It races any other
    /// signer, so its backup is owed, and written by `resume` once the delivery has won. The
    /// version stays owed until its delivery ends: `delivered` settles it when it wins, and
    /// `own_version_lost` when the Dispatch refuses it for good. An answer that shows no
    /// outcome keeps the delivery, sent again as it is. A version too large to sign ends what
    /// is owed when the version in force names this install, its backup kept owed; otherwise
    /// it stays owed, and only a purge or a removal goes in its place
    /// ([`gate::owed_version_refusal`]).
    pub(super) async fn sign_own_version(&mut self) -> Result<IdentityDoc> {
        let key = gate::own_version_key(&self.keyring, &self.state, &self.store)?;
        let built = self.next_version_closing(&key, |_| {});
        drop(key);
        let (next, flow) = match built {
            Ok(built) => built,
            // Too large to sign, and the version in force names this install already: nothing
            // more is owed, as for a refusal for good while it stands, and its backup stays
            // owed. Every step goes on from that version, the purge or the removal that makes
            // room among them (Dispatch wire 3.3, 3.13; [`gate::owed_version_refusal`]).
            Err(error @ SignerError::Refused(Refusal::IdentityTooLarge { .. })) => {
                let mut state = self.state.clone();
                gate::end_debt_that_cant_be_paid(&mut state)?;
                if !state.owes_own_version {
                    // Only the Dispatch's copy says which version is in force: the records'
                    // newest may be a replay it refused. Any other copy stops here, as it
                    // stops every flow.
                    self.dispatch_at_mark().await?;
                    let mut state = self.state.clone();
                    gate::end_debt_that_cant_be_paid(&mut state)?;
                    if !state.owes_own_version {
                        self.commit(state, self.flow.clone()).await?;
                    }
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let Flow::Deliver {
            account,
            doc: signed,
            prev,
            ..
        } = flow
        else {
            return Err(SignerError::Records(RecordsFault::Invariant(
                "a version without its delivery",
            )));
        };
        let mut state = self.state.clone();
        state.signed_through = next.version();
        state.backup_owed = true;
        let flow = Flow::Deliver {
            account,
            doc: signed,
            prev,
            backup: None,
            step: DeliverStep::BackupWritten,
        };
        self.commit(state, Some(flow)).await?;
        Ok(next)
    }

    /// The records an install takes from records it received or restored, `view`, and the
    /// Dispatch's `GET /apps` answer `apps` (Dispatch wire 3.12, 3.13), with `tombstones` the App
    /// IDs revoked for good and `cleanup` the deletions owed already. The versions this
    /// install spent stay spent; of its alerts, those about the records taken over go. The
    /// caller sets `newest`.
    ///
    /// - The apps the document lists get no listing floor for their removal time: the time
    ///   they were first listed is unknown here, and a reported time before it changes
    ///   nothing anyway (Dispatch spec 12.3).
    /// - The epoch floor is the highest epoch whose keys were sent, by the records or as the
    ///   Dispatch shows, and never more than one past `data_epoch`, since epochs never skip
    ///   (Dispatch spec 3.2, 3.5).
    /// - A removed app's record may still be on the Homeserver: the routine run checks, a few
    ///   at a time, and owes its deletion with its grant reminder raised once more, since
    ///   this install can't tell the user saw it. Taking over doesn't wait for that.
    pub(super) fn taken_records(
        &self,
        view: &BackupView,
        apps: &AppsAnswer,
        service: Service,
        mut tombstones: Vec<[u8; 16]>,
        cleanup: Vec<[u8; 16]>,
    ) -> SignerState {
        let doc = &view.identity_doc;
        let mut state = SignerState::new(self.state.identity, self.state.install);
        state.signed_through = self.state.signed_through.max(doc.version());
        state.alerts = restored_alerts(&self.state);
        // The records it replaces: its alerts keep their numbers, and its counter goes on.
        state.number_alerts(&self.state);
        state.service = Some(service);
        state.certs = view.certs.iter().map(|c| c.signed().clone()).collect();
        // The install the records came from published its versions (Dispatch wire 3.12, 3.13).
        state.ever_published = true;
        state.bundle_parts = view.bundle_parts.clone();
        state.clients = view.clients.clone();
        state.cleanup = cleanup;
        tombstones.sort_unstable();
        tombstones.dedup();
        state.listed_at = doc.body().apps.iter().map(|a| (a.app_id, 0)).collect();
        let claimed = view
            .bundle_parts
            .iter()
            .map(|p| p.last_epoch)
            .chain(apps.apps.iter().filter_map(|s| s.keys_through))
            .chain(
                apps.apps
                    .iter()
                    .flat_map(|s| s.bundle_ranges.iter().map(|r| r.last)),
            )
            .fold(doc.data_epoch(), u64::max);
        let most = doc.data_epoch().saturating_add(1);
        if claimed > most {
            state.alert(Alert::EpochFloorBounded {
                claimed,
                kept: most,
            });
        }
        state.epoch_through = claimed.min(most);
        state.deletion_checks = tombstones
            .iter()
            .copied()
            .filter(|app| doc.listed_cert(app).is_none() && !state.cleanup.contains(app))
            .collect();
        state.tombstones = tombstones;
        // A revocation the records named but no version carried out yet: its App ID is a
        // tombstone the document still lists. It is pending again, sent to the Dispatch and
        // completed by the version removing the app, its alert shown meanwhile (Dispatch spec
        // 12.2). The time the user picked to distrust it from comes with it; records written
        // without one give it the Dispatch's revocation time. The version's own removals are
        // kept by the same rule.
        let found: Vec<[u8; 16]> = view
            .revoked_apps
            .iter()
            .copied()
            .chain(doc.body().removed.iter().map(|r| r.app_id))
            .collect();
        keep_found_removals(&mut state, doc, &found, &view.pending_distrust);
        // In App ID order, as a restore has always kept them: the owed checks run in it.
        state.tombstones.sort_unstable();
        state.deletion_checks.sort_unstable();
        state
    }

    /// `GET /apps` read again under `serving`, the key the recovery's service served the
    /// lost generation with before it changed its key (Dispatch wire 3.13). The answer is
    /// returned whole: [`Signer::restore_from_copy`] takes its copy as a source of removals
    /// and then leaves a copy of the lost generation or an earlier one out, as for every
    /// answer. A signed `503 recovery_required` naming a generation up to the backup's shows no
    /// copy, and the restore is that recovery in progress again.
    async fn apps_under_serving_key(
        &self,
        view: &BackupView,
        serving: [u8; 32],
    ) -> Result<AppsAnswer> {
        let identity = self.state.identity;
        let doc = &view.identity_doc;
        let origin = doc.inbox().url.clone();
        let target = Target {
            origin: &origin,
            pinned: Some(serving),
            created: Some(view.account_created),
            identity,
        };
        match RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .apps()
            .await
        {
            Ok(answer) => Ok(answer),
            Err(ClientError::Dispatch {
                code: ErrorCode::RecoveryRequired,
                current,
                ..
            }) if notice_before_the_recovery(view, &current) => Ok(no_copy()),
            Err(error) => Err(error.into()),
        }
    }

    /// The checks a restore passes before it takes the backup's records (Dispatch wire 3.13
    /// "Restoring"). They are its only guard: once the records are replaced, the signing gate
    /// passes by construction. Returns, when the backup's own version is to be delivered
    /// first, the `prev` it builds on.
    ///
    /// - In place, the records' own state: no alarm's alert stands, since a restore never
    ///   clears one, and the backup isn't below the mark, by version or generation, nor
    ///   another body at its version, nor below a newer version of this install's own the
    ///   Dispatch showed (`RecordsBehind`) (Dispatch wire 3.3 "Never back").
    /// - The Dispatch's copy, `held`, is the backup's version, or the one it builds on, or
    ///   none under a backup of the account's first version.
    /// - The Homeserver's copy is neither newer than the backup's version nor another
    ///   document at it: `read` when the caller read and verified it already in this call.
    async fn check_restore(
        &self,
        view: &BackupView,
        held: Option<&SignedDoc>,
        local: Option<&RestoreLocal>,
        read: Option<Option<IdentityDoc>>,
    ) -> Result<(Option<Option<[u8; 32]>>, VerifiedCopies)> {
        let identity = self.state.identity;
        let doc = &view.identity_doc;
        if let Some(local) = local {
            if let Some(state) = &local.state {
                if let Some(alarm) = gate::held_alarm(state) {
                    return Err(SignerError::Alarm(alarm.clone()));
                }
                if let Some(seen) = state.records_behind
                    && doc.version() < seen
                {
                    return Err(Refusal::StaleBackup.into());
                }
            }
            for copy in &local.copies {
                if let KeptCopy::Verified(mark) = copy {
                    let below = doc.version() < mark.version()
                        || doc.generation() < mark.generation()
                        || (doc.version() == mark.version() && doc.body_hash() != mark.body_hash());
                    if below {
                        return Err(Refusal::StaleBackup.into());
                    }
                }
            }
        }
        let held = held
            .map(|signed| IdentityDoc::verify(signed, &identity))
            .transpose()?;
        let first = match (&held, view.prev) {
            (Some(copy), _) if copy.hash() == doc.hash() => None,
            (Some(copy), Some(prev)) if copy.hash() == prev => Some(view.prev),
            (None, None) => Some(None),
            _ => return Err(Refusal::StaleBackup.into()),
        };
        let published = self.check_published_restore_doc(doc, read).await?;
        Ok((first, published))
    }

    /// The Homeserver's copy of `identity.json`, verified, if there is one, read now unless
    /// `read` holds it already: refused when it is past the backup's version `doc`.
    async fn check_published_restore_doc(
        &self,
        doc: &IdentityDoc,
        read: Option<Option<IdentityDoc>>,
    ) -> Result<VerifiedCopies> {
        let read = match read {
            Some(read) => read,
            None => self
                .env
                .homeserver
                .get(IDENTITY_PATH)
                .await
                .map_err(SignerError::Homeserver)?
                .and_then(|bytes| serde_json::from_slice::<SignedDoc>(&bytes).ok())
                .and_then(|signed| IdentityDoc::verify(&signed, &self.state.identity).ok()),
        };
        if let Some(copy) = read {
            let past = copy.version() > doc.version()
                || copy.generation() > doc.generation()
                || (copy.version() == doc.version() && copy.hash() != doc.hash());
            if past {
                return Err(Refusal::StaleBackup.into());
            }
            return Ok(VerifiedCopies::of(Some(copy)));
        }
        Ok(VerifiedCopies::of(None))
    }

    /// `view`, the backup a restore takes, keeping every removal a verified source shows: the
    /// backup itself, the copies the identity key signed in `verified` (the Homeserver's and
    /// the service's), and in place the store's own records and copies (Dispatch spec 12.2,
    /// 12.8). These are the sources a recovery with the key alone
    /// takes its removals from, by the same rule ([`verified_removals`]). An app the backup's
    /// version lists that one of them removed or revoked is revoked again, from the earliest
    /// time any of them picked; one it neither lists nor removes stays revoked for good. For
    /// an app that version removes, an earlier time picked than its `removed` entry's is kept
    /// for the version signed next.
    ///
    /// Only documents the identity key signed and the store's own records count: nothing the
    /// Homeserver or the service serves unsigned removes an app. An older signed removal is
    /// still true, since a removed App ID is never listed again (Dispatch spec 12.2; Dispatch
    /// wire 3.3 "Lists").
    fn keeping_verified_removals(
        &self,
        mut view: BackupView,
        local: Option<&RestoreLocal>,
        verified: VerifiedCopies,
    ) -> BackupView {
        let doc = view.identity_doc.clone();
        let fresh;
        let kept = match local.and_then(|local| local.state.as_ref()) {
            Some(kept) => kept,
            None => {
                fresh = SignerState::new(self.state.identity, self.state.install);
                &fresh
            }
        };
        let copies: Vec<&IdentityDoc> = local
            .into_iter()
            .flat_map(|local| &local.copies)
            .filter_map(|copy| match copy {
                KeptCopy::Verified(copy) => Some(copy.as_ref()),
                _ => None,
            })
            .chain(local.and_then(|local| local.flow_signed.as_deref()))
            .chain(&verified.docs)
            .collect();
        let (revoked, picked) = verified_removals(&doc, &copies, Some(&view), kept);
        // Every one is kept for good; only those the version lists are revoked again, with
        // their alerts ([`Signer::taken_records`]).
        let enrolled = local.into_iter().flat_map(|local| &local.flow_revoked);
        for app in revoked.into_iter().chain(enrolled.copied()) {
            if !view.revoked_apps.contains(&app) {
                view.revoked_apps.push(app);
            }
        }
        for time in picked.into_iter().filter(|time| doc.trusts_past(time)) {
            match view
                .pending_distrust
                .iter_mut()
                .find(|p| p.app_id == time.app_id)
            {
                Some(p) => p.distrust_from = p.distrust_from.min(time.distrust_from),
                None => view.pending_distrust.push(time),
            }
        }
        view
    }

    /// Write the backup a restore owes, holding the newest version, once its delivery has won
    /// (Dispatch wire 3.13 "When it is written"), or again when the one written lacks a removal
    /// the records hold ([`SignerState::backup_behind`]). It passes the checks of every backup write
    /// first ([`Signer::check_backup_write`]): a backup there that another install wrote at or
    /// past the mark, or while the Dispatch no longer holds the mark, or a newer one of this
    /// install's own, is never written over, and the install stops as those checks say. A
    /// write, or a check, that fails on the Homeserver or the Dispatch raises
    /// [`Alert::BackupNotWritten`] and stays owed; nothing is held back by it.
    pub(super) async fn write_owed_backup(&mut self) -> Result<()> {
        Box::pin(self.write_owed_backup_steps()).await
    }

    /// The steps of [`Signer::write_owed_backup`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn write_owed_backup_steps(&mut self) -> Result<()> {
        // A restore's own version owed comes first: its delivery writes the backup.
        if !(self.state.backup_owed || self.state.backup_behind()?)
            || self.flow.is_some()
            || gate::owed_backup_refusal(&self.state).is_some()
            || gate::owed_version_refusal(&self.state).is_some()
        {
            return Ok(());
        }
        let Some(newest) = self.state.newest.clone() else {
            return Ok(());
        };
        // A recovery with the key alone's version may list a certificate this install doesn't
        // hold, and no backup holding it can be sealed: it stays owed, told, until the
        // version that drops those certificates writes its own (Dispatch spec 12.8).
        if self.unheld_references()? {
            let mut state = self.state.clone();
            state.alert(Alert::BackupNotWritten);
            if state != self.state {
                self.commit(state, None).await?;
            }
            return Ok(());
        }
        // Sealed before the check, so only the check's read comes before the write; sealed
        // again when the records took a removal during the check, from the backup it read or
        // from the Dispatch's answer.
        let account = self.newest_account()?;
        let mut backup = self.seal_backup(&self.state, &newest.doc, newest.prev, &account)?;
        let (raised, kept) = match self.check_backup_write().await {
            Ok(checked) => checked,
            Err(error) if error.is_creation_conflict() => return Err(error),
            Err(SignerError::Homeserver(_) | SignerError::Dispatch(_)) => {
                let mut state = self.state.clone();
                state.alert(Alert::BackupNotWritten);
                if state != self.state {
                    self.commit(state, None).await?;
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        // An earlier time the check kept may leave the version carrying it owed: that one
        // comes first, and its own delivery writes the backup.
        if gate::owed_version_refusal(&self.state).is_some() {
            return Ok(());
        }
        if !self.backs_up_every_removal(&backup)? {
            backup = self.seal_backup(&self.state, &newest.doc, newest.prev, &account)?;
        }
        let holds = self.removals_sealed_in(&backup)?;
        let bytes = serde_json::to_vec(&backup).map_err(|_| RecordsFault::Encode)?;
        let written = self.put_backup(bytes, kept).await.is_ok();
        let confirmed = if written && self.state.handover_outcome {
            // A hand-over take-over or abort reads the Homeserver signer backup back to
            // confirm its own document stands before publishing or signing again (Dispatch
            // spec 12.8; wire 3.12, 3.13). Only a read back holding every removal the backup
            // written holds confirms it: an earlier backup of the same document may lack one
            // kept since, and publishing over the copy that shows it would lose it.
            match self.env.homeserver.get(SIGNER_BACKUP_PATH).await {
                Ok(Some(read_back)) => match self.open_backup(&read_back)? {
                    Some(found) => {
                        let mark = self.state.newest_doc()?;
                        let mark_prev = newest.prev;
                        if mark
                            .as_ref()
                            .is_some_and(|m| m.hash() == found.identity_doc.hash())
                        {
                            found.holds_removals_of(&self.state)
                        } else if found.handover_conflict(
                            &self.state.install,
                            mark.as_ref(),
                            mark_prev,
                        ) || found.taken_over(
                            &self.state.install,
                            mark.as_ref(),
                            mark_prev,
                            Some(account.created),
                        ) {
                            return self.handover_conflict_alarm(&found).await;
                        } else {
                            false
                        }
                    }
                    None => false,
                },
                Ok(None) | Err(_) => false,
            }
        } else {
            written
        };
        let mut state = self.state.clone();
        if let Some(alert) = raised {
            state.alert(alert);
        }
        if confirmed {
            // Written, and confirmed where a hand-over's outcome asks it.
            state.backed_up = holds;
            state.backup_owed = false;
            state.key_loss = None;
            state.alerts.retain(|a| *a != Alert::BackupNotWritten);
        } else {
            state.alert(Alert::BackupNotWritten);
        }
        if state != self.state {
            self.commit(state, None).await?;
        }
        Ok(())
    }

    /// Check, a few at a time, whether the record of a removed app a restore found is still
    /// on the Homeserver, and owe its deletion if it is (Dispatch spec 12.2 step 4). A read that
    /// fails postpones the rest to the next run.
    pub(super) async fn check_owed_deletions(&mut self) -> Result<()> {
        if self.state.deletion_checks.is_empty() {
            return Ok(());
        }
        // The run's budget, shared with every other check this run makes.
        let allowed = self.allowance().checks;
        if self.state.deletion_checks.len() > allowed {
            self.left.deletions_left = true;
        }
        let mut state = self.state.clone();
        let batch: Vec<[u8; 16]> = state
            .deletion_checks
            .iter()
            .take(allowed)
            .copied()
            .collect();
        let mut tried = 0;
        for app_id in batch {
            tried += 1;
            match self.env.homeserver.get(&app_record_path(&app_id)).await {
                Ok(found) => {
                    state.deletion_checks.retain(|a| *a != app_id);
                    if found.is_some() && !state.cleanup.contains(&app_id) {
                        state.cleanup.push(app_id);
                    }
                }
                // The Homeserver failed: the rest wait for the next run, and this one goes
                // behind them, so a path that keeps failing holds none of them back.
                Err(_) => {
                    state.deletion_checks.retain(|a| *a != app_id);
                    state.deletion_checks.push(app_id);
                    break;
                }
            }
        }
        self.spend(|run| run.checks = run.checks.saturating_sub(tried));
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        Ok(())
    }
}

/// The App IDs `GET /apps` shows revoked or departed, of the apps `version` lists: a removal
/// is taken from the Dispatch only for an app the identity's own version lists, as a routine
/// run takes one. An ID the Dispatch shows for any other app counts for nothing: one the
/// version removed comes from its `removed` and the records, and one no version listed would
/// only grow the records, and a move's enrollment with them, on a Dispatch's word (Dispatch wire
/// 3.7, 7.4.12).
pub(super) fn removed_at_dispatch<'a>(
    apps: &'a AppsAnswer,
    version: &'a IdentityDoc,
) -> impl Iterator<Item = [u8; 16]> + 'a {
    apps.apps
        .iter()
        .filter(|s| s.revoked_at.is_some() || s.departed_at.is_some())
        .map(|s| s.app_id)
        .filter(|id| version.listed_cert(id).is_some())
}

/// A `GET /apps` answer that shows no copy, nothing revoked and no epoch: a recovery's
/// service before it takes the version (Dispatch wire 3.13).
pub(super) fn no_copy() -> AppsAnswer {
    AppsAnswer {
        apps: Vec::new(),
        recovery: None,
        proof_generations: Vec::new(),
        identity: None,
        server_time: 0,
    }
}

/// Copies the identity key signed that a restore's checks, a repair or a resumed restore
/// read and verified: of `identity.json`, the Homeserver's, and the service's when the
/// restore adds it, and a signer backup that opened. Every removal they show is kept
/// (Dispatch spec 12.2, 12.8), by [`Signer::keeping_verified_removals`] in the backup a
/// restore takes, or by [`VerifiedCopies::keep_in`] in the records a repair or a resumed
/// restore keeps, before it signs a version, sends a renewal or saves records. A copy read
/// later, when a version signed already is published or its backup written, isn't carried
/// here.
#[must_use = "every removal a verified copy shows is kept"]
#[derive(Clone)]
pub(super) struct VerifiedCopies {
    docs: Vec<IdentityDoc>,
    backup: Option<BackupView>,
}

impl VerifiedCopies {
    /// The copy `copy`, verified by the caller, or none.
    pub(super) fn of(copy: Option<IdentityDoc>) -> Self {
        Self {
            docs: copy.into_iter().collect(),
            backup: None,
        }
    }

    /// These copies and `copy`, verified by the caller.
    fn and(mut self, copy: Option<IdentityDoc>) -> Self {
        self.docs.extend(copy);
        self
    }

    /// These copies and `backup`, a signer backup the caller opened and verified: its
    /// version's `removed`, its `revoked_apps` and its `pending_distrust` are removals too
    /// (Dispatch wire 3.13).
    pub(super) fn and_backup(mut self, backup: BackupView) -> Self {
        self.backup = Some(backup);
        self
    }

    /// Keep every removal these copies show in `state`, records kept, by the one rule
    /// [`keep_found_removals`], with the earliest times [`verified_removals`] finds. Nothing
    /// else in `state` changes, its alarms and binding included.
    pub(super) fn keep_in(self, state: &mut SignerState) -> Result<()> {
        let Some(newest) = state.newest_doc()? else {
            return Ok(());
        };
        let backup = self.backup.as_ref();
        let docs: Vec<&IdentityDoc> = self
            .docs
            .iter()
            .chain(backup.map(|view| &view.identity_doc))
            .collect();
        // The earliest times count every verified source, the records' own included; the
        // App IDs found are those the copies remove and the backup revokes, never one the
        // records alone hold, such as a removal only a service reported.
        let (_, picked) = verified_removals(&newest, &docs, backup, state);
        let found: Vec<[u8; 16]> = docs
            .iter()
            .flat_map(|copy| copy.body().removed.iter().map(|r| r.app_id))
            .chain(
                backup
                    .into_iter()
                    .flat_map(|view| view.revoked_apps.iter().copied()),
            )
            .collect();
        keep_found_removals(state, &newest, &found, &picked);
        Ok(())
    }
}

/// Proof that the copy a write replaces was read, judged and its removals kept in the
/// records first ([`Signer::keep_verified`]). The writers of `identity.json` and of
/// the signer backup each consume one: this install never writes over a copy the identity key
/// signed whose removals it hasn't kept (Dispatch spec 12.8). Only this module makes one.
#[must_use = "a copy is written over only once its removals are kept"]
pub(super) struct Kept(());

impl Signer {
    /// Keep in the records every removal `copies` shows, copies read and judged, and commit
    /// what changed with the flow in progress ([`Signer::keep_shown`]). Every step that
    /// reads such a copy while this install may owe its service something goes through here,
    /// so what a removal newly kept owes at once is owed here, once for them all:
    ///
    /// - A revocation of an app a recovery's version lists goes to the new service before the
    ///   caller does anything else: a read, a backup write or a delivery that may fail, a
    ///   publication, or a return because an alarm is held (Dispatch spec 12.6 step 1).
    /// - An earlier time than a recovery's version, settling a restore, removes the app from
    ///   leaves the version carrying it owed, as [`Signer::own_recovery_in_force`] does for a
    ///   time the restore itself found (Dispatch wire 3.13).
    ///
    /// Returns the proof that a write over those copies takes ([`Kept`]); `None` once a
    /// revocation was sent, since the copies were read before it: the write reads them again.
    ///
    /// # Errors
    ///
    /// The alarm the reads before that revocation raised, which ends the flow in progress; the
    /// store's errors, and those of [`Signer::revoke_at_dispatch`].
    pub(super) async fn keep_verified(&mut self, copies: VerifiedCopies) -> Result<Option<Kept>> {
        let known: Vec<[u8; 16]> = self.state.revoking.iter().map(|r| r.app_id).collect();
        let mut state = self.state.clone();
        self.keep_shown(&mut state, copies)?;
        // A version in flight ends first; the next one carries the time as every version does.
        if state.publish_after_backup
            && !state.handover_outcome
            && self.flow.is_none()
            && earlier_times_not_shown(&state)? != earlier_times_not_shown(&self.state)?
        {
            state.owes_own_version = true;
            gate::end_debt_that_cant_be_paid(&mut state)?;
        }
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        let revokes_more = self
            .state
            .revoking
            .iter()
            .any(|revoking| !known.contains(&revoking.app_id));
        if !revokes_more || !self.revoke_before_publication()? {
            return Ok(Some(Kept(())));
        }
        let held = gate::held_alarm(&self.state).is_some();
        self.revoke_at_dispatch().await?;
        match gate::held_alarm(&self.state) {
            Some(alarm) if !held => Err(SignerError::Alarm(alarm.clone())),
            _ => Ok(None),
        }
    }

    /// Keep in the records every removal `copies` shows, and commit what changed with the flow
    /// in progress: a recovery's enrollment in progress can't refuse a removal of an app its
    /// base doesn't list, which is held apart for the declaration that replaces it (Dispatch
    /// spec 12.6 step 1, 12.8). Nothing is sent: on its own it serves only the steps that send
    /// the revocations themselves, and a declaration, whose current service is the one it
    /// declares lost. Every other goes through [`Signer::keep_verified`].
    pub(super) async fn keep_removals(&mut self, copies: VerifiedCopies) -> Result<()> {
        let mut state = self.state.clone();
        self.keep_shown(&mut state, copies)?;
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        Ok(())
    }

    /// Keep in `state`, the records with what the caller commits, every removal `copies`
    /// shows. The one rule for every verified copy read: one a step goes on from
    /// ([`Signer::keep_removals`]), and one that raises an alarm.
    pub(super) fn keep_shown(&self, state: &mut SignerState, copies: VerifiedCopies) -> Result<()> {
        let before = state.clone();
        copies.keep_in(state)?;
        // A recovery's enrollment in progress refuses a fixed set of App IDs, which the
        // records' tombstones of apps its base doesn't list must match: one more such removal
        // is never saved against it as a tombstone. It is held apart, in `withheld_removals`,
        // so a later step that fails loses nothing, for the declaration that replaces the
        // enrollment, which refuses it from the start where it still fits. So does one read
        // at any other point of a recovery: while a refused one waits for that declaration,
        // or once its enrollment is answered, which refused the set it was sent with (Dispatch
        // spec 12.6 step 1, 12.8). Its deletion check is withheld too, which would delete the
        // record of an app the enrollment doesn't yet refuse; the declaration keeps both.
        // A loss declared with the key alone reads the backup it gave up once more after its
        // delivery: a removal there that its enrollment had no room for is held apart too.
        let base = match &state.recovery_base {
            Some(base) if self.state.recovering => {
                Some(state::stored_identity(base, &state.identity)?)
            }
            _ if self.state.key_loss.is_some() => state.newest_doc()?,
            _ => None,
        };
        if let Some(base) = base {
            let withheld: Vec<[u8; 16]> = state
                .tombstones
                .iter()
                .filter(|app| {
                    !self.state.tombstones.contains(app) && base.listed_cert(app).is_none()
                })
                .copied()
                .collect();
            state.tombstones.retain(|app| !withheld.contains(app));
            state
                .deletion_checks
                .retain(|app| self.state.deletion_checks.contains(app) || !withheld.contains(app));
            state.withheld_removals.extend(withheld);
            state.withheld_removals.sort_unstable();
            state.withheld_removals.dedup();
        }
        // A removal held apart is revoked in no backup written so far, and the one that showed
        // it may not stay: a backup revoking it is owed, which a delivery's own, still to be
        // written, settles (Dispatch spec 12.8; wire 3.13).
        state.backup_owed |= state.withheld_removals != before.withheld_removals;
        Ok(())
    }
}

/// The earlier times `state` holds for apps its newest version removes from a later one
/// ([`super::revocation::earlier_picks`]).
fn earlier_times_not_shown(state: &SignerState) -> Result<Vec<RemovedApp>> {
    Ok(state
        .newest_doc()?
        .map(|newest| super::revocation::earlier_picks(state, &newest))
        .unwrap_or_default())
}

/// Keep in `state` the removals verified sources show, by one rule wherever they are found:
/// a restore taking a backup ([`Signer::taken_records`]) and records that keep what a copy
/// read later shows ([`VerifiedCopies::keep_in`]). `newest` is the version the records build
/// on, `found` the App IDs those sources remove or revoke, and `picked` the earliest time
/// picked to distrust each from (Dispatch spec 12.2, 12.8).
///
/// - Each App ID found is kept for good: a tombstone, which only says the App ID is never
///   listed again, not that its removal is done; one the records hold apart stays apart.
/// - One `newest` lists is revoked again: a pending revocation, with its alert, unless one
///   is pending already, whatever the tombstones hold. Before the first publication of a
///   generation, a recovery's, it goes to the service first ([`Signer::publish`]).
/// - One `newest` no longer lists, newly kept, owes its record's deletion check, unless
///   that deletion is owed already.
/// - A time picked goes to the pending revocation of a listed app, the earliest kept; for an
///   app `newest` removes from a later time, to `earlier_distrust`, for the next version.
pub(super) fn keep_found_removals(
    state: &mut SignerState,
    newest: &IdentityDoc,
    found: &[[u8; 16]],
    picked: &[RemovedApp],
) {
    for &app in found {
        let listed = newest.listed_cert(&app).is_some();
        if !state.revoked().any(|kept| *kept == app) {
            state.tombstones.push(app);
            if !listed && !state.cleanup.contains(&app) && !state.deletion_checks.contains(&app) {
                state.deletion_checks.push(app);
            }
        }
        if listed && !state.revoking.iter().any(|r| r.app_id == app) {
            state.revoking.push(Revoking {
                app_id: app,
                distrust_from: None,
                revoked_at: None,
                taken_at: None,
            });
            state.alert(Alert::RevocationPending {
                app_id: app,
                at_dispatch: false,
            });
        }
    }
    for time in picked {
        let listed = newest.listed_cert(&time.app_id).is_some();
        if let Some(revoking) = state
            .revoking
            .iter_mut()
            .find(|r| r.app_id == time.app_id)
            .filter(|_| listed)
        {
            revoking.distrust_from = Some(
                revoking
                    .distrust_from
                    .map_or(time.distrust_from, |own| own.min(time.distrust_from)),
            );
            continue;
        }
        if newest
            .body()
            .removed
            .iter()
            .any(|r| r.app_id == time.app_id && time.distrust_from < r.distrust_from)
        {
            match state
                .earlier_distrust
                .iter_mut()
                .find(|e| e.app_id == time.app_id)
            {
                Some(e) => e.distrust_from = e.distrust_from.min(time.distrust_from),
                None => state.earlier_distrust.push(*time),
            }
        }
    }
}

/// The revocations in `state` owed again at the service the records send to, `here`: one
/// whose app `answer`, that service's `GET /apps`, shows served, as a service set back to an
/// earlier copy of its database does, and one of an app `doc` lists that another account or
/// generation took, whatever `answer` lists, as a mid-recovery backup's restore, whose answer
/// shows no apps, finds ([`Revoking::taken_by`]). Each is reset as
/// [`Revoking::owed_again_at_service`] says, and its alert says it is pending, not at the
/// service, when `doc` or `held`, the copy the service is known to hold, lists the app.
fn owe_again_where_not_taken(
    state: &mut SignerState,
    answer: &AppsAnswer,
    doc: &IdentityDoc,
    here: Option<&TakenAt>,
    held: Option<&IdentityDoc>,
) {
    let mut owed = Vec::new();
    for revoking in &mut state.revoking {
        let app = revoking.app_id;
        let served = super::revocation::served_in(&answer.apps, &app);
        let elsewhere = doc.listed_cert(&app).is_some() && !revoking.taken_by(here);
        if served || elsewhere {
            revoking.owed_again_at_service();
            owed.push(app);
        }
    }
    for app in owed {
        let listed = doc.listed_cert(&app).is_some()
            || held.is_some_and(|held| held.listed_cert(&app).is_some());
        state.alerts.retain(
            |alert| !matches!(alert, Alert::RevocationPending { app_id, .. } if *app_id == app),
        );
        if listed {
            state.alert(Alert::RevocationPending {
                app_id: app,
                at_dispatch: false,
            });
        }
    }
}

/// The key the service a backup's recovery went to served the lost generation with, when
/// that recovery is in place, at the service that served it (Dispatch wire 3.13): the key
/// `published`, the Homeserver's verified copy, names at the lost generation, at the origin
/// the backup's version names and below its version. Any other key is never taken.
fn serving_key_in_place(view: &BackupView, published: Option<&IdentityDoc>) -> Option<[u8; 32]> {
    let doc = &view.identity_doc;
    let lost = doc.body().recovery_from?;
    lost_generations_key(published, &doc.inbox().url, lost, doc.version())
}

/// `answer` with its copy left out when, under a backup of a recovery's version, that copy is
/// the lost generation's or an earlier one's, at the origin the version names and below its
/// version: the service still serving there until it takes the version, a recovery in place
/// (Dispatch wire 3.13).
// Its one caller is `restore_from_copy`, after it has taken the verified copy as a source:
// no path into the restore leaves the copy out before that.
fn without_the_lost_copy(
    view: &BackupView,
    mut answer: AppsAnswer,
    identity: &[u8; 32],
) -> AppsAnswer {
    let doc = &view.identity_doc;
    let lost_copy = is_recovery(view)
        && answer
            .identity
            .as_ref()
            .and_then(|signed| IdentityDoc::verify(signed, identity).ok())
            .is_some_and(|copy| {
                copy.generation() < doc.generation()
                    && copy.version() < doc.version()
                    && copy.inbox().url == doc.inbox().url
            });
    if lost_copy {
        answer.identity = None;
    }
    answer
}

/// Whether a signed `503 recovery_required`'s `current` names a generation up to the
/// version's, under a backup of a recovery's version: the service before it takes the version
/// (Dispatch wire 3.13, 7.6).
fn notice_before_the_recovery(view: &BackupView, current: &serde_json::Value) -> bool {
    let doc = &view.identity_doc;
    is_recovery(view)
        && pubky_dispatch_core::http::RecoveryNotice::from_current(current)
            .is_ok_and(|notice| notice.generation <= doc.generation())
}

/// Whether the backup `view` holds the version that starts a recovery: `recovery_from` the
/// generation before its own, built on none, since later versions of that generation keep
/// `recovery_from` (Dispatch spec 12.6 step 1, wire 3.13).
fn is_recovery(view: &BackupView) -> bool {
    let doc = &view.identity_doc;
    view.prev.is_none() && is_recovery_doc(doc)
}

/// Whether `doc` carries `recovery_from` the generation before its own: the recovery's
/// version or a later one of its generation, which keeps `recovery_from`.
pub(super) fn is_recovery_doc(doc: &IdentityDoc) -> bool {
    doc.body().recovery_from.is_some()
        && doc.body().recovery_from == doc.generation().checked_sub(1)
}
