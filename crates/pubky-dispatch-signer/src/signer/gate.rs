//! The signing gate: the one way to the identity key for anything that signs (Dispatch spec 4.3).
//!
//! Every signed document, certificate, approval, claim, key bundle and operation is made with
//! a [`SigningKey`], and only [`signing_key`] hands one out, once its checks pass: the account
//! isn't erased, this install is the one named, its records aren't behind its own newer
//! version, no rollback or equivocation alarm is latched or held, and no version naming this
//! install is owed by a restore ([`own_version_key`] signs that one). Clients of the Dispatch
//! get a request-only key ([`crate::key::IdentityKeyring::request_signer`]) for their
//! `Dispatch-Signature`, so they read, and deliver what was signed already, but sign nothing
//! new.
//!
//! Outside the gate, with the records' own key, are only the steps that sign nothing new:
//! the backup of a version that passed the gate (sealed in its flow), opening a backup,
//! request signatures, and the delivery and publication of signed versions, the re-delivery
//! that clears an alarm included.

use pubky_dispatch_client::store::{OwnedStoreHandle, StoreOwnership};

use crate::alert::Alert;
use crate::error::{Refusal, Result, SignerError};
use crate::key::{IdentityKeyring, SigningKey};
use crate::state::SignerState;

/// That the gate's checks passed for one call: only [`signing_key`] makes one.
pub(crate) struct GatePassed(StoreOwnership);

impl GatePassed {
    pub(crate) fn ownership(&self) -> StoreOwnership {
        self.0.clone()
    }
}

/// What a caller is asking the gate to authorize signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GatePurpose {
    /// Routine signing, or a step exempted from an owed restore version as [`Step`] says.
    Signing(Step),
    /// Signing the version naming this install owed by a restore (Dispatch wire 3.13).
    OwnVersion,
    /// Sealing the owed signer backup of a hand-over take-over or abort (Dispatch wire 3.12, 3.13).
    OwedBackup,
    /// A provider loss's own steps (Dispatch spec 12.6 step 1), with [`Step`] for owed-version
    /// checks.
    Recovery(Step),
    /// The `existing` enrollment of a recovery with the identity key alone (Dispatch spec 12.8).
    KeyRecovery,
    /// A hand-over's own steps while this install hands the identity over (Dispatch wire 3.12).
    HandOver,
    /// A take-over's own step, signed with the received key (Dispatch wire 3.12).
    TakingOver,
}

/// Blocker checks that precede the owed-version check for `purpose`, evaluated in one
/// shared precedence order so every gate path preserves identical error precedence.
fn pre_owed_refusal(state: &SignerState, purpose: GatePurpose) -> Option<SignerError> {
    if purpose == GatePurpose::KeyRecovery {
        return None;
    }
    let is_recovery = matches!(purpose, GatePurpose::Recovery(_));
    if !is_recovery && state.erased {
        return Some(Refusal::Erased.into());
    }
    if state.ended_take_over() {
        return Some(Refusal::TakingOver.into());
    }
    if let Some(install) = state.managed_by {
        return Some(SignerError::NotNamed { install });
    }
    if let Some(version) = state.records_behind {
        return Some(Refusal::RecordsBehind { version }.into());
    }
    // A recovery in progress signs only its own steps, through [`recovery_key`]: a routine
    // version would build on the lost generation (Dispatch spec 12.6 step 1).
    if !is_recovery {
        if state.recovery.recovering {
            return Some(Refusal::Recovering.into());
        }
        if let Some(alarm) = held_alarm(state) {
            return Some(SignerError::Alarm(alarm.clone()));
        }
        if state.dispatch_unconfirmed {
            return Some(Refusal::DispatchUnconfirmed.into());
        }
    }
    if !matches!(purpose, GatePurpose::HandOver | GatePurpose::TakingOver) {
        if let Some(handing) = &state.handover.handing_over {
            return Some(
                Refusal::HandingOver {
                    to_app: handing.to_app,
                }
                .into(),
            );
        }
        if state.handover.taking_over {
            return Some(Refusal::TakingOver.into());
        }
    }
    if matches!(purpose, GatePurpose::Signing(_) | GatePurpose::OwnVersion)
        && state.handover_backup_unconfirmed()
    {
        return Some(Refusal::HandOverBackupUnconfirmed.into());
    }
    None
}

/// Why the records `state` refuse signing for `purpose`, if they do. Every gate path runs
/// through here so blocker precedence and error variants are defined once.
///
/// # Errors
///
/// The records' error, for a newest version that doesn't read.
pub(crate) fn refusal_for(
    state: &SignerState,
    purpose: GatePurpose,
) -> Result<Option<SignerError>> {
    if let Some(refused) = pre_owed_refusal(state, purpose) {
        return Ok(Some(refused));
    }
    let owed_step = match purpose {
        GatePurpose::Signing(step) | GatePurpose::Recovery(step) => Some(step),
        GatePurpose::OwedBackup | GatePurpose::HandOver | GatePurpose::TakingOver => {
            Some(Step::Routine)
        }
        GatePurpose::OwnVersion | GatePurpose::KeyRecovery => None,
    };
    if let Some(step) = owed_step
        && let Some(refused) = owed_refusal_for(state, step)?
    {
        return Ok(Some(refused));
    }
    match purpose {
        GatePurpose::HandOver if state.handover.handing_over.is_none() => {
            Ok(Some(Refusal::NotHandingOver.into()))
        }
        GatePurpose::TakingOver if !state.handover.taking_over => {
            Ok(Some(Refusal::TakingOver.into()))
        }
        _ => Ok(None),
    }
}

/// Dispense the identity [`SigningKey`] for `purpose` once every gate and keyring check
/// passes.
///
/// # Errors
///
/// The refusal of [`refusal_for`], a received-keyring refusal for purposes other than
/// [`GatePurpose::TakingOver`] and [`GatePurpose::KeyRecovery`], or the key's error.
pub(crate) fn key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
    purpose: GatePurpose,
) -> Result<SigningKey> {
    if let Some(refused) = refusal_for(state, purpose)? {
        return Err(refused);
    }
    if keyring.is_received() {
        match purpose {
            GatePurpose::TakingOver | GatePurpose::KeyRecovery => {}
            GatePurpose::HandOver => return Err(Refusal::NotHandingOver.into()),
            GatePurpose::Signing(_)
            | GatePurpose::OwnVersion
            | GatePurpose::OwedBackup
            | GatePurpose::Recovery(_) => return Err(Refusal::TakingOver.into()),
        }
    }
    Ok(keyring.signing_key(GatePassed(store.ownership()?))?)
}

/// Why the records `state` sign nothing now, if they don't: the account is erased
/// ([`Refusal::Erased`]), another install is the signer
/// ([`SignerError::NotNamed`]), the records are behind this install's own newer version
/// ([`Refusal::RecordsBehind`]), a recovery is in progress ([`Refusal::Recovering`]), or an
/// alarm is latched or held: the Dispatch hasn't confirmed
/// the mark since a rollback or an equivocation, or the user hasn't cleared its alert
/// ([`SignerError::Alarm`], or [`Refusal::DispatchUnconfirmed`] once the alert is cleared and
/// the re-delivery that confirms the Dispatch is still owed).
///
/// While this install hands the identity over, or takes it over, the gate also refuses every
/// routine step ([`Refusal::HandingOver`], [`Refusal::TakingOver`]): only
/// [`hand_over_key`] and [`taking_over_key`] serve those flows' own steps.
pub(crate) fn refusal(state: &SignerState) -> Option<SignerError> {
    pre_owed_refusal(state, GatePurpose::OwnVersion)
}

/// The checks every signing step passes except the hand-over backup confirmation wait: used
/// when sealing the owed backup that performs that confirmation (Dispatch wire 3.12, 3.13).
pub(crate) fn owed_backup_refusal(state: &SignerState) -> Option<SignerError> {
    pre_owed_refusal(state, GatePurpose::OwedBackup)
}

/// The rollback or equivocation alert the user hasn't cleared, if any.
pub(crate) fn held_alarm(state: &SignerState) -> Option<&Alert> {
    state.alerts().iter().find(|alert| alert.is_signing_alarm())
}

/// The identity key for the records `state` to sign with, once the gate's checks pass.
///
/// # Errors
///
/// The refusal of [`refusal`], then that of [`owed_version_refusal`], or the key's error.
pub(crate) fn signing_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::Signing(Step::Routine))
}

/// The identity key for the records `state` to sign with in the step `step`, once the
/// gate's checks pass: as [`signing_key`], but the version a restore owes holds the step back
/// only as [`owed_refusal_for`] says.
///
/// # Errors
///
/// As [`signing_key`].
pub(crate) fn signing_key_for(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
    step: Step,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::Signing(step))
}

/// Why the records `state` sign nothing yet but the version naming this install, if so: a
/// restore, a restore's recovery a service took, or a recovery with the key alone in place
/// left that version owed (Dispatch wire 3.13), and the copies it judges name the install it
/// was restored from, so nothing that builds on them as this install's own may go out first.
///
/// The rule, in one sentence: the owed state ends only with an outcome for a version naming
/// this install, and until then every reason that version can't go out either passes on its
/// own or is ended by a step the gate lets through.
///
/// It ends when such a version wins (the one signed for it, or a recovery version of this
/// install's own, replayed or not), when the Dispatch refuses it for good (another install's
/// version stands, or the version in force names this install), and when the install is
/// found named elsewhere or managed by another; an answer that shows no outcome ends nothing.
/// Until then nothing else is signed, sealed, declared or erased ([`Refusal::FlowInProgress`]:
/// [`crate::Signer::resume`] signs that version, or finishes its delivery). A revocation still
/// goes, as a request that signs nothing new.
///
/// A version that can't be signed for its size ([`owed_version_too_large`]) changes only with
/// a version that makes room, and ends one of two ways. Where the version in force already
/// names this install, as after a restore of its own backup in place, nothing more is owed,
/// as for a refusal for good while this install stands: the debt ends, its backup stays owed,
/// and every step goes on as before the restore ([`end_debt_that_cant_be_paid`]). Where
/// another install's version is in force, only a step that signs a smaller version in the
/// owed version's place passes ([`Step::MakesRoom`]: a purge, or a removal): it is checked as
/// before the owed version and delivered as it. Every other step stays refused until this
/// install is named, an erasure, a full-bundle answer and a loss declared from the records
/// among them; the declaration with the key alone stays open.
///
/// A loss declared from the records passes once the owed version is signed and the version in
/// force names this install ([`Step::DeclaresLoss`]): this install is then the signer the
/// declaration asks for (Dispatch spec 12.6 step 1), and the recovery is built on the signed
/// version, which carries everything the records hold. The service its delivery waits for
/// may be gone for good. While another install's version is in force, that install signs,
/// and only the declaration with the key alone goes.
///
/// The other reasons the owed version can't go out are a read or a store that fails (the next
/// run), an alarm (the user clears it), records behind or damaged (a restore), and a key the
/// keyring no longer holds (the host gives it back). During a recovery, [`recovery_refusal`]
/// decides.
pub(crate) fn owed_version_refusal(state: &SignerState) -> Option<SignerError> {
    (state.owes_own_version && !state.recovery.recovering).then(|| Refusal::FlowInProgress.into())
}

/// End what the records `state` owe when the version naming this install can't be signed for
/// its size and the version in force already names this install: nothing more is owed, as for
/// a refusal for good while it stands, and its backup stays owed ([`owed_version_refusal`]).
/// The records' newest version is the version in force only where the Dispatch's copy has
/// shown it, so this runs at a restore's first commit only when the Dispatch holds the version
/// restored, and where the owed version is signed only once a read at the mark has confirmed
/// that copy.
///
/// # Errors
///
/// The records' error, for a newest version that doesn't read.
pub(crate) fn end_debt_that_cant_be_paid(state: &mut SignerState) -> Result<()> {
    if !state.owes_own_version || state.recovery.recovering {
        return Ok(());
    }
    let names_this_install = state
        .newest_doc()?
        .is_some_and(|newest| newest.body().signer == state.install);
    if names_this_install && owed_version_too_large(state)? {
        state.owes_own_version = false;
        state.backup_owed = true;
    }
    Ok(())
}

/// Which step asks the gate, where the version a restore owes holds steps back
/// ([`owed_version_refusal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Any step but the one below.
    Routine,
    /// A step whose version is smaller, a purge or a removal, which goes in the owed
    /// version's place while that one can't be signed for its size.
    MakesRoom,
    /// A provider loss declared from the records, `own_version_signed` when the owed
    /// version is signed and its delivery in flight.
    DeclaresLoss {
        /// Whether the owed version is signed, its delivery in flight.
        own_version_signed: bool,
    },
}

/// The refusal the version a restore owes gives the step `step`: [`owed_version_refusal`],
/// unless `step` makes room while the owed version can't be signed for its size, or declares
/// a loss once that version is signed and the version in force names this install.
///
/// # Errors
///
/// The records' error, for a newest version that doesn't read.
pub(crate) fn owed_refusal_for(state: &SignerState, step: Step) -> Result<Option<SignerError>> {
    let Some(refused) = owed_version_refusal(state) else {
        return Ok(None);
    };
    let passes = match step {
        Step::Routine => false,
        Step::MakesRoom => owed_version_too_large(state)?,
        Step::DeclaresLoss { own_version_signed } => {
            own_version_signed
                && state
                    .newest_doc()?
                    .is_some_and(|newest| newest.body().signer == state.install)
        }
    };
    Ok((!passes).then_some(refused))
}

/// Whether the version naming this install that the records `state` owe can't be signed for
/// its size: built on their newest version, it would leave no room for a removal's delivery
/// (Dispatch wire 3.3). Only a version that makes room changes that
/// ([`owed_version_refusal`]).
///
/// # Errors
///
/// The records' error, for a newest version that doesn't read.
pub(crate) fn owed_version_too_large(state: &SignerState) -> Result<bool> {
    let Some(newest) = state.newest_doc()? else {
        return Ok(false);
    };
    match crate::Signer::body_on(state, &newest, |_| {}, super::SizeCheck::LeaveRemovalRoom) {
        Err(SignerError::Refused(Refusal::IdentityTooLarge { .. })) => Ok(true),
        Err(error) => Err(error),
        Ok(_) => Ok(false),
    }
}

/// The identity key for the version naming this install that a restore owes (Dispatch wire
/// 3.13): every check of [`signing_key`] but the one that version answers
/// ([`owed_version_refusal`]).
///
/// # Errors
///
/// As [`signing_key`].
pub(crate) fn own_version_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::OwnVersion)
}

/// The identity key for sealing the owed signer backup of a hand-over take-over or abort
/// before it is confirmed on the Homeserver (Dispatch wire 3.12, 3.13).
pub(crate) fn owed_backup_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::OwedBackup)
}

/// The identity key for a provider loss's own steps (Dispatch spec 12.6 step 1): its
/// enrollment, its version and the backup holding it. A provider loss is the way out of an
/// alarm, of an erased account and of an erasure, so neither holds it back; records behind,
/// another install named, a hand-over and a take-over do, as for every step.
///
/// # Errors
///
/// [`SignerError::NotNamed`], [`Refusal::RecordsBehind`], [`Refusal::HandingOver`],
/// [`Refusal::TakingOver`], or the key's error.
pub(crate) fn recovery_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::Recovery(Step::Routine))
}

/// Why the records `state` can't sign a provider loss's own steps, if they can't: another
/// install named, records behind, a hand-over or a take-over ([`recovery_key`]), or, outside
/// a recovery, the version a restore owes as it holds back `step` ([`owed_refusal_for`]).
///
/// # Errors
///
/// The records' error, for a newest version that doesn't read.
pub(crate) fn recovery_refusal(state: &SignerState, step: Step) -> Result<Option<SignerError>> {
    refusal_for(state, GatePurpose::Recovery(step))
}

/// The identity key for the `existing` enrollment of a recovery with the key alone (Dispatch
/// spec 12.8), which changes nothing at a serving account (Dispatch wire 3.7). The recovery
/// replaces the records, so another install named and records behind don't hold it back;
/// the restore's own checks ran first: no erasure, flow, hand-over or take-over in place,
/// and the survey's rules. Its version is signed through [`signing_key`], on the records
/// it rebuilt. A host's keyring is never a received one: only a take-over makes those.
///
/// # Errors
///
/// The key's error.
pub(crate) fn key_recovery_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::KeyRecovery)
}

/// The identity key for a hand-over's own steps, while this install hands the identity over
/// (Dispatch wire 3.12): storing it at the Dispatch, and the abort. The base checks still apply.
///
/// # Errors
///
/// [`Refusal::NotHandingOver`] when it isn't handing over; otherwise as [`signing_key`].
pub(crate) fn hand_over_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::HandOver)
}

/// The identity key for a take-over's own step, the new signer's first delivery, signed with
/// the received key (Dispatch wire 3.12). The base checks still apply.
///
/// # Errors
///
/// [`Refusal::TakingOver`] when it isn't taking over; otherwise as [`signing_key`].
pub(crate) fn taking_over_key(
    keyring: &IdentityKeyring,
    state: &SignerState,
    store: &OwnedStoreHandle,
) -> Result<SigningKey> {
    key(keyring, state, store, GatePurpose::TakingOver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::Source;
    use crate::key::tests::MemoryVault;

    #[test]
    fn test_gate_hands_out_the_key_only_when_nothing_holds_signing_back() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let fresh = SignerState::new(keyring.public_key(), [1; 16]);
        assert!(signing_key(&keyring, &fresh, &crate::key::tests::owned_store()).is_ok());
        let alarm = Alert::Equivocation {
            source: Source::Homeserver,
            version: 2,
        };
        let held = |change: &dyn Fn(&mut SignerState)| {
            let mut state = fresh.clone();
            change(&mut state);
            signing_key(&keyring, &state, &crate::key::tests::owned_store()).err()
        };
        assert_eq!(
            held(&|s| s.managed_by = Some([7; 16])),
            Some(SignerError::NotNamed { install: [7; 16] })
        );
        // A take-over that ended without winning still shows as one until it is deleted.
        assert_eq!(
            held(&|s| (s.managed_by, s.handover.taking_over) = (Some([7; 16]), true)),
            Some(Refusal::TakingOver.into())
        );
        assert_eq!(
            held(&|s| s.records_behind = Some(9)),
            Some(Refusal::RecordsBehind { version: 9 }.into())
        );
        assert_eq!(
            held(&|s| s.alert(alarm.clone())),
            Some(SignerError::Alarm(alarm.clone()))
        );
        assert_eq!(
            held(&|s| s.dispatch_unconfirmed = true),
            Some(Refusal::DispatchUnconfirmed.into())
        );
        // Other alerts don't hold signing back.
        assert!(held(&|s| s.alert(Alert::BackupMissing)).is_none());
    }

    #[test]
    fn test_gate_lets_a_recovery_sign_only_its_own_steps() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let fresh = SignerState::new(keyring.public_key(), [1; 16]);
        let recovering = |change: &dyn Fn(&mut SignerState)| {
            let mut state = fresh.clone();
            state.recovery.recovering = true;
            change(&mut state);
            (
                signing_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
                recovery_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
            )
        };
        // Every routine step is refused; the recovery's own pass an alarm and an erasure.
        assert_eq!(
            recovering(&|_| {}),
            (Some(Refusal::Recovering.into()), None)
        );
        let alarm = Alert::Equivocation {
            source: Source::Dispatch,
            version: 2,
        };
        assert_eq!(recovering(&|s| s.alert(alarm.clone())).1, None);
        assert_eq!(recovering(&|s| s.erased = true).1, None);
        // Records behind, another install named, a hand-over and a take-over hold it back.
        assert_eq!(
            recovering(&|s| s.records_behind = Some(9)).1,
            Some(Refusal::RecordsBehind { version: 9 }.into())
        );
        assert_eq!(
            recovering(&|s| s.managed_by = Some([7; 16])).1,
            Some(SignerError::NotNamed { install: [7; 16] })
        );
        assert_eq!(
            recovering(&|s| s.handover.handing_over = Some(handing_over())).1,
            Some(Refusal::HandingOver { to_app: [4; 16] }.into())
        );
        assert_eq!(
            recovering(&|s| s.handover.taking_over = true).1,
            Some(Refusal::TakingOver.into())
        );
    }

    #[test]
    fn test_gate_owed_own_version_signs_only_that_version() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let store = crate::key::tests::owned_store();
        let mut owed = SignerState::new(keyring.public_key(), [1; 16]);
        owed.owes_own_version = true;
        let flow: SignerError = Refusal::FlowInProgress.into();
        // Every key but the owed version's is refused, a recovery's and a backup's included.
        assert_eq!(
            signing_key(&keyring, &owed, &store).err(),
            Some(flow.clone())
        );
        assert_eq!(
            owed_backup_key(&keyring, &owed, &store).err(),
            Some(flow.clone())
        );
        assert_eq!(recovery_key(&keyring, &owed, &store).err(), Some(flow));
        assert!(own_version_key(&keyring, &owed, &store).is_ok());
        // The gate's own refusals still come first, for the owed version too.
        let mut held = owed.clone();
        held.dispatch_unconfirmed = true;
        assert_eq!(
            own_version_key(&keyring, &held, &store).err(),
            Some(Refusal::DispatchUnconfirmed.into())
        );
        // During a recovery its own steps go on, and routine ones are refused as before.
        owed.recovery.recovering = true;
        assert!(recovery_key(&keyring, &owed, &store).is_ok());
        assert_eq!(
            signing_key(&keyring, &owed, &store).err(),
            Some(Refusal::Recovering.into())
        );
    }

    fn handing_over() -> crate::state::HandingOver {
        crate::state::HandingOver {
            to_app: [4; 16],
            account: crate::state::Service {
                origin: "https://dispatch.example".into(),
                service_key: [5; 32],
                limits: pubky_dispatch_core::records::Limits::default(),
                created: 0,
            },
            doc: pubky_dispatch_core::sig::SignedDoc {
                body: String::new(),
                sig: String::new(),
            },
            handover: pubky_dispatch_core::records::SignerHandover::from_parts(
                vec![vec![0]],
                [0; 64],
            ),
            sent: crate::state::HandOverSent::Stored,
            abort: None,
            take_back: None,
        }
    }

    #[test]
    fn test_gate_lets_a_hand_over_sign_only_its_own_steps() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let fresh = SignerState::new(keyring.public_key(), [1; 16]);
        assert_eq!(
            hand_over_key(&keyring, &fresh, &crate::key::tests::owned_store()).err(),
            Some(Refusal::NotHandingOver.into())
        );
        let mut state = fresh.clone();
        state.handover.handing_over = Some(handing_over());
        assert_eq!(
            signing_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
            Some(Refusal::HandingOver { to_app: [4; 16] }.into())
        );
        assert!(hand_over_key(&keyring, &state, &crate::key::tests::owned_store()).is_ok());
        assert!(taking_over_key(&keyring, &state, &crate::key::tests::owned_store()).is_err());
        // The base checks still hold a hand-over's own steps back.
        state.dispatch_unconfirmed = true;
        assert_eq!(
            hand_over_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
            Some(Refusal::DispatchUnconfirmed.into())
        );
    }

    #[test]
    fn test_gate_lets_a_received_key_sign_only_the_take_over() {
        let keyring = crate::key::tests::received_keyring([7; 32]);
        let mut state = SignerState::new(keyring.public_key(), [1; 16]);
        // Not taking over: a received key signs nothing.
        assert_eq!(
            signing_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
            Some(Refusal::TakingOver.into())
        );
        assert!(taking_over_key(&keyring, &state, &crate::key::tests::owned_store()).is_err());
        state.handover.taking_over = true;
        assert_eq!(
            signing_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
            Some(Refusal::TakingOver.into())
        );
        assert!(hand_over_key(&keyring, &state, &crate::key::tests::owned_store()).is_err());
        assert!(taking_over_key(&keyring, &state, &crate::key::tests::owned_store()).is_ok());
        // The take-over ended, and another install signs.
        state.managed_by = Some([9; 16]);
        assert_eq!(
            taking_over_key(&keyring, &state, &crate::key::tests::owned_store()).err(),
            Some(Refusal::TakingOver.into())
        );
    }

    #[test]
    fn test_gate_purpose_preserves_handover_backup_and_received_key_precedence() {
        let keyring = IdentityKeyring::open(MemoryVault::holding([7; 32])).unwrap();
        let store = crate::key::tests::owned_store();
        let mut state = SignerState::new(keyring.public_key(), [1; 16]);
        state.backup_owed = true;
        state.handover.outcome = true;
        assert_eq!(
            key(
                &keyring,
                &state,
                &store,
                GatePurpose::Signing(Step::Routine)
            )
            .err(),
            Some(Refusal::HandOverBackupUnconfirmed.into())
        );
        assert_eq!(
            key(&keyring, &state, &store, GatePurpose::OwnVersion).err(),
            Some(Refusal::HandOverBackupUnconfirmed.into())
        );
        assert!(key(&keyring, &state, &store, GatePurpose::OwedBackup).is_ok());
        assert!(
            key(
                &keyring,
                &state,
                &store,
                GatePurpose::Recovery(Step::Routine)
            )
            .is_ok()
        );
        assert!(key(&keyring, &state, &store, GatePurpose::KeyRecovery).is_ok());

        // A received key on an active hand-over still yields NotHandingOver, not TakingOver.
        let received = crate::key::tests::received_keyring([7; 32]);
        let mut handing = SignerState::new(received.public_key(), [1; 16]);
        handing.handover.handing_over = Some(handing_over());
        assert_eq!(
            key(&received, &handing, &store, GatePurpose::HandOver).err(),
            Some(Refusal::NotHandingOver.into())
        );
    }
}
