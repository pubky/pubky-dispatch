//! Recovering with the identity key alone (Dispatch spec 12.8 "Recovering with the key alone";
//! Dispatch wire 3.13 "Restoring").
//!
//! When the signer backup is missing, doesn't open, or is stale, a holder of the identity key
//! still takes the identity back: the install rebuilds the records from what the key verifies
//! and signs the next version on the copy of `identity.json` the account's service holds,
//! naming itself, with the same content. The service's compare-and-swap decides between it
//! and any other install, as for every racing delivery.
//!
//! First a read-only survey ([`crate::Signer::survey_key_recovery`], [`crate::Signer::survey_key_recovery_new`])
//! shows the user what the recovery does: the service, the version it builds on and the install
//! that version names, each listed app's fate, and what the backup held. The user confirms
//! that survey, as a whole: a recovery whose survey reads otherwise when it signs is refused
//! ([`crate::KeyRecoveryStop::SurveyChanged`]).
//!
//! It goes ahead only when:
//!
//! 1. the service the newest copy the key signed names (on the Homeserver, in a backup that
//!    opens, in this install's records) serves the account: an authenticated account read
//!    shows it, and `GET /apps` answers `200`;
//! 2. the service's copy verifies, and names that origin and the key that signed its answers,
//!    which the recovery keeps as the account's key;
//! 3. nothing shows a newer copy than the service's: not the Homeserver's copy, not this
//!    install's own records, nor a backup above it.
//!
//! What it takes:
//!
//! - the App IDs revoked for good, from the copies' `removed`, every backup that opens, this
//!   install's records, and what `GET /apps` shows revoked, departed, or kept with no record,
//!   the last as far as a move's enrollment can still carry them;
//! - the certificates from every backup that opens, whatever its age, this install's records,
//!   each app's own record on the Homeserver, and last the certificate `GET /apps` shows for
//!   the app, where it is the one the copy lists. An app whose certificate isn't found is
//!   revoked, and approved again under a new key; an earlier certificate in `renewed` that
//!   isn't found loses its entry (Dispatch wire 3.3, 3.8);
//! - for a revocation in progress, the earliest time to distrust the app from that any backup
//!   or copy shows;
//! - the limits, from an `existing` enrollment at the account, which changes nothing there
//!   (Dispatch wire 3.7), committed before it is sent and sent again with the same bytes.
//!
//! The records and the version are committed together. Its backup is written once that
//! delivery has won, as for every racing delivery; while the version names a certificate
//! this install doesn't hold, none can be sealed, and the version after it, which removes
//! those apps and drops those entries, comes before every other one.
//!
//! Where that recovery can't go ahead, or the user prefers, the key alone also declares a
//! provider loss at a service the user picks, from whatever the store holds
//! ([`crate::Signer::survey_provider_loss_with_key`], [`crate::Signer::declare_provider_loss_with_key`]):
//! it builds on the highest copy the key signed that any source shows, and starts the next
//! generation there (Dispatch spec 12.6, 12.8).

mod at_service;
mod cancellation;
mod first_enrollment;
mod provider_loss;
mod reconcile;
mod survey;

pub use first_enrollment::FirstEnrollmentRestore;
pub(super) use reconcile::{marks_of, take_earliest_ends, verified_removals};
pub use survey::{
    AppFate, BackupFound, KeyRecoveryConfirmed, KeyRecoveryKind, KeyRecoverySurvey,
    RestoreConfirmed,
};
pub(super) use survey::{Found, Held};
