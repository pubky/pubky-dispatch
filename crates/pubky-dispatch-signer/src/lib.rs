//! Identity management for the Pubky Dispatch: the side of the signer, which holds the identity
//! key.
//!
//! The signer enrolls the identity at a Dispatch, approves apps and signs their certificates,
//! signs `identity.json`, derives Shared Data Keys and writes key bundles, and carries out
//! revocation, key rotation, freeze, recovery and the hand-over to another signer.
//!
//! The behaviour is specified by the Pubky Dispatch spec and wire format, in this repository's
//! `spec/`. The design is in `docs/signer-design.md`.
//!
//! # Signer components
//!
//! - [`key`]: the identity key interface. The host keeps the 32-byte secret in the device's
//!   secure storage behind a [`SecretVault`], and the crate does every signature and
//!   derivation itself, only over inputs it builds (Dispatch wire 2.1).
//! - [`handover_key`]: the one-time key a new signer asks for a hand-over with, which the host
//!   keeps on the device behind a [`HandoverKeyVault`] (Dispatch wire 3.12).
//! - [`protocol`]: the protocols on the Dispatch the host registers, which tell the signer
//!   their scopes, the Dispatch permissions those need and which have Shared Data Keys
//!   (Dispatch spec 1). The signer knows no protocol of its own.
//! - [`Signer`]: enrolling the identity at a Dispatch, and signing, delivering and publishing
//!   its `identity.json` versions with the high-water mark, the one-signer rule and the
//!   backup, each step committed to the host's store before it is sent (Dispatch spec 4.3, 12.8);
//!   the restore from that backup, or with the identity key alone when it is missing,
//!   unreadable or stale, the hand-over to another signer, with its abort and the
//!   new signer's take-over (Dispatch wire 3.12, 3.13), and the account's erasure when the user
//!   stops using the Dispatch (Dispatch spec 12.7).
//! - [`homeserver`]: the identity's own Homeserver, which the host implements.
//! - [`state`]: the signer's records in the host's store.
//! - [`alert`]: what the signer tells the user.
//! - [`error`]: the typed errors.

pub mod alert;
pub mod error;
pub mod handover_key;
pub mod homeserver;
pub mod key;
pub mod protocol;
mod send_futures;
mod signer;
pub mod state;

pub use alert::{Alert, AlertOccurrence, RenewalSkip, Source};
pub use error::{
    KeyRecoveryStop, RecordsFault, Refusal, Result, SignerError, SignerRecord, SizedBody,
};
pub use handover_key::{HandoverKeyVault, new_handover_key};
pub use homeserver::Homeserver;
pub use key::{
    AddOutcome, ExportReason, IdentityKeyring, IdentitySecret, KeyError, SecretVault, VaultError,
};
pub use protocol::{GrantPath, Protocol, ProtocolError, Protocols, ScopeDef, ScopeTerms};
/// What an app may do at an [`AskedPath`].
pub use pubky_dispatch_core::records::PathAccess;
pub use signer::{
    AbortOutcome, AppFate, AppReview, AppStanding, AppSummary, ApprovalConsent, ApprovedRequest,
    AskedPath, BackupFound, CertChange, FirstEnrollmentRestore, HighWater, KeyRecoveryConfirmed,
    KeyRecoveryKind, KeyRecoverySurvey, ReceivingApp, RecordsDiscarded, RestoreConfirmed,
    RestoredSigner, RunDue, Signer, SignerEnv, SignerStatus, UserAction, UserConfirmed,
};
#[cfg(all(feature = "approval-inbox", not(target_arch = "wasm32")))]
pub use signer::{ApprovalHost, ApprovalOutcome, GrantOutcome, ResumedApproval, ResumedApprovals};
