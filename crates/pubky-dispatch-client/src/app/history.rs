//! Histories: shared records that leave the Dispatch for files at the identity's Homeserver
//! (Dispatch spec 10.4).

use super::RecordTarget;

/// One history of a protocol ([`super::Protocol::history_of`]).
#[derive(Clone, Debug)]
pub struct History {
    /// The history record: its collection, whose policy is permanent, and its natural key.
    pub record: RecordTarget,
    /// The folder of its files at the identity's Homeserver, with its closing slash.
    pub folder: String,
}
