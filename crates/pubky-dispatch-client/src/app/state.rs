//! The app's durable state: one record per key in the app's namespace `client/<app_id>`,
//! each value schema-versioned, and the transactions that change it.
//!
//! `STATE.md`, next to this file, lists every key and what it holds. Nothing in the Dispatch
//! spec fixes how an app persists its state; these are the crate's own rules, made so that
//! every network effect follows one pattern (`store` module): sign an artifact and commit it
//! with the next step, send those bytes until there is an answer, then commit the outcome.
//!
//! Every value is `{"v":<SCHEMA_VERSION>,"d":<record>}`, but for the list membership rows
//! `STATE.md` names, which are empty or binary. A reader refuses any other `v`, or bytes that
//! don't read, as corrupt.
//!
//! Sensitive records (the app's keys, receive keys, scope keys, the naming key and parked
//! plaintexts) rely on the store's guarantees: device-bound and encrypted at rest (Dispatch
//! spec 3.1). Deleting a receive key removes its record in the same commit that makes the
//! deletion due, and the store deletes it for real.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pubky_dispatch_core::enc::{b64, pubky_id, serde_b64, serde_b64_vec, zbase32_encode};
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::sig::SignedDoc;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::error::AppError;
use super::events::{AppEvent, ParkReason};
use super::protocol::{EntryReceipt, LocalWrite};
use crate::error::StoreError;
use crate::store::{ReadOnly, StoreHandle, Write, WriteBatch};

/// The schema version of every value the app layer writes.
pub const SCHEMA_VERSION: u32 = 7;

/// The prefix of the protocol's own keys in the app's namespace.
pub const PROTOCOL_PREFIX: &[u8] = b"p/";

/// The prefixes whose values aren't records: the protocols' own ([`PROTOCOL_PREFIX`]), the
/// list membership rows, and the pages of a provider loss's lists and uploads
/// (`STATE.md`).
const RAW_PREFIXES: [&[u8]; 6] = [
    PROTOCOL_PREFIX,
    b"lc/kept/",
    b"lc/deny/",
    b"lc/r/",
    b"loss-list-parts/",
    b"loss-data/",
];

#[derive(Serialize)]
struct Out<'a, T> {
    v: u32,
    d: &'a T,
}

/// A record's bytes as read, once their version is checked ([`Version`]).
#[derive(Deserialize)]
struct In<T> {
    d: T,
}

/// A record's bytes: `{"v":<SCHEMA_VERSION>,"d":<record>}`.
pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec(&Out {
        v: SCHEMA_VERSION,
        d: value,
    })
    .map_err(|_| AppError::Store(StoreError::Other("a record can't be written".into())))
}

/// The version of a record's bytes, read before its record, whose shape it decides.
#[derive(Deserialize)]
struct Version {
    v: u32,
}

/// Read a record's bytes. Another schema version, read from the version alone before the
/// record, whose shape it decides, or bytes that don't read, are corrupt.
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    let version: Version =
        serde_json::from_slice(bytes).map_err(|_| AppError::Store(StoreError::Corrupt))?;
    if version.v != SCHEMA_VERSION {
        return Err(AppError::Store(StoreError::Corrupt));
    }
    let read: In<T> =
        serde_json::from_slice(bytes).map_err(|_| AppError::Store(StoreError::Corrupt))?;
    Ok(read.d)
}

/// The keys of the app's records (`STATE.md`). Numbers are zero-padded to 20 digits so
/// keys sort in numeric order.
pub(crate) mod key {
    use super::{b64, pubky_id, zbase32_encode};

    pub(crate) const META: &str = "meta";
    /// The names of the protocols the app was set up with (`protos`), which every load
    /// registers.
    pub(crate) const PROTOCOLS: &str = "protos";
    /// The collections the protocols registered when the app last ran, with their policies
    /// (`colls`, [`super::records::CollectionPolicies`]).
    pub(crate) const COLLECTIONS: &str = "colls";
    /// Set in the commit that takes a scope key while records held `Unreadable` are owed a
    /// reopening (`reopen`, [`super::super::App::reopen_unreadable`]).
    pub(crate) const REOPEN_DUE: &str = "reopen";
    /// The protocols that ended the reconcile mode under way (`rcd`,
    /// [`super::App::end_reconcile_for`]); the mode ends when the last of them does.
    pub(crate) const RECONCILED: &str = "rcd";
    /// The expiry each protocol asked of the app's record (`rexp`), by name, `None` for none:
    /// the record's `expires_at` is the earliest.
    pub(crate) const RECORD_EXPIRIES: &str = "rexp";
    /// Unsigned member edits, committed together with their owners' expiry asks.
    pub(crate) const RECORD_MEMBERS: &str = "rmem";
    /// `rheld/<protocol>`: an unsigned record edit held aside at a load or restore
    /// (`record_members.rs`), one key a protocol.
    pub(crate) const RECORD_HELD_PREFIX: &str = "rheld/";
    /// The accepted kinds an unsigned edit asked, held aside as the members are.
    pub(crate) const RECORD_HELD_ACCEPTS: &str = "rhelda";
    pub(crate) const RECORD_BASE: &str = "rbase";
    /// The app's entry at the Dispatch that didn't verify ([`super::UnreadEntry`]).
    pub(crate) const UNREAD_ENTRY: &str = "rentry";
    /// The protocols a member change the read after a load took is owed to, told in feed
    /// order once each can be (`renewal.rs`, `App::tell_owed_member_changes`).
    pub(crate) const MEMBER_CHANGES_OWED: &str = "mchgo";
    pub(crate) const KEYS: &str = "keys";
    pub(crate) const CERT: &str = "cert";
    pub(crate) const CERT_RENEWAL: &str = "cert/renewal";
    /// The hash of the newest renewed certificate the app's protocols refused
    /// (`cert/refused`, [`super::events::AppEvent::CertificateRefused`]): never taken, and
    /// never refused with a second event.
    pub(crate) const CERT_REFUSED: &str = "cert/refused";
    pub(crate) const RECORD: &str = "record";
    pub(crate) const NAMING_PART: &str = "naming-part";
    pub(crate) const NAMING: &str = "naming";
    pub(crate) const BUNDLE: &str = "bundle";
    pub(crate) const ROTATION: &str = "rotation";
    pub(crate) const DEVICE: &str = "device";
    pub(crate) const CURSOR: &str = "cursor";
    pub(crate) const CHAIN: &str = "chain";
    pub(crate) const JOIN: &str = "join";
    pub(crate) const ALARM: &str = "alarm";
    /// The app's pause ([`super::super::Pause`], Dispatch spec 3.6).
    pub(crate) const PAUSE: &str = "pause";
    pub(crate) const RESTORE: &str = "restore";
    /// The hash of the backup the store was restored from last (`rfrom`,
    /// [`super::super::App::already_restored`]); none in a store no restore wrote.
    pub(crate) const RESTORED_FROM: &str = "rfrom";
    pub(crate) const RESTORE_CURSOR: &str = "hcur";
    /// After a restore, until a read reached the end of the feed with the restore's own key
    /// registered (`rpage`, [`super::App::end_reconcile_for`]).
    pub(crate) const RESTORE_PAGE: &str = "rpage";
    pub(crate) const LEAVE: &str = "leave";
    pub(crate) const SERVICE_TIME: &str = "service_time";
    pub(crate) const PENDING_EFFECT: &str = "pending/effect";
    pub(crate) const PENDING_RECORD: &str = "pending/record";
    /// The record the Dispatch accepted last, owed to the Homeserver.
    pub(crate) const PENDING_PUBLISH: &str = "pending/publish";
    /// The newest record the Dispatch accepted from the app.
    pub(crate) const ACCEPTED_RECORD: &str = "record/accepted";
    /// The ID the next duty event takes.
    pub(crate) const DUTY_NEXT: &str = "dutyn";
    /// The store's event epoch.
    pub(crate) const DUTY_EPOCH: &str = "dutye";
    /// The prefix of the kept duty events.
    pub(crate) const DUTY_PREFIX: &str = "duty/";

    /// Where the next read's retries of stored entries start from.
    pub(crate) const PARKED_NEXT: &str = "parkn";
    /// The local ID the next entry stored locally takes.
    pub(crate) const STORED_NEXT: &str = "parkid";
    /// Where telling the protocol again of the entries a restore brought back stands.
    pub(crate) const RETELL: &str = "retell";
    /// The prefix of the protocol calls owed.
    pub(crate) const OWED_PREFIX: &str = "owed/";

    /// A protocol call about the feed item at (`generation`, `seq`) the protocol couldn't
    /// answer yet.
    pub(crate) fn owed(generation: u64, seq: u64) -> String {
        format!("owed/{}/{}", num(generation), num(seq))
    }

    /// A duty event kept until acknowledged.
    pub(crate) fn duty(id: u64) -> String {
        format!("duty/{}", num(id))
    }

    pub(crate) fn num(n: u64) -> String {
        format!("{n:020}")
    }

    pub(crate) fn scope(epoch: u64, scope: &str) -> String {
        format!("scope/{}/{scope}", num(epoch))
    }

    pub(crate) fn receive_key(n: u64) -> String {
        format!("rk/{}", num(n))
    }

    pub(crate) fn kid(kid: &[u8; 8]) -> String {
        format!("kid/{}", b64(kid))
    }

    pub(crate) fn registration(n: u64) -> String {
        format!("reg/{}", num(n))
    }

    pub(crate) fn chain_at(seq: u64) -> String {
        format!("chain/at/{}", num(seq))
    }

    pub(crate) fn chain_batch(id: &[u8; 16]) -> String {
        format!("chain/batch/{}", b64(id))
    }

    pub(crate) fn processed(sender: &[u8; 32], msg_id: &str) -> String {
        format!("proc/{}/{msg_id}", pubky_id(sender))
    }

    pub(crate) fn processed_at(at: u64, sender: &[u8; 32], msg_id: &str) -> String {
        format!("proct/{}/{}/{msg_id}", num(at), pubky_id(sender))
    }

    pub(crate) fn seen(seq: u64) -> String {
        format!("seen/{}", num(seq))
    }

    pub(crate) fn held(seq: u64) -> String {
        format!("held/{}", num(seq))
    }

    pub(crate) fn retry(seq: u64) -> String {
        format!("retry/{}", num(seq))
    }

    /// An entry stored locally, by its local ID, which never changes.
    pub(crate) fn parked(id: u64) -> String {
        format!("parked/{}", num(id))
    }

    /// The count of the store's retries at an entry stored locally, by its local ID.
    pub(crate) fn stored_retry(id: u64) -> String {
        format!("sretry/{}", num(id))
    }

    pub(crate) fn asked(seq: u64) -> String {
        format!("asked/{}", num(seq))
    }

    pub(crate) fn departed(app_id: &[u8; 16]) -> String {
        format!("departed/{}", zbase32_encode(app_id))
    }

    pub(crate) fn ident_doc(identity: &[u8; 32]) -> String {
        format!("ident/{}/doc", pubky_id(identity))
    }

    pub(crate) fn ident_floor(identity: &[u8; 32]) -> String {
        format!("ident/{}/floor", pubky_id(identity))
    }

    pub(crate) fn ident_body(identity: &[u8; 32], version: u64) -> String {
        format!("ident/{}/body/{}", pubky_id(identity), num(version))
    }

    pub(crate) fn ident_equivocated(identity: &[u8; 32]) -> String {
        format!("ident/{}/equivocated", pubky_id(identity))
    }
}

/// `meta`: who the app is and where its account is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Meta {
    #[serde(with = "serde_b64")]
    pub(crate) identity: [u8; 32],
    #[serde(with = "serde_b64")]
    pub(crate) app_id: [u8; 16],
    /// The Dispatch origin, as `identity.json` names it.
    pub(crate) origin: String,
    /// The account's service key, pinned.
    #[serde(with = "serde_b64")]
    pub(crate) service_key: [u8; 32],
    /// The generation the app follows.
    pub(crate) generation: u64,
}

/// `bundle`: what the app holds of its scope keys (Dispatch spec 3.5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BundleState {
    /// The newest data epoch through which the app holds every scope key.
    pub(crate) keys_through: u64,
    /// When the app asked for a full bundle, until one covers every epoch.
    pub(crate) full_requested_ms: Option<u64>,
}

/// `rk/<n>`: a receive key the app holds (Dispatch spec 3.6). Sensitive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HeldKey {
    pub(crate) key: ReceiveKey,
    /// Its signed record, signed once (Dispatch wire 2.1 "Sign once").
    pub(crate) record: SignedDoc,
    /// The `seq` of its registration, once known.
    pub(crate) reg_seq: Option<u64>,
    /// The service time of its registration's chain item, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reg_time_ms: Option<u64>,
    /// Whether the service followed is known to hold its registration. A provider loss
    /// starts over at the next service, which holds none (Dispatch spec 12.6 step 1).
    pub(crate) registered: bool,
    /// The registration batch sent and not yet answered, its exact body.
    #[serde(with = "serde_b64_vec", default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending: Vec<u8>,
}

/// `kid/<kid>`: a kid this app or one of its devices made, kept after the key is deleted,
/// so a registration with any other kid is someone else's (Dispatch spec 3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KnownKid {
    pub(crate) n: u64,
}

/// What a registration of the own app is, whose key this device doesn't hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RegStatus {
    /// The app's own key, lost to a restore or deleted on another device, or one that shows no
    /// other copy ([`super::pause::shows_another_copy`]): older keys can be deleted after it.
    Own,
    /// A key another device of the app registered; this device waits for device sync.
    AwaitingSync,
}

/// `reg/<n>`: a registration of the own app whose key this device doesn't hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Registration {
    #[serde(with = "serde_b64")]
    pub(crate) kid: [u8; 8],
    /// Its `seq`, when its chain item was seen.
    pub(crate) seq: Option<u64>,
    /// The service time it was accepted at, from its chain item.
    pub(crate) at_ms: Option<u64>,
    pub(crate) status: RegStatus,
}

/// `rotation`: the receive key rotation's bookkeeping (Dispatch spec 3.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Rotation {
    /// The app-clock time of the last rotation, or the first registration.
    pub(crate) last_ms: u64,
    /// Whether an envelope wrapped to the current key was opened since.
    pub(crate) opened_since: bool,
    /// Whether a scope-removing reduction requires immediate receive-key rotation without
    /// waiting for the interval or an opened envelope (Dispatch spec 3.2, 3.6).
    #[serde(default)]
    pub(crate) due_now: bool,
}

/// `device`: whether the app runs on several devices sharing its keys (Dispatch spec 3.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Device {
    pub(crate) multi_device: bool,
}

/// `cursor`: the app's position in the feed (Dispatch spec 8.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Cursor {
    /// The generation of the positions.
    pub(crate) generation: u64,
    /// How far the app has processed: the `seq` the next read starts after. Never past an
    /// entry it holds.
    pub(crate) seq: u64,
    /// The cursor the service holds, confirmed by a batch; at most `seq`.
    pub(crate) at_service: u64,
    /// When the oldest deferred cursor-only move was deferred (app clock).
    pub(crate) deferred_since_ms: Option<u64>,
    /// The acceptance time of the last entry the cursor passed (service time).
    pub(crate) time_ms: u64,
    /// The furthest `seq` of this sequence that a record replacement's first send carried the
    /// cursor to, kept once that replacement's batch ended applied or of unknown outcome
    /// ([`super::kept::stage_end_kept_batch`]): the service may hold the cursor there, so the held
    /// cursor counts it, no further than one past the committed cursor (Dispatch spec 8.3).
    /// Never lowered; zero again at a provider loss, which starts a new sequence.
    pub(crate) sent: u64,
}

/// A chain item a signed head or a transition proof names, before a feed page showed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HeldMark {
    #[serde(with = "serde_b64")]
    pub(crate) chain_hash: [u8; 32],
    /// The item was written at this service time or later: its own time from a proof, for a
    /// head the time of an earlier answer or own write before it; `None` if the app knows
    /// neither.
    pub(crate) since: Option<u64>,
}

/// `chain`: the chain view's small fields (`chain` module). The chain hashes and batch IDs
/// are records of their own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChainRecord {
    pub(crate) generation: u64,
    /// The highest feed position scanned in this sequence, including inbox items.
    /// A bound for stored protocol positions, not evidence of chain continuity.
    pub(crate) read_through: (u64, u64),
    pub(crate) last_seq: u64,
    #[serde(with = "serde_b64")]
    pub(crate) last_hash: [u8; 32],
    pub(crate) last_time: Option<u64>,
    /// The open batch: its ID, count and items seen.
    pub(crate) open_batch: Option<(String, u64, u64)>,
    pub(crate) pending_heads: Vec<Value>,
    pub(crate) checkpoint_seq: u64,
    pub(crate) pruned_seq: u64,
    pub(crate) pending_checkpoint: Option<Value>,
    pub(crate) highest_time: Option<u64>,
    /// The newest head seen.
    pub(crate) newest: Option<Value>,
    /// Continuity since `verified_seq` is unverified: the app continued from the
    /// checkpoint at `checkpoint_seq` (Dispatch spec 8.3).
    pub(crate) gap: Option<(u64, u64)>,
    /// The checkpoint the app last went on from with its continuity unverified, 0 before
    /// any, kept once the gap is over.
    pub(crate) unlinked_through: u64,
    /// The latest service time `newest` is known to have been the head at.
    pub(crate) newest_at: Option<u64>,
    /// The items heads and own-write stubs name beyond the verified position, or behind the
    /// checkpoint of a gap where no page has reached them yet.
    pub(crate) held: BTreeMap<u64, HeldMark>,
    /// After a restore: where the app stands before missing stubs count as a rollback.
    pub(crate) restore: Option<RestorePending>,
}

/// After a restore, or at the start of a sequence an app reads from further back than its
/// registration (Dispatch spec 12.5 step 4), where the app stands before missing chain stubs
/// count as a rollback again (Dispatch wire 7.4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RestorePending {
    /// No cursor move since the restore was confirmed yet.
    Cursor,
    /// A cursor move was confirmed; the feed isn't read to its end since.
    Read,
}

/// `proc/<sender>/<msg_id>`: a processed message (Dispatch spec 11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Processed {
    /// The message kind, which determines the protocol allowed to forget it.
    pub(crate) kind: String,
    #[serde(with = "serde_b64")]
    pub(crate) hash: [u8; 32],
    /// When it was processed, app clock, for the retention.
    pub(crate) at_ms: u64,
}

/// `dutye`: the store's event epoch, chosen at random once the store starts empty
/// ([`super::EventId`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DutyEpoch {
    #[serde(with = "serde_b64")]
    pub(crate) epoch: [u8; super::events::EPOCH_LEN],
}

impl DutyEpoch {
    /// A new epoch, from the system's randomness.
    pub(crate) fn random() -> Result<Self, AppError> {
        let mut epoch = [0u8; super::events::EPOCH_LEN];
        getrandom::fill(&mut epoch).map_err(|_| {
            AppError::Store(StoreError::Other(
                "no randomness for the event epoch".into(),
            ))
        })?;
        Ok(Self { epoch })
    }
}

/// `parkn`: where the retries of entries stored locally stand. A round covers the entries
/// stored before it began, by the round each was stored in; it tries them in local ID order
/// from `next` on. One stored later waits for
/// the next round, so every entry is tried within two rounds, each of at most as many reads
/// as it covers entries over the per-read bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ParkedRound {
    /// The lowest local ID the round has yet to try.
    pub(crate) next: u64,
    /// The round's number: it covers the entries stored in an earlier one.
    pub(crate) number: u64,
}

impl ParkedRound {
    /// The entries of `due`, `(seq, round stored in)` in ascending `seq` order, one read
    /// tries, at most `cap`, and where the round stands after them. A round that runs out
    /// begins the next one, over every entry of `due`, which fills the rest of the read.
    pub(crate) fn turn(self, due: &[(u64, u64)], cap: usize) -> (Vec<u64>, ParkedRound) {
        let covers = |round: &ParkedRound, (seq, stored): (u64, u64)| {
            stored < round.number && seq >= round.next
        };
        let mut round = self;
        let mut seqs: Vec<u64> = due
            .iter()
            .copied()
            .filter(|entry| covers(&round, *entry))
            .take(cap)
            .map(|(seq, _)| seq)
            .collect();
        if let Some(last) = seqs.last() {
            round.next = last.saturating_add(1);
        }
        if seqs.len() < cap {
            let newest = due.iter().map(|(_, stored)| *stored).max().unwrap_or(0);
            round = ParkedRound {
                next: 0,
                number: round.number.max(newest).saturating_add(1),
            };
            let more: Vec<u64> = due
                .iter()
                .copied()
                .filter(|entry| covers(&round, *entry) && !seqs.contains(&entry.0))
                .take(cap.saturating_sub(seqs.len()))
                .map(|(seq, _)| seq)
                .collect();
            if let Some(last) = more.last() {
                round.next = last.saturating_add(1);
            }
            seqs.extend(more);
        }
        (seqs, round)
    }
}

/// `held/<seq>`: the first observation of an entry held or processed ahead of the cursor,
/// kept until the cursor passes it (Dispatch spec 8.2, wire 7.4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HeldEntry {
    /// When it was first held: the bounded wait of an entry whose sender can't be checked
    /// runs from it.
    pub(crate) since_ms: u64,
    pub(crate) receipt: EntryReceipt,
    /// The acceptance time the page of the receipt showed: a later page shows the same.
    pub(crate) accepted_at_ms: u64,
    /// The sender the feed names for the entry, before any check of it.
    #[serde(with = "serde_b64")]
    pub(crate) sender: [u8; 32],
}

impl HeldEntry {
    pub(super) fn validate(&self) -> Result<(), AppError> {
        if self.accepted_at_ms > self.receipt.read_at_ms {
            return Err(super::corrupt());
        }
        Ok(())
    }
}

/// `retry/<seq>` for an entry on the feed, `sretry/<id>` for one stored locally: an entry
/// whose receive step couldn't finish because the protocol's store or the host failed
/// (`Outcome::Retry`): the reads in a row that ended so, and when the first was. Kept until
/// the entry is processed; it moves from the one key to the other when the entry is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RetryEntry {
    pub(crate) reads: u32,
    pub(crate) since_ms: u64,
}

/// `parked/<id>`: an entry stored locally and passed with the cursor (Dispatch spec 8.2),
/// keyed by a local ID that never changes, whatever provider change follows. Sensitive: it
/// holds the opened message, so its `Debug` shows only its size.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ParkedEntry {
    /// The original verified feed observation; waiting never refreshes it.
    pub(crate) receipt: EntryReceipt,
    /// The `seq` the entry was read at, in [`ParkedEntry::generation`].
    pub(crate) seq: u64,
    /// The generation it was read at.
    pub(crate) generation: u64,
    #[serde(with = "serde_b64")]
    pub(crate) sender: [u8; 32],
    pub(crate) cert: SignedDoc,
    pub(crate) accepted_at_ms: u64,
    /// The signed plaintext's bytes (Dispatch wire 4.5).
    #[serde(with = "serde_b64_vec")]
    pub(crate) plaintext: Vec<u8>,
    pub(crate) reason: ParkReason,
    /// The round of retries in which it was stored ([`ParkedRound`]): only a later round
    /// tries it, whatever its `seq`.
    pub(crate) round: u64,
    /// The host released it ([`super::App::release_parked`]): kept whatever reason it is
    /// stored for again, through a backup and a restore, so each later run is handed over
    /// as released ([`super::ReceivedMessage::released`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) released: bool,
    /// For an entry that waits for a scope key ([`ParkReason::AwaitingKey`]): how many
    /// scope keys the app held when its step last ran. Keys are only ever added while the
    /// app runs, so another count is a changed key set, and only that makes the entry due
    /// again (`feed.rs`, `due_again`); `None` before its step ran so, and for one whose
    /// step ran while a reopening was owed (`records::REOPEN_DUE`): such an entry is due
    /// once its epoch's keys are held and no reopening is owed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) keys_at: Option<u64>,
}

/// `ident/<identity>/doc`: the newest `identity.json` held for an identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedDoc {
    pub(crate) doc: SignedDoc,
    /// The qualifying reads that supplied this exact version (Dispatch spec 4.3).
    pub(crate) reads: SourceReads,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SourceReads {
    pub(crate) homeserver_ms: Option<u64>,
    pub(crate) dispatch_ms: Option<u64>,
}

impl SourceReads {
    /// A read of the Homeserver at `at_ms` alone.
    pub(crate) fn of_homeserver(at_ms: u64) -> Self {
        Self {
            homeserver_ms: Some(at_ms),
            dispatch_ms: None,
        }
    }

    pub(crate) fn latest(self) -> Option<u64> {
        self.homeserver_ms.max(self.dispatch_ms)
    }

    pub(crate) fn is_fresh(self, now: u64) -> bool {
        self.latest()
            .and_then(|at| now.checked_sub(at))
            .is_some_and(|age| age < super::DOC_CACHE_MS)
    }
}

/// `ident/<identity>/floor`: the highest version and generation seen of the own document
/// (Dispatch spec 4.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Floor {
    pub(crate) version: u64,
    pub(crate) generation: u64,
}

/// `join`: where the app is in joining (Dispatch spec 12.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum JoinStep {
    /// The registration batch is signed and kept; it is sent until answered.
    Registering {
        #[serde(with = "serde_b64_vec")]
        body: Vec<u8>,
    },
    /// Registered at its first service. Its feed starts at the registration, so before its
    /// cursor moves it takes the key bundle parts stored for it until then
    /// ([`super::App::ensure_scope_keys`]).
    Registered,
    /// The app follows its feed.
    Done,
}

/// `pending/effect`: a received message's effect, signed and kept before it is sent
/// (Dispatch spec 8.2). Its `Debug` names the entry only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingEffect {
    /// The batch's exact body.
    #[serde(with = "serde_b64_vec")]
    pub(crate) body: Vec<u8>,
    pub(crate) seq: u64,
    #[serde(with = "serde_b64")]
    pub(crate) sender: [u8; 32],
    pub(crate) msg_id: String,
    #[serde(with = "serde_b64")]
    pub(crate) hash: [u8; 32],
    pub(crate) accepted_at_ms: u64,
    pub(crate) kind: String,
    /// The protocol's local writes, committed with the outcome, kept in base64
    /// ([`kept_local`]).
    #[serde(with = "kept_local")]
    pub(crate) local: Vec<LocalWrite>,
    /// The cursor the batch moves to, if it moves it.
    pub(crate) cursor_to: Option<u64>,
    /// The entry lies past a held one: it is kept in `seen` until the cursor passes it.
    pub(crate) past_held: bool,
    /// The generation the entry was read at.
    pub(crate) generation: u64,
    /// The local ID of the entry when it was stored locally before: removing it from
    /// `parked` is part of the outcome.
    pub(crate) stored: Option<u64>,
    /// The deadlines the app computes itself for the claims the batch writes, kept with
    /// their evidence once it is applied (Dispatch wire 6.8), by claim key (base64url).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deadlines: Vec<(String, super::claims::ObligationDeadline)>,
    /// When it was kept, before its first send, app clock.
    pub(crate) kept_ms: u64,
    /// The keys of the processed pairs the step forgets, deleted with the outcome, as its
    /// local writes are ([`super::ReceiveContext::forget_processed`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) forget: Vec<String>,
    /// What storing the entry locally takes, beside the fields above: the entry is stored
    /// when the effect is kept so long that its fate can't be known (Dispatch spec 12.5
    /// "Kept batches"). Required: a kept effect without it doesn't read.
    pub(crate) entry: KeptEntry,
}

/// The part of an entry a kept effect keeps so the entry can be stored locally
/// ([`PendingEffect::entry`]). Sensitive: it holds the opened message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeptEntry {
    pub(crate) receipt: EntryReceipt,
    pub(crate) cert: SignedDoc,
    /// The signed plaintext's bytes (Dispatch wire 4.5).
    #[serde(with = "serde_b64_vec")]
    pub(crate) plaintext: Vec<u8>,
}

impl std::fmt::Debug for ParkedEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ParkedEntry({:?}, {} plaintext bytes)",
            self.reason,
            self.plaintext.len()
        )
    }
}

impl std::fmt::Debug for PendingEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PendingEffect(seq {}, {} body bytes)",
            self.seq,
            self.body.len()
        )
    }
}

/// `pending/record`: the app's record, signed and kept before `app.put` is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingRecord {
    #[serde(with = "serde_b64_vec")]
    pub(crate) body: Vec<u8>,
}

/// `restore`: an app restored from a backup, or that followed a provider loss (Dispatch spec
/// 12.4, 12.6). While it is there the app is in reconcile mode: no new attempts until the
/// protocols' reconciliation ends it, and the record goes with the mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RestoreState {
    /// The highest `n` of the backup's receive keys, which tells them from later ones.
    pub(crate) n_floor: u64,
    /// Whether a read took the app's own directory entry since the restore: until then the
    /// base its next record builds on isn't known (Dispatch spec 4.2).
    pub(crate) key_checked: bool,
    /// Whether the restored app still has to register a key of its own, which it does before
    /// it reads its feed. Until then it takes every registration it doesn't know as its own
    /// (Dispatch spec 3.6, 12.4).
    pub(crate) key_open: bool,
    /// Whether that entry showed the backup's receive key as the current one.
    pub(crate) key_current: bool,
}

/// `rentry`: the app's entry at the Dispatch that didn't verify when it was last read
/// (Dispatch spec 4.2). Written with `rbase` holding
/// [`super::events::RecordBaseCause::EntryUnverified`], and deleted once a read shows an entry
/// that verifies, and only then: an app goes on over such an entry once, whatever later
/// reads, loads or answers without an entry show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UnreadEntry {
    /// The kid of the app's newest receive key when the entry was first met.
    pub(crate) kid: Option<[u8; 8]>,
    /// Whether a second read found it so too and the app went on from the record it holds
    /// ([`super::App::go_on_from_held_record`]).
    pub(crate) went_on: bool,
}

/// `leave`: a leave in progress or done (Dispatch spec 12.3). Each call's mode decides how
/// it goes, so the mode isn't kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeaveState {
    /// When `leave` succeeded, app clock; `None` while it is owed.
    pub(crate) left_at_ms: Option<u64>,
    /// When the app first saw its `identity.json` list it in `removed`.
    pub(crate) removed_seen_ms: Option<u64>,
    /// When it deleted its keys.
    pub(crate) keys_deleted_ms: Option<u64>,
}

/// `service_time`: the highest service time verified, with the key that signed it, and
/// the optional offset from the latest stamped answer (Dispatch spec 10.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceTime {
    #[serde(with = "serde_b64")]
    pub(crate) key: [u8; 32],
    pub(crate) highest_ms: u64,
    /// Service time less device time at the latest stamped answer; absent until one.
    pub(crate) offset_ms: Option<i64>,
}

/// Upper bound in bytes on one encoded `key::SERVICE_TIME` value (worst case is 120-byte
/// inner JSON plus the 12-byte schema-v7 envelope = 132 bytes).
pub(crate) const SERVICE_TIME_VALUE_RESERVE_BYTES: u64 = 160;

/// Byte headroom reserved in chunking transactions so commit-time `key::SERVICE_TIME` staging
/// always fits inside the same atomic `MAX_BATCH_BYTES` batch (Dispatch spec 10.1).
pub(crate) fn service_time_reserve(ns: &str) -> u64 {
    u64::try_from(ns.len())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::try_from(key::SERVICE_TIME.len()).unwrap_or(u64::MAX))
        .saturating_add(SERVICE_TIME_VALUE_RESERVE_BYTES)
}

/// Held while a step or transaction changes the app's memory ahead of the store. Dropped
/// before the step ends well or the transaction commits -- by an error or because the host
/// dropped the call -- it has the next call read the store again (`App::ready_local`).
pub(super) struct ReloadGuard(Option<Arc<AtomicBool>>);

impl ReloadGuard {
    pub(super) fn arm(flag: Arc<AtomicBool>) -> Self {
        Self(Some(flag))
    }

    pub(super) fn disarm(&mut self) {
        self.0 = None;
    }

    pub(super) fn done(mut self) {
        self.disarm();
    }

    pub(super) fn finish<T>(self, result: Result<T, AppError>) -> Result<T, AppError> {
        if result.is_ok() {
            self.done();
        }
        result
    }
}

impl std::fmt::Debug for ReloadGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ReloadGuard")
            .field(&self.0.is_some())
            .finish()
    }
}

impl Drop for ReloadGuard {
    fn drop(&mut self) {
        if let Some(flag) = self.0.take() {
            flag.store(true, Ordering::Release);
        }
    }
}

/// Tracks whether a feed page transaction currently holds uncommitted writes against
/// [`super::session::StoreSession::has_dirty_page_tx`].
struct PageTxTracker {
    dirty_count: Arc<AtomicUsize>,
    marked_dirty: bool,
}

impl PageTxTracker {
    fn new(dirty_count: Arc<AtomicUsize>) -> Self {
        Self {
            dirty_count,
            marked_dirty: false,
        }
    }

    fn mark_dirty(&mut self) {
        if !self.marked_dirty {
            self.dirty_count.fetch_add(1, Ordering::AcqRel);
            self.marked_dirty = true;
        }
    }

    fn clear_dirty(&mut self) {
        if self.marked_dirty {
            self.dirty_count.fetch_sub(1, Ordering::AcqRel);
            self.marked_dirty = false;
        }
    }

    fn counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.dirty_count)
    }
}

impl std::fmt::Debug for PageTxTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageTxTracker")
            .field("marked_dirty", &self.marked_dirty)
            .finish()
    }
}

impl Drop for PageTxTracker {
    fn drop(&mut self) {
        self.clear_dirty();
    }
}

/// A transaction: the writes of one commit, in the app's namespace, and the duty events
/// it keeps, reported once it commits.
#[derive(Debug)]
pub(crate) struct Tx {
    ns: String,
    batch: WriteBatch,
    duties: super::duty_delivery::StagedDuties,
    /// The protocol's local writes in the batch, in order, which a receive step later in
    /// the same read sees before they are committed.
    local: Vec<LocalWrite>,
    /// Latest applied peer reason or deny positions in this transaction. Only a position
    /// ahead of the feed or needed by an unanswered write survives commit (Dispatch spec 8.3).
    pub(super) list_positions: BTreeMap<String, super::FeedPosition>,
    /// This commit can retire per-key observations the local feed cursor has reached.
    pub(super) advanced_list_cursor: bool,
    /// The collection and read scope of each record written with a sub-scope.
    pub(super) sub_scopes: Vec<(String, String)>,
    /// Shared reload flag supplied by `App::tx()` so mutating steps can arm this transaction
    /// without borrowing `App`.
    reload_flag: Option<Arc<AtomicBool>>,
    /// Armed when in-memory state ran ahead of this transaction; disarmed on confirmed commit
    /// and triggers reload if dropped uncommitted.
    reload_guard: Option<ReloadGuard>,
    /// Present on transactions owned by an open feed page (`Read::tx`).
    page_tracker: Option<PageTxTracker>,
}

impl Tx {
    pub(crate) fn new(ns: &str) -> Self {
        Self {
            ns: ns.to_owned(),
            batch: WriteBatch::new(),
            duties: super::duty_delivery::StagedDuties::default(),
            local: Vec::new(),
            list_positions: BTreeMap::new(),
            advanced_list_cursor: false,
            sub_scopes: Vec::new(),
            reload_flag: None,
            reload_guard: None,
            page_tracker: None,
        }
    }

    pub(crate) fn new_with_reload(ns: &str, reload_flag: Arc<AtomicBool>) -> Self {
        let mut tx = Self::new(ns);
        tx.reload_flag = Some(reload_flag);
        tx
    }

    /// Tag this transaction as belonging to an open feed page (`Read::tx`).
    pub(crate) fn attach_page_tracker(&mut self, dirty_count: Arc<AtomicUsize>) {
        let mut tracker = PageTxTracker::new(dirty_count);
        if !self.batch.is_empty() {
            tracker.mark_dirty();
        }
        self.page_tracker = Some(tracker);
    }

    /// Whether this transaction belongs to an open feed page (`Read::tx`).
    pub(crate) fn is_page_tx(&self) -> bool {
        self.page_tracker.is_some()
    }

    /// Clone the page-dirty counter if this is a page transaction (used when replacing `Read::tx`).
    pub(crate) fn page_tracker_counter(&self) -> Option<Arc<AtomicUsize>> {
        self.page_tracker.as_ref().map(PageTxTracker::counter)
    }

    /// Arm this transaction's reload guard so dropping it uncommitted triggers a reload.
    pub(crate) fn arm_reload(&mut self) {
        if self.reload_guard.is_none()
            && let Some(flag) = &self.reload_flag
        {
            self.reload_guard = Some(ReloadGuard::arm(Arc::clone(flag)));
        }
    }

    fn disarm_reload(&mut self) {
        if let Some(mut guard) = self.reload_guard.take() {
            guard.disarm();
        }
    }

    fn mark_page_dirty(&mut self) {
        if let Some(tracker) = &mut self.page_tracker {
            tracker.mark_dirty();
        }
    }

    fn clear_page_dirty(&mut self) {
        if let Some(tracker) = &mut self.page_tracker {
            tracker.clear_dirty();
        }
    }

    /// Whether this transaction stages any write, delete, or prefix delete touching
    /// `key::CURSOR` or the `told/` prefix.
    pub(crate) fn touches_cursor_or_told(&self) -> bool {
        let cursor = key::CURSOR.as_bytes();
        let told = super::order::TOLD_PREFIX.as_bytes();
        self.batch.writes().iter().any(|write| match write {
            Write::Put { key, .. } | Write::Delete { key, .. } => {
                key.as_slice() == cursor || key.starts_with(told)
            }
            Write::DeletePrefix { prefix, .. } => {
                cursor.starts_with(prefix) || prefix.starts_with(told) || told.starts_with(prefix)
            }
        })
    }

    /// An event reported once this transaction commits, and never if it doesn't.
    pub(crate) fn report(&mut self, event: AppEvent) {
        self.duties.report(event);
    }

    /// The next duty ID available in this transaction, after any duties it already staged.
    pub(crate) fn next_duty(&self, base: u64) -> u64 {
        self.duties.next_duty(base)
    }

    /// The updated `DUTY_NEXT` counter if this transaction staged at least one duty.
    pub(crate) fn staged_next_duty(&self) -> Option<u64> {
        self.duties.staged_next_duty()
    }

    /// Allocate the next duty ID, write the kept duty record (and optionally `DUTY_NEXT`),
    /// and stage its counter, recipients, and report for post-commit application.
    pub(crate) fn stage_duty_with(
        &mut self,
        base_next_duty: u64,
        epoch: DutyEpoch,
        write_counter: bool,
        build: impl FnOnce(super::EventId) -> Result<(Vec<String>, super::events::Duty), AppError>,
    ) -> Result<(), AppError> {
        let (n, next, id) = self.duties.reserve(base_next_duty, epoch)?;
        let (to, duty) = build(id)?;
        let kept = super::events::KeptDuty {
            to: to.clone(),
            duty,
        };
        self.put(&key::duty(n), &kept)?;
        if write_counter {
            self.put(key::DUTY_NEXT, &next)?;
        }
        self.duties.record(n, next, epoch, to, kept.duty);
        Ok(())
    }

    /// Reassign staged duty records and `DUTY_NEXT` above `base_next_duty` if an
    /// interleaved commit advanced the counter while this transaction was open. Relies on
    /// `duty/*` puts being staged exclusively via `stage_duty_with` (one put per duty key).
    pub(crate) fn rebind_duties(
        &mut self,
        base_next_duty: u64,
        epoch: DutyEpoch,
    ) -> Result<(), AppError> {
        let Some(rebound) = self.duties.rebind(base_next_duty, epoch)? else {
            return Ok(());
        };
        let duty_next_key = key::DUTY_NEXT.as_bytes();
        let mut rebuilt = WriteBatch::new();
        let mut wrote_counter = false;
        for write in std::mem::take(&mut self.batch).into_writes() {
            match write {
                Write::Put { ns, key, value } => {
                    if let Some((new_key, new_value)) = rebound.replacements.get(&key) {
                        rebuilt.put(&ns, new_key.clone(), new_value.clone())?;
                    } else if key.as_slice() == duty_next_key {
                        rebuilt.put(&ns, key, rebound.next_value.clone())?;
                        wrote_counter = true;
                    } else {
                        rebuilt.put(&ns, key, value)?;
                    }
                }
                Write::Delete { ns, key } => {
                    rebuilt.delete(&ns, key)?;
                }
                Write::DeletePrefix { ns, prefix } => {
                    rebuilt.delete_prefix(&ns, prefix)?;
                }
            }
        }
        if !wrote_counter {
            rebuilt.put(&self.ns, duty_next_key.to_vec(), rebound.next_value)?;
        }
        self.batch = rebuilt;
        Ok(())
    }

    /// Stage one durable duty event and update `DUTY_NEXT` in this transaction.
    pub(crate) fn stage_duty(
        &mut self,
        base_next_duty: u64,
        epoch: DutyEpoch,
        to: Vec<String>,
        duty: super::events::Duty,
    ) -> Result<(), AppError> {
        self.stage_duty_with(base_next_duty, epoch, true, |_| Ok((to, duty)))
    }

    /// The staged duty numbering, recipients, and reports to apply once this transaction
    /// commits.
    pub(crate) fn take_duties(&mut self) -> super::duty_delivery::StagedDuties {
        std::mem::take(&mut self.duties)
    }

    pub(crate) fn put<T: Serialize>(&mut self, key: &str, value: &T) -> Result<(), AppError> {
        let bytes = encode(value)?;
        self.batch.put(&self.ns, key.as_bytes().to_vec(), bytes)?;
        self.mark_page_dirty();
        Ok(())
    }

    /// Store bytes in their existing encoding.
    pub(crate) fn put_raw(&mut self, key: &str, value: Vec<u8>) -> Result<(), AppError> {
        self.batch.put(&self.ns, key.as_bytes().to_vec(), value)?;
        self.mark_page_dirty();
        Ok(())
    }

    /// [`Tx::put_raw`] at a key that needn't be text, for tests of a malformed store.
    #[cfg(test)]
    pub(crate) fn put_raw_bytes(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), AppError> {
        self.batch.put(&self.ns, key, value)?;
        self.mark_page_dirty();
        Ok(())
    }

    pub(crate) fn delete(&mut self, key: &str) -> Result<(), AppError> {
        self.batch.delete(&self.ns, key.as_bytes().to_vec())?;
        self.mark_page_dirty();
        Ok(())
    }

    pub(crate) fn delete_prefix(&mut self, prefix: &str) -> Result<(), AppError> {
        self.batch
            .delete_prefix(&self.ns, prefix.as_bytes().to_vec())?;
        self.mark_page_dirty();
        Ok(())
    }

    /// Delete every key of the namespace but those under one of `kept`, of which none
    /// starts another. A store deletes by prefix only, so this is the complement written as
    /// prefix deletes: for each stem of a kept prefix, the stem itself as a key, and every
    /// prefix one byte longer that neither is kept nor leads to one.
    pub(crate) fn delete_all_but(&mut self, kept: &[&str]) -> Result<(), AppError> {
        let mut stems = std::collections::BTreeSet::new();
        for prefix in kept {
            for len in 0..prefix.len() {
                stems.insert(&prefix.as_bytes()[..len]);
            }
        }
        for stem in stems {
            if !stem.is_empty() {
                self.batch.delete(&self.ns, stem.to_vec())?;
            }
            for byte in 0..=u8::MAX {
                let longer = [stem, &[byte]].concat();
                if !kept
                    .iter()
                    .any(|prefix| prefix.as_bytes().starts_with(&longer))
                {
                    self.batch.delete_prefix(&self.ns, longer)?;
                }
            }
        }
        if !self.batch.is_empty() {
            self.mark_page_dirty();
        }
        Ok(())
    }

    pub(crate) fn delete_prefixes(&mut self, prefixes: &[&str]) -> Result<(), AppError> {
        for prefix in prefixes {
            self.delete_prefix(prefix)?;
        }
        Ok(())
    }

    /// The protocol's local writes, under its prefix.
    pub(crate) fn local(&mut self, writes: &[LocalWrite]) -> Result<(), AppError> {
        for write in writes {
            let prefixed = |k: &[u8]| [PROTOCOL_PREFIX, k].concat();
            match write {
                LocalWrite::Put { key, value } => {
                    self.batch.put(&self.ns, prefixed(key), value.clone())?;
                }
                LocalWrite::Delete { key } => {
                    self.batch.delete(&self.ns, prefixed(key))?;
                }
                LocalWrite::DeletePrefix { prefix } => {
                    self.batch.delete_prefix(&self.ns, prefixed(prefix))?;
                }
            }
            self.local.push(write.clone());
        }
        if !writes.is_empty() {
            self.mark_page_dirty();
        }
        Ok(())
    }

    /// The protocol's local writes in the batch, not yet committed, in order.
    pub(crate) fn pending_local(&self) -> &[LocalWrite] {
        &self.local
    }

    /// Every write in the batch, not yet committed, in order.
    pub(crate) fn pending_writes(&self) -> &[Write] {
        self.batch.writes()
    }

    /// Append a completely staged transition, after rebinding any overlapping child duties
    /// above this transaction's staged counter and checking its full size contribution.
    pub(crate) fn append(&mut self, mut other: Self) -> Result<(), AppError> {
        other.batch.check_namespace(&self.ns)?;
        if let (Some(ours), Some(theirs)) = (self.duties.epoch(), other.duties.epoch())
            && ours != theirs
        {
            return Err(super::corrupt());
        }
        if let (Some(current), Some(epoch)) = (self.duties.staged_next_duty(), other.duties.epoch())
        {
            other.rebind_duties(current, epoch)?;
        }
        let size = self.size().saturating_add(other.size());
        if size > crate::store::MAX_BATCH_BYTES {
            return Err(crate::store::BatchError::BatchTooLarge {
                size,
                cap: crate::store::MAX_BATCH_BYTES,
            }
            .into());
        }
        // Account for every part of a staged transaction before moving any writes.
        let Self {
            ns: _,
            batch,
            duties,
            local,
            list_positions,
            advanced_list_cursor,
            sub_scopes,
            reload_flag,
            mut reload_guard,
            page_tracker: _,
        } = other;
        let had_writes = !batch.is_empty();
        self.duties.check_extend(&duties)?;
        for write in batch.into_writes() {
            match write {
                Write::Put { ns, key, value } => self.batch.put(&ns, key, value)?,
                Write::Delete { ns, key } => self.batch.delete(&ns, key)?,
                Write::DeletePrefix { ns, prefix } => self.batch.delete_prefix(&ns, prefix)?,
            };
        }
        if had_writes {
            self.mark_page_dirty();
        }
        if self.reload_flag.is_none() {
            self.reload_flag = reload_flag;
        }
        if let Some(mut guard) = reload_guard.take() {
            if self.reload_guard.is_some() {
                guard.disarm();
            } else {
                self.reload_guard = Some(guard);
            }
        }
        self.duties.extend(duties)?;
        self.local.extend(local);
        self.list_positions.extend(list_positions);
        self.advanced_list_cursor |= advanced_list_cursor;
        self.sub_scopes.extend(sub_scopes);
        Ok(())
    }

    /// The value the batch leaves at `key`, not yet committed: `Some(Some(value))` when its
    /// last write there puts it, `Some(None)` when it deletes it, `None` when the batch
    /// doesn't touch it (the store's value stands).
    pub(crate) fn pending_get<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<Option<T>>, AppError> {
        let bytes = key.as_bytes();
        let last = self
            .batch
            .writes()
            .iter()
            .rev()
            .find_map(|write| match write {
                Write::Put { key: k, value, .. } if k == bytes => Some(Some(value)),
                Write::Delete { key: k, .. } if k == bytes => Some(None),
                Write::DeletePrefix { prefix, .. } if bytes.starts_with(prefix) => Some(None),
                _ => None,
            });
        match last {
            Some(Some(value)) => Ok(Some(Some(decode(value)?))),
            Some(None) => Ok(Some(None)),
            None => Ok(None),
        }
    }

    /// What the batch leaves at `key`, not yet committed: `Some(true)` when its last write
    /// there puts it, `Some(false)` when it deletes it, `None` when the batch doesn't touch
    /// it (the store's value stands).
    pub(crate) fn pending_state(&self, key: &str) -> Option<bool> {
        let key = key.as_bytes();
        self.batch
            .writes()
            .iter()
            .rev()
            .find_map(|write| match write {
                Write::Put { key: k, .. } if k == key => Some(true),
                Write::Delete { key: k, .. } if k == key => Some(false),
                Write::DeletePrefix { prefix, .. } if key.starts_with(prefix) => Some(false),
                _ => None,
            })
    }

    /// The keys under `prefix` the batch puts and doesn't delete after, not yet committed,
    /// without the prefix.
    pub(crate) fn pending_put_keys(&self, prefix: &str) -> Vec<String> {
        let start = prefix.len();
        let prefix = prefix.as_bytes();
        let mut keys: std::collections::BTreeSet<&[u8]> = std::collections::BTreeSet::new();
        for write in self.batch.writes() {
            match write {
                Write::Put { key, .. } if key.starts_with(prefix) => {
                    keys.insert(key);
                }
                Write::Delete { key, .. } => {
                    keys.remove(key.as_slice());
                }
                Write::DeletePrefix { prefix: p, .. } => keys.retain(|key| !key.starts_with(p)),
                _ => {}
            }
        }
        keys.into_iter()
            .filter_map(|key| std::str::from_utf8(key.get(start..)?).ok())
            .map(str::to_owned)
            .collect()
    }

    /// The bytes the batch counts against the store's batch size so far.
    pub(crate) fn size(&self) -> u64 {
        self.batch.size()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }

    /// Whether this transaction carries either durable writes or staged reports to deliver on
    /// commit. Prefer [`Self::is_empty`] when checking durable write batch contents alone.
    pub(crate) fn has_effects(&self) -> bool {
        !self.batch.is_empty() || self.duties.has_reports()
    }

    /// Whether this transaction carries no staged reports.
    pub(crate) fn reports_is_empty(&self) -> bool {
        !self.duties.has_reports()
    }

    /// Commit, checked against the namespace first.
    pub(crate) async fn commit(mut self, store: &StoreHandle) -> Result<(), AppError> {
        self.batch.check_namespace(&self.ns)?;
        if self.batch.is_empty() {
            self.disarm_reload();
            self.clear_page_dirty();
            return Ok(());
        }
        let batch = std::mem::replace(&mut self.batch, WriteBatch::new());
        store.commit(batch).await?;
        self.disarm_reload();
        self.clear_page_dirty();
        Ok(())
    }
}

/// Reads of the app's namespace.
#[derive(Clone, Debug)]
pub(crate) struct Reader {
    ns: String,
    store: StoreHandle,
}

/// The most entries one scan returns; scans page through larger sets.
pub(crate) const SCAN_PAGE: u32 = 512;

impl Reader {
    pub(crate) fn new(ns: impl Into<String>, store: StoreHandle) -> Self {
        Self {
            ns: ns.into(),
            store,
        }
    }

    pub(crate) fn ns(&self) -> &str {
        &self.ns
    }

    pub(crate) fn read_only(&self) -> ReadOnly<'_> {
        self.store.read_only()
    }

    pub(crate) fn owned_read_only(&self) -> crate::store::OwnedReadOnly {
        self.store.owned_read_only()
    }

    pub(crate) async fn scan_raw_page(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<crate::store::KeyValue>, AppError> {
        Ok(self.store.scan(&self.ns, prefix, after, limit).await?)
    }

    pub(crate) async fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, AppError> {
        match self.store.get(&self.ns, key.as_bytes()).await? {
            None => Ok(None),
            Some(bytes) => decode(&bytes).map(Some),
        }
    }

    /// What `tx` leaves at `key` once it commits: its own write there, else the store's value.
    pub(in crate::app) async fn get_in_tx<T: DeserializeOwned>(
        &self,
        key: &str,
        tx: &Tx,
    ) -> Result<Option<T>, AppError> {
        match tx.pending_get::<T>(key)? {
            Some(pending) => Ok(pending),
            None => self.get(key).await,
        }
    }

    pub(crate) async fn get_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self.store.get(&self.ns, key).await?)
    }

    pub(crate) async fn exists(&self, key: &str) -> Result<bool, AppError> {
        Ok(self.store.get(&self.ns, key.as_bytes()).await?.is_some())
    }

    /// Each entry under `prefix`, the rest of each key as the store holds it, text or not,
    /// handed to `each` one scan page at a time, so no more than a page is held here.
    pub(crate) async fn scan_bytes_each(
        &self,
        prefix: &str,
        mut each: impl FnMut(Vec<u8>, Vec<u8>),
    ) -> Result<(), AppError> {
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = self
                .store
                .scan(&self.ns, prefix.as_bytes(), after.as_deref(), SCAN_PAGE)
                .await?;
            let full = page.len() >= usize::try_from(SCAN_PAGE).unwrap_or(usize::MAX);
            for (key, value) in page {
                let rest = key.get(prefix.len()..).unwrap_or_default().to_vec();
                after = Some(key);
                each(rest, value);
            }
            if !full {
                return Ok(());
            }
        }
    }

    /// Whether every record of the namespace reads as one of this schema version, whatever it
    /// holds. The other values ([`RAW_PREFIXES`]) are read, and only the store judges them.
    pub(crate) async fn reads_whole(&self) -> Result<bool, AppError> {
        let mut whole = true;
        self.scan_bytes_each("", |key, value| {
            whole &= RAW_PREFIXES.iter().any(|raw| key.starts_with(raw))
                || decode::<serde::de::IgnoredAny>(&value).is_ok();
        })
        .await?;
        Ok(whole)
    }

    /// Every entry under `prefix`, the key's rest after the prefix, as text.
    pub(crate) async fn scan_raw(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, AppError> {
        self.scan_raw_after(prefix, None, None).await
    }

    /// As [`Reader::scan_raw`], for suffixes after `after` through `last`, inclusive.
    async fn scan_raw_after(
        &self,
        prefix: &str,
        after: Option<&str>,
        last: Option<&str>,
    ) -> Result<Vec<(String, Vec<u8>)>, AppError> {
        let mut out = Vec::new();
        let mut after = after.map(|after| format!("{prefix}{after}").into_bytes());
        loop {
            let page = self
                .store
                .scan(&self.ns, prefix.as_bytes(), after.as_deref(), SCAN_PAGE)
                .await?;
            let full = page.len() >= usize::try_from(SCAN_PAGE).unwrap_or(usize::MAX);
            for (key, value) in page {
                let rest = key
                    .get(prefix.len()..)
                    .ok_or(AppError::Store(StoreError::Corrupt))?;
                if last.is_some_and(|last| rest > last.as_bytes()) {
                    return Ok(out);
                }
                let rest =
                    std::str::from_utf8(rest).map_err(|_| AppError::Store(StoreError::Corrupt))?;
                out.push((rest.to_owned(), value));
                if last == Some(rest) {
                    return Ok(out);
                }
                after = Some(key);
            }
            if !full {
                return Ok(out);
            }
        }
    }

    /// Every record under `prefix`, decoded, by the key's rest.
    pub(crate) async fn scan<T: DeserializeOwned>(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, T)>, AppError> {
        self.scan_after(prefix, None, None).await
    }

    /// As [`Reader::scan`], for suffixes after `after` through `last`, inclusive.
    pub(crate) async fn scan_after<T: DeserializeOwned>(
        &self,
        prefix: &str,
        after: Option<&str>,
        last: Option<&str>,
    ) -> Result<Vec<(String, T)>, AppError> {
        self.scan_raw_after(prefix, after, last)
            .await?
            .into_iter()
            .map(|(rest, bytes)| Ok((rest, decode(&bytes)?)))
            .collect()
    }

    /// The entries of the time index `prefix` up to `cutoff`, oldest first: the time and the name
    /// of each key, `<prefix><time>/<name>`, whose time is a [`key::num`] and so sorts as one.
    /// While the oldest entry is a later one, it is the only one read.
    pub(crate) async fn scan_until(
        &self,
        prefix: &str,
        cutoff: u64,
    ) -> Result<Vec<(u64, String)>, AppError> {
        // No time is later than the last one there is.
        let later = cutoff.checked_add(1).map(key::num);
        let end = later
            .as_ref()
            .map(|later| format!("{prefix}{later}").into_bytes());
        let oldest = self
            .store
            .scan(&self.ns, prefix.as_bytes(), None, 1)
            .await?;
        let is_later = |key: &Vec<u8>| end.as_ref().is_some_and(|end| key > end);
        if oldest.first().is_none_or(|(key, _)| is_later(key)) {
            return Ok(Vec::new());
        }
        let entries = self
            .scan_after::<()>(prefix, None, later.as_deref())
            .await?;
        Ok(entries
            .into_iter()
            .filter_map(|(rest, ())| {
                let (at, name) = rest.split_once('/')?;
                Some((parse_num(at).ok()?, name.to_owned()))
            })
            .collect())
    }

    /// Every record under `prefix` keyed by a zero-padded number.
    pub(crate) async fn scan_numbered<T: DeserializeOwned>(
        &self,
        prefix: &str,
    ) -> Result<BTreeMap<u64, T>, AppError> {
        self.scan::<T>(prefix)
            .await?
            .into_iter()
            .map(|(rest, value)| Ok((parse_num(&rest)?, value)))
            .collect()
    }

    /// The numbers of the keys under `prefix`.
    pub(crate) async fn scan_numbers(&self, prefix: &str) -> Result<BTreeSet<u64>, AppError> {
        self.scan_raw(prefix)
            .await?
            .into_iter()
            .map(|(rest, _)| parse_num(&rest))
            .collect()
    }
}

pub(crate) fn parse_num(text: &str) -> Result<u64, AppError> {
    if text.len() != 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::Store(StoreError::Corrupt));
    }
    text.parse::<u64>()
        .map_err(|_| AppError::Store(StoreError::Corrupt))
}

/// The kept form of local writes in a kept effect or batch: each key and value in
/// base64url (`{"Put":{"key":"...","value":"..."}}`), so a write keeps in at most 4/3 of its
/// bytes whatever they are (`MAX_STEP_LOCAL_BYTES`).
pub(crate) mod kept_local {
    use pubky_dispatch_core::enc::{b64, serde_b64_vec};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::LocalWrite;

    fn bytes<S: Serializer>(bytes: &&[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(bytes))
    }

    #[derive(Serialize)]
    enum Out<'a> {
        Put {
            #[serde(serialize_with = "bytes")]
            key: &'a [u8],
            #[serde(serialize_with = "bytes")]
            value: &'a [u8],
        },
        Delete {
            #[serde(serialize_with = "bytes")]
            key: &'a [u8],
        },
        DeletePrefix {
            #[serde(serialize_with = "bytes")]
            prefix: &'a [u8],
        },
    }

    #[derive(Deserialize)]
    enum Kept {
        Put {
            #[serde(with = "serde_b64_vec")]
            key: Vec<u8>,
            #[serde(with = "serde_b64_vec")]
            value: Vec<u8>,
        },
        Delete {
            #[serde(with = "serde_b64_vec")]
            key: Vec<u8>,
        },
        DeletePrefix {
            #[serde(with = "serde_b64_vec")]
            prefix: Vec<u8>,
        },
    }

    pub(crate) fn serialize<S: Serializer>(writes: &[LocalWrite], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(writes.iter().map(|write| match write {
            LocalWrite::Put { key, value } => Out::Put { key, value },
            LocalWrite::Delete { key } => Out::Delete { key },
            LocalWrite::DeletePrefix { prefix } => Out::DeletePrefix { prefix },
        }))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<LocalWrite>, D::Error> {
        Ok(Vec::<Kept>::deserialize(d)?
            .into_iter()
            .map(|write| match write {
                Kept::Put { key, value } => LocalWrite::Put { key, value },
                Kept::Delete { key } => LocalWrite::Delete { key },
                Kept::DeletePrefix { prefix } => LocalWrite::DeletePrefix { prefix },
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    /// A read's sources, stored under the current format's names.
    #[test]
    fn test_state_source_reads_store_the_current_names() {
        let reads = super::SourceReads {
            homeserver_ms: Some(1),
            dispatch_ms: Some(2),
        };
        assert_eq!(
            serde_json::to_string(&reads).unwrap(),
            r#"{"homeserver_ms":1,"dispatch_ms":2}"#
        );
    }

    fn receipt() -> super::EntryReceipt {
        super::EntryReceipt {
            entry_id: [1; 16],
            invite_code_hash: Some([255; 32]),
            service_key: [2; 32],
            read_at_ms: 3,
        }
    }

    #[test]
    fn test_state_append_carries_reported_events_and_reload_guard() {
        let reload = Arc::new(AtomicBool::new(false));
        let mut tx = Tx::new("app");
        tx.put("prior", &1_u64).unwrap();
        tx.report(AppEvent::ClaimChanged { claim_key: [1; 32] });

        let mut child = Tx::new_with_reload("app", Arc::clone(&reload));
        child.put("next", &2_u64).unwrap();
        child.arm_reload();
        child.report(AppEvent::ClaimChanged { claim_key: [2; 32] });
        child.advanced_list_cursor = true;

        tx.append(child).unwrap();
        assert!(tx.advanced_list_cursor);
        assert!(!reload.load(Ordering::Acquire));

        let duties = tx.take_duties();
        let mut next_duty = 0;
        let mut delivery = super::super::duty_delivery::EventDelivery::default();
        let epoch = DutyEpoch {
            epoch: [1; crate::app::events::EPOCH_LEN],
        };
        duties.apply(&mut next_duty, epoch, &mut delivery);
        assert_eq!(
            delivery.pending(),
            &[
                AppEvent::ClaimChanged { claim_key: [1; 32] },
                AppEvent::ClaimChanged { claim_key: [2; 32] },
            ]
        );
        drop(tx);
        assert!(reload.load(Ordering::Acquire));
    }

    /// What a commit notes of the records it writes goes along.
    #[test]
    fn test_state_appended_writes_keep_their_sub_scopes() {
        let written = ("sample.items".to_owned(), "sample-a:shop".to_owned());
        let mut writes = Tx::new("");
        writes.sub_scopes.push(written.clone());
        let mut tx = Tx::new("");
        tx.append(writes).unwrap();
        assert_eq!(tx.sub_scopes, [written]);
    }

    use super::*;
    use crate::store::{MemoryStore, StateStore};
    use std::sync::Arc;

    use crate::app::{LOCAL_WRITE_OVERHEAD_BYTES, MAX_STEP_LOCAL_BYTES};
    use crate::store::MAX_VALUE_BYTES;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Kept {
        #[serde(with = "kept_local")]
        local: Vec<LocalWrite>,
    }

    fn writes() -> Vec<LocalWrite> {
        vec![
            LocalWrite::Put {
                key: b"k".to_vec(),
                value: vec![0, 255, 7],
            },
            LocalWrite::Delete { key: b"d".to_vec() },
            LocalWrite::DeletePrefix {
                prefix: b"p/".to_vec(),
            },
        ]
    }

    #[test]
    fn test_kept_local_writes_are_base64_and_read_back() {
        let kept = Kept { local: writes() };
        let json = serde_json::to_value(&kept).unwrap();
        assert_eq!(json["local"][0]["Put"]["value"], b64(&[0, 255, 7]));
        assert_eq!(serde_json::from_value::<Kept>(json).unwrap(), kept);
    }

    /// A kept effect at the largest it can be: a `POST /ops` body at its 4 MiB cap, the
    /// largest plaintext and certificate, and `local` writes at the bound.
    fn largest_effect(local: Vec<LocalWrite>) -> PendingEffect {
        PendingEffect {
            body: vec![0xff; 4 << 20],
            seq: u64::MAX,
            sender: [0xff; 32],
            msg_id: "f".repeat(36),
            hash: [0xff; 32],
            accepted_at_ms: u64::MAX,
            kind: "k".repeat(65),
            local,
            cursor_to: Some(u64::MAX),
            past_held: true,
            generation: u64::MAX,
            stored: Some(u64::MAX),
            deadlines: (0..7)
                .map(|n| {
                    (
                        b64(&[n; 32]),
                        super::super::claims::ObligationDeadline::At(u64::MAX),
                    )
                })
                .collect(),
            kept_ms: u64::MAX,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: receipt(),
                cert: SignedDoc {
                    body: "A".repeat(33 * 1024),
                    sig: "A".repeat(86),
                },
                plaintext: vec![0xff; 64 * 1024],
            },
        }
    }

    #[test]
    fn test_kept_effect_at_the_bound_fits_one_value() {
        // One write at the bound, and the most writes the bound lets through.
        let one = vec![LocalWrite::Put {
            key: vec![0xff],
            value: vec![0xff; MAX_STEP_LOCAL_BYTES - 1 - LOCAL_WRITE_OVERHEAD_BYTES],
        }];
        let many: Vec<LocalWrite> = (0..MAX_STEP_LOCAL_BYTES / (1 + LOCAL_WRITE_OVERHEAD_BYTES))
            .map(|n| LocalWrite::Put {
                key: vec![u8::try_from(n % 256).unwrap()],
                value: Vec::new(),
            })
            .collect();
        for local in [one, many] {
            assert!(crate::app::local_writes_bytes(&local) <= MAX_STEP_LOCAL_BYTES);
            let size = encode(&largest_effect(local)).unwrap().len();
            assert!(
                u64::try_from(size).unwrap() < MAX_VALUE_BYTES,
                "{size} bytes kept"
            );
            // The arithmetic of `MAX_STEP_LOCAL_BYTES`: under 10.9 MiB.
            assert!(size < 109 * 1024 * 1024 / 10, "{size}");
        }
    }

    /// Reads of retries over `due` while each read stores more entries than the bound,
    /// at `seq`s `stored_at` gives; returns how many times each of the first was tried.
    fn rounds_over(first: &[u64], stored_at: impl Fn(u64) -> u64) -> BTreeMap<u64, usize> {
        let cap = 4;
        let mut due: Vec<(u64, u64)> = first.iter().map(|seq| (*seq, 0)).collect();
        let mut round = ParkedRound::default();
        let mut tries: BTreeMap<u64, usize> = BTreeMap::new();
        let mut last_try: BTreeMap<u64, usize> = BTreeMap::new();
        let mut stored = 0u64;
        for read in 1..=60usize {
            due.sort_unstable();
            let (seqs, after) = round.turn(&due, cap);
            assert!(seqs.len() <= cap);
            let mut unique = seqs.clone();
            unique.dedup();
            assert_eq!(unique.len(), seqs.len(), "no entry twice in a read");
            round = after;
            for seq in seqs {
                last_try.insert(seq, read);
                *tries.entry(seq).or_insert(0) += 1;
            }
            // None of the first waits longer than two rounds of the entries there are.
            let rounds = 2 * due.len().div_ceil(cap) + 1;
            for seq in first {
                let at = last_try.get(seq).copied().unwrap_or(0);
                assert!(read - at <= rounds, "{seq}: last tried {at}, now {read}");
            }
            // Each read stores more entries than the bound, in the round now under way.
            for _ in 0..cap + 2 {
                due.push((stored_at(stored), round.number));
                stored += 1;
            }
        }
        tries
    }

    #[test]
    fn test_parked_round_reaches_every_entry_however_many_come_later() {
        // Later entries above every earlier one.
        let tries = rounds_over(&[1, 2, 3, 4, 5, 6], |n| 100 + n);
        for seq in 1..=6u64 {
            assert!(
                tries.get(&seq).copied().unwrap_or(0) >= 3,
                "{seq}: {tries:?}"
            );
        }
    }

    #[test]
    fn test_parked_round_reaches_every_entry_whatever_their_ids() {
        // Entries stored before others whose IDs sort before them, as IDs of any order may.
        let first: Vec<u64> = (0..6).map(|i| u64::MAX - i).collect();
        let tries = rounds_over(&first, |n| 10 + n);
        for seq in &first {
            assert!(
                tries.get(seq).copied().unwrap_or(0) >= 3,
                "{seq}: {tries:?}"
            );
        }
    }

    #[test]
    fn test_record_round_trips_with_its_schema_version() {
        let cursor = Cursor {
            generation: 1,
            seq: 7,
            at_service: 5,
            deferred_since_ms: Some(9),
            time_ms: 11,
            sent: 6,
        };
        let bytes = encode(&cursor).unwrap();
        assert!(bytes.starts_with(b"{\"v\":7,\"d\":"));
        assert_eq!(decode::<Cursor>(&bytes).unwrap(), cursor);
    }

    #[test]
    fn test_record_of_another_schema_is_corrupt() {
        for bytes in [
            &br#"{"v":6,"d":{"version":1,"generation":1}}"#[..],
            &br#"{"v":7,"d":{"generation":1}}"#[..],
        ] {
            assert_eq!(
                decode::<Floor>(bytes).unwrap_err(),
                AppError::Store(StoreError::Corrupt)
            );
        }
        assert_eq!(
            decode::<Floor>(b"not json").unwrap_err(),
            AppError::Store(StoreError::Corrupt)
        );
    }

    #[test]
    fn test_parked_entry_debug_hides_the_message() {
        let parked = ParkedEntry {
            receipt: receipt(),
            seq: 1,
            generation: 1,
            sender: [1; 32],
            cert: SignedDoc::from_parts(b"{}", &[0; 64]),
            accepted_at_ms: 1,
            plaintext: b"secret message".to_vec(),
            reason: ParkReason::Quota,
            round: 0,
            released: false,
            keys_at: None,
        };
        let text = format!("{parked:?}");
        assert!(!text.contains("secret"), "{text}");
        assert!(text.contains("14 plaintext bytes"));
    }

    #[test]
    fn test_numbered_keys_sort_numerically() {
        assert!(key::receive_key(9) < key::receive_key(10));
        assert_eq!(parse_num(&key::num(42)).unwrap(), 42);
        assert!(parse_num("42").is_err());
        assert!(parse_num("0000000000000000004x").is_err());
    }

    #[tokio::test]
    async fn test_tx_writes_only_its_namespace_and_scans_page() {
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&store));
        let mut tx = Tx::new("client/a");
        for seq in 0..600u64 {
            tx.put(
                &key::held(seq),
                &HeldEntry {
                    receipt: receipt(),
                    since_ms: seq,
                    accepted_at_ms: seq,
                    sender: [7; 32],
                },
            )
            .unwrap();
        }
        tx.local(&[LocalWrite::Put {
            key: b"x".to_vec(),
            value: b"1".to_vec(),
        }])
        .unwrap();
        tx.commit(&handle).await.unwrap();
        let reader = Reader::new("client/a", handle.clone());
        let held: BTreeMap<u64, HeldEntry> = reader.scan_numbered("held/").await.unwrap();
        assert_eq!(held.len(), 600);
        assert_eq!(
            held.get(&599),
            Some(&HeldEntry {
                receipt: receipt(),
                since_ms: 599,
                accepted_at_ms: 599,
                sender: [7; 32],
            })
        );
        assert_eq!(reader.get_raw(b"p/x").await.unwrap(), Some(b"1".to_vec()));
        // Another namespace never reads the app's records.
        assert!(store.scan("client/b", b"", None, 10).unwrap().is_empty());
    }

    /// A time index is read up to its cutoff and no further, and to its end at the last number
    /// there is.
    #[tokio::test]
    async fn test_scan_until_reads_through_its_cutoff() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let times = [4, 5, 6, u64::MAX - 1, u64::MAX];
        let mut tx = Tx::new("client/a");
        for at in times {
            tx.put(&format!("time/{}/a", key::num(at)), &()).unwrap();
        }
        tx.commit(&store).await.unwrap();
        let reader = Reader::new("client/a", store);
        for (cutoff, through) in [(3, 0), (4, 1), (5, 2), (u64::MAX - 1, 4), (u64::MAX, 5)] {
            let read = reader.scan_until("time/", cutoff).await.unwrap();
            let expected: Vec<_> = times
                .iter()
                .take(through)
                .map(|at| (*at, "a".to_owned()))
                .collect();
            assert_eq!(read, expected, "{cutoff}");
        }
    }

    /// Every key goes but those under a kept prefix: a kept prefix's stems, their other
    /// branches, keys that aren't text and the kept prefixes without their end included.
    #[test]
    fn test_delete_all_but_keeps_only_the_kept_prefixes() {
        let store = MemoryStore::new();
        let ns = "client/a";
        let kept: [&[u8]; 5] = [b"out/a", b"out/", b"outgone/a", b"sent/a", b"sentt/1/a"];
        let gone: [&[u8]; 16] = [
            b"o",
            b"ou",
            b"out",
            b"outg",
            b"outgone",
            b"outheld/a",
            b"outrheld/a",
            b"outhold/a",
            b"s",
            b"sent",
            b"sentt",
            b"sentx/a",
            b"meta",
            b"p/\xff\x00",
            b"\xff",
            b"\x00",
        ];
        let mut batch = WriteBatch::new();
        for key in kept.iter().chain(gone.iter()) {
            batch.put(ns, key.to_vec(), vec![1]).unwrap();
        }
        batch.put("client/b", b"meta".to_vec(), vec![1]).unwrap();
        store.commit(batch).unwrap();
        let mut tx = Tx::new(ns);
        tx.delete_all_but(&["out/", "outgone/", "sent/", "sentt/"])
            .unwrap();
        store.commit(tx.batch).unwrap();
        let left: Vec<Vec<u8>> = store
            .scan(ns, b"", None, 100)
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        let mut expected: Vec<Vec<u8>> = kept.iter().map(|key| key.to_vec()).collect();
        expected.sort();
        assert_eq!(left, expected);
        assert_eq!(store.scan("client/b", b"", None, 10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_tx_reload_guard_and_page_tracker_lifecycle() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reload = Arc::new(AtomicBool::new(false));
        let dirty = Arc::new(AtomicUsize::new(0));

        // Uncommitted drop of an armed page tx sets reload and clears dirty count.
        {
            let mut tx = Tx::new_with_reload("client/a", Arc::clone(&reload));
            tx.attach_page_tracker(Arc::clone(&dirty));
            assert_eq!(dirty.load(Ordering::Acquire), 0);
            tx.put("k", &1u64).unwrap();
            assert_eq!(dirty.load(Ordering::Acquire), 1);
            tx.arm_reload();
        }
        assert!(reload.swap(false, Ordering::AcqRel));
        assert_eq!(dirty.load(Ordering::Acquire), 0);

        // Empty commit disarms reload guard without touching the store.
        let mut empty = Tx::new_with_reload("client/a", Arc::clone(&reload));
        empty.arm_reload();
        empty.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));

        // Appending an armed child transfers the guard to parent and disarms child.
        let mut parent = Tx::new_with_reload("client/a", Arc::clone(&reload));
        parent.attach_page_tracker(Arc::clone(&dirty));
        let mut child = Tx::new_with_reload("client/a", Arc::clone(&reload));
        child.put("k2", &2u64).unwrap();
        child.arm_reload();
        parent.append(child).unwrap();
        assert!(!reload.load(Ordering::Acquire));
        assert_eq!(dirty.load(Ordering::Acquire), 1);
        parent.commit(&store).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));
        assert_eq!(dirty.load(Ordering::Acquire), 0);

        // CURSOR / told/ detection covers put, delete, and overlapping prefix deletes.
        let mut cursor_tx = Tx::new("client/a");
        assert!(!cursor_tx.touches_cursor_or_told());
        cursor_tx.put(key::CURSOR, &1u64).unwrap();
        assert!(cursor_tx.touches_cursor_or_told());

        let mut told_tx = Tx::new("client/a");
        told_tx.put("told/sample", &1u64).unwrap();
        assert!(told_tx.touches_cursor_or_told());

        let mut prefix_tx = Tx::new("client/a");
        prefix_tx.delete_prefix("told/").unwrap();
        assert!(prefix_tx.touches_cursor_or_told());
    }
}
