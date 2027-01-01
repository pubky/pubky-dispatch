//! `identity.json` (Dispatch wire 3.3, Dispatch spec 4.3): the Dispatch pointer and service keys,
//! the current, removed and renewed apps, the data epoch, the admission policy, the record
//! age limit and the signing install, with the version and generation rules, the standing of
//! a certificate and equivocation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{CLOCK_TOLERANCE_MS, Inbox, check_tag, decode, encode, fmt, open_value};
use crate::enc::{hash, serde_b64};
use crate::error::{Error, Result, invalid};
use crate::json::{MAX_INT, Names};
use crate::keys::IdentityKey;
use crate::labels;
use crate::sig::SignedDoc;

/// The `kind` of `identity.json`.
pub const IDENTITY_KIND: &str = "pubky-dispatch.identity";

/// The most entries of `service_keys` (Dispatch wire 3.3).
pub const MAX_SERVICE_KEYS: usize = 256;

/// The record age limit when `identity.json` sets none: 90 days, in seconds (Dispatch wire 3.3).
pub const DEFAULT_RECORD_MAX_AGE_S: u64 = 90 * 86_400;

/// The admission mode a reader applies (Dispatch wire 3.3). An unknown mode in
/// `identity.json` reads as `peer_list` and stays in the signed bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub enum Admission {
    /// Peers with a kept or reply reason are admitted (Dispatch spec 7).
    #[default]
    #[serde(rename = "peer_list")]
    PeerList,
}

impl<'de> Deserialize<'de> for Admission {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // Every mode uses the peer list at this reader (Dispatch spec 7).
        String::deserialize(deserializer)?;
        Ok(Self::PeerList)
    }
}

/// The connect request settings of the policy (Dispatch wire 3.3): every member required and
/// none `null`, so a reader refuses an object without one. A signer writes the defaults when
/// the user sets none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectRequests {
    /// Whether strangers may ask to be invited; `false` by default.
    pub enabled: bool,
    /// The most pending connect requests; 50 by default. Any `int`: the service caps it at
    /// its `max_connect_pending` (Dispatch wire 9.2).
    pub max_pending: u64,
    /// Whether a connect request pushes; `false` by default.
    pub push: bool,
}

fn default_max_pending() -> u64 {
    50
}

impl Default for ConnectRequests {
    fn default() -> Self {
        Self {
            enabled: false,
            max_pending: default_max_pending(),
            push: false,
        }
    }
}

/// The admission settings of `identity.json` and an enrollment (Dispatch wire 3.3, 3.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IdentityPolicy {
    /// The admission mode.
    pub admission: Admission,
    /// The connect request settings.
    pub connect_requests: ConnectRequests,
}

/// A current app: its App ID and the hash of its certificate (Dispatch wire 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListedApp {
    /// The App ID.
    #[serde(with = "fmt::app_id")]
    pub app_id: [u8; 16],
    /// The document hash of its certificate.
    #[serde(with = "serde_b64")]
    pub cert: [u8; 32],
}

/// A removed app (Dispatch wire 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RemovedApp {
    /// The App ID.
    #[serde(with = "fmt::app_id")]
    pub app_id: [u8; 16],
    /// From when its messages are distrusted, a time on its service.
    #[serde(with = "fmt::time_ms")]
    pub distrust_from: u64,
}

impl RemovedApp {
    /// The cutoffs for one of this app's certificates (Dispatch wire 3.3, 3.8).
    pub(crate) fn standing(&self, cert: &[u8; 32], renewed: &[RenewedCert]) -> Standing {
        Standing::Removed {
            distrust_from: self.distrust_from,
            until: RenewedCert::closed_until(renewed, &self.app_id, cert),
        }
    }
}

/// An earlier certificate of a listed app, or a closed renewal kept after removal
/// (Dispatch wire 3.3, 3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RenewedCert {
    /// The App ID.
    #[serde(with = "fmt::app_id")]
    pub app_id: [u8; 16],
    /// The document hash of the earlier certificate.
    #[serde(with = "serde_b64")]
    pub cert: [u8; 32],
    /// The exclusive cutoff for dated writes and for messages after applying the clock
    /// tolerance (Dispatch wire 6.2, 5.1). Written as `null` while open.
    #[serde(with = "fmt::opt_time_ms")]
    pub until: Option<u64>,
}

impl RenewedCert {
    /// The earliest closed cutoff for this App ID and certificate (Dispatch wire 3.3).
    pub(crate) fn closed_until(
        entries: &[Self],
        app_id: &[u8; 16],
        cert: &[u8; 32],
    ) -> Option<u64> {
        entries
            .iter()
            .filter(|r| &r.app_id == app_id && &r.cert == cert)
            .filter_map(|r| r.until)
            .min()
    }
}

/// The service key of an earlier generation (Dispatch wire 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServiceKeyEntry {
    /// The generation.
    pub generation: u64,
    /// Its service key.
    #[serde(with = "serde_b64")]
    pub key: [u8; 32],
}

/// The members of `identity.json` (Dispatch wire 3.3), as the signer writes them: `renewed`
/// last, after `recovery_from` and `record_max_age`, and the optional lists left out when
/// empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityBody {
    /// The identity, which signs the document.
    #[serde(with = "fmt::pubky")]
    pub identity: [u8; 32],
    /// The version: at least 1, higher on every update.
    pub version: u64,
    /// The generation: at least 1, higher on each provider change.
    pub generation: u64,
    /// The signer ID of the install that signs for the identity.
    #[serde(with = "serde_b64")]
    pub signer: [u8; 16],
    /// The Dispatch and the account's service key there.
    pub inbox: Inbox,
    /// The admission settings.
    pub policy: IdentityPolicy,
    /// The current apps.
    pub apps: Vec<ListedApp>,
    /// The removed apps.
    pub removed: Vec<RemovedApp>,
    /// The current data epoch: at least 1, only increasing.
    pub data_epoch: u64,
    /// The generation lost in the most recent provider loss, if any. Always written.
    #[serde(deserialize_with = "fmt::nullable")]
    pub recovery_from: Option<u64>,
    /// The record age limit in seconds; `None` stands for 90 days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_max_age: Option<u64>,
    /// The service keys of earlier generations, ascending; a present `[]` is none.
    #[serde(
        default,
        deserialize_with = "fmt::null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub service_keys: Vec<ServiceKeyEntry>,
    /// Earlier certificates of listed apps and closed renewals kept for removed apps.
    #[serde(
        default,
        deserialize_with = "fmt::null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub renewed: Vec<RenewedCert>,
}

impl IdentityBody {
    /// A new identity's first document: version, generation and data epoch 1, no apps.
    pub fn first(
        identity: [u8; 32],
        signer: [u8; 16],
        inbox: Inbox,
        policy: IdentityPolicy,
    ) -> Self {
        Self {
            identity,
            version: 1,
            generation: 1,
            signer,
            inbox,
            policy,
            apps: Vec::new(),
            removed: Vec::new(),
            data_epoch: 1,
            recovery_from: None,
            record_max_age: None,
            service_keys: Vec::new(),
            renewed: Vec::new(),
        }
    }

    /// Check the rules every reader applies (Dispatch wire 3.3), for the identity it expects.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] naming the first rule that fails: the identity, a counter
    /// below 1, the inbox origin, the "Lists" rule, `record_max_age`, the connect request
    /// settings or `service_keys`.
    pub fn check(&self, identity: &[u8; 32]) -> Result<()> {
        if &self.identity != identity {
            return invalid("Dispatch wire 3.3: identity isn't the expected identity");
        }
        if self.version == 0 || self.generation == 0 || self.data_epoch == 0 {
            return invalid("Dispatch wire 3.3: version, generation and data_epoch start at 1");
        }
        self.inbox.check()?;
        // `removed` only grows, so it is looked up rather than searched for each entry: all of
        // it, past an App ID listed twice, which is named only after the rules of `apps`.
        let removed: BTreeSet<_> = self.removed.iter().map(|r| r.app_id).collect();
        let mut listed = BTreeSet::new();
        for app in &self.apps {
            if !listed.insert(app.app_id) {
                return invalid("Dispatch wire 3.3: an App ID twice in apps");
            }
            if removed.contains(&app.app_id) {
                return invalid("Dispatch wire 3.3: an App ID in both apps and removed");
            }
        }
        if removed.len() != self.removed.len() {
            return invalid("Dispatch wire 3.3: an App ID twice in removed");
        }
        if self.record_max_age == Some(0) {
            return invalid("Dispatch wire 3.3: record_max_age is at least 1");
        }
        // The two values a user sets: one above the JSON integers would be signed, and then
        // refused by every reader (Dispatch wire 1.1).
        if self.record_max_age.is_some_and(|age| age > MAX_INT) {
            return invalid("Dispatch wire 1.1: record_max_age is above 2^53 - 1");
        }
        if self.policy.connect_requests.max_pending > MAX_INT {
            return invalid("Dispatch wire 1.1: connect_requests.max_pending is above 2^53 - 1");
        }
        if self.service_keys.len() > MAX_SERVICE_KEYS {
            return invalid("Dispatch wire 3.3: service_keys holds at most 256 entries");
        }
        if self
            .service_keys
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.generation >= b.generation))
        {
            return invalid(
                "Dispatch wire 3.3: service_keys isn't ascending by generation, each once",
            );
        }
        if self
            .service_keys
            .iter()
            .any(|k| k.generation == 0 || k.generation >= self.generation)
        {
            return invalid(
                "Dispatch wire 3.3: a service_keys generation isn't before the document's",
            );
        }
        Ok(())
    }

    /// Set `until` of every open renewal of `app_id` to `until`, as a closing delivery does
    /// (Dispatch wire 3.8). Returns how many entries it closed.
    pub fn close_renewals(&mut self, app_id: &[u8; 16], until: u64) -> usize {
        let open = self
            .renewed
            .iter_mut()
            .filter(|r| &r.app_id == app_id && r.until.is_none());
        open.map(|entry| entry.until = Some(until)).count()
    }

    /// The body's exact JSON bytes, as the signer writes them.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] if it can't be written.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        encode(IDENTITY_KIND, self)
    }
}

/// The standing of a certificate in an `identity.json` (Dispatch wire 3.8, check 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// `apps` lists the app with this certificate.
    Listed,
    /// `apps` lists the app with another certificate, and `renewed` this one, open.
    RenewedOpen,
    /// As above, with `until` set.
    RenewedClosed {
        /// The renewal's `until`.
        until: u64,
    },
    /// `removed` lists the app.
    Removed {
        /// Its `distrust_from`.
        distrust_from: u64,
        /// The exclusive cutoff of the closed entry for this App ID and certificate hash.
        until: Option<u64>,
    },
    /// Anything else: the certificate counts for nothing.
    None,
}

impl Standing {
    /// Whether the certificate counts for a message accepted at `accepted_at`, with the
    /// clock tolerance against the sender (Dispatch wire 3.8 check 5, 5.1 check 7).
    pub fn counts_at(self, accepted_at: u64) -> bool {
        self.counts_for_write_at(accepted_at.saturating_add(CLOCK_TOLERANCE_MS))
    }

    /// Whether the certificate has standing at a time authenticated by a write's proof or
    /// verified stub (Dispatch wire 6.2 step 4). A closed entry requires `time < until`.
    /// A removed app also requires `time <= distrust_from`.
    pub fn counts_for_write_at(self, time: u64) -> bool {
        match self {
            Standing::Listed | Standing::RenewedOpen => true,
            Standing::RenewedClosed { until } => time < until,
            Standing::Removed {
                distrust_from,
                until,
            } => time <= distrust_from && until.is_none_or(|end| time < end),
            Standing::None => false,
        }
    }

    /// Whether the certificate makes its app current now (Dispatch wire 3.8): listed, or an
    /// open renewal.
    pub fn current_now(self) -> bool {
        matches!(self, Standing::Listed | Standing::RenewedOpen)
    }
}

/// How one `identity.json` stands to another of the same identity (Dispatch wire 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionOrder {
    /// The same signed document.
    Same,
    /// The same body under another signature: not equivocation, but another document wherever
    /// documents are compared whole.
    SameBody,
    /// A higher version at no lower generation.
    Newer,
    /// A lower version or a lower generation: a rollback.
    Older,
    /// Another body at the same version: equivocation.
    Equivocation,
}

/// A verified `identity.json` (Dispatch wire 3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityDoc {
    body: IdentityBody,
    signed: SignedDoc,
    unknown_admission: bool,
    hash: [u8; 32],
    body_hash: [u8; 32],
}

impl IdentityDoc {
    /// Sign a document with the identity key.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] if the body breaks a rule of Dispatch wire 3.3 for the
    /// identity of `key`.
    pub fn sign(key: &IdentityKey, body: IdentityBody) -> Result<Self> {
        body.check(&key.public())?;
        let bytes = body.to_json()?;
        let body_hash = hash(&bytes);
        let signed = key.sign_doc(labels::sig::IDENTITY, &[], bytes);
        let hash = signed.doc_hash()?;
        Ok(Self {
            body,
            signed,
            unknown_admission: false,
            hash,
            body_hash,
        })
    }

    /// Verify a document for the identity the reader expects. Unknown members are ignored
    /// (Dispatch wire 1.1).
    ///
    /// # Errors
    ///
    /// [`crate::Error::Signature`] if the identity key didn't sign it, and
    /// [`crate::Error::Invalid`] for any rule of Dispatch wire 3.3 it breaks.
    pub fn verify(signed: &SignedDoc, identity: &[u8; 32]) -> Result<Self> {
        let value = open_value(signed, identity, labels::sig::IDENTITY)?;
        check_tag(&value, IDENTITY_KIND, "Dispatch wire 3.3")?;
        // Remember whether a signer can reproduce the mode before applying the
        // reader's fallback (Dispatch wire 3.3).
        let unknown_admission =
            value.pointer("/policy/admission").and_then(Value::as_str) != Some("peer_list");
        let body: IdentityBody = decode(value)?;
        body.check(identity)?;
        Ok(Self {
            body,
            signed: signed.clone(),
            unknown_admission,
            hash: signed.doc_hash()?,
            body_hash: hash(&signed.body_bytes()?),
        })
    }

    /// Verify a document of the identity it names, as a Dispatch reads another identity's copy
    /// at `PUT /peers`, where the body gives the key (Dispatch wire 7.4.5).
    ///
    /// # Errors
    ///
    /// As [`IdentityDoc::verify`].
    pub fn verify_named(signed: &SignedDoc) -> Result<Self> {
        let peeked: serde_json::Value = crate::json::parse_json(&signed.body_bytes()?)?;
        let Some(id) = peeked.get("identity").and_then(serde_json::Value::as_str) else {
            return invalid("Dispatch wire 3.3: the document names no identity");
        };
        Self::verify(signed, &crate::enc::pubky_key(id)?)
    }

    /// The members as read, with the admission mode this reader applies. Forward
    /// [`IdentityDoc::signed`] unchanged. A next version starts from [`IdentityDoc::next_base`].
    pub fn body(&self) -> &IdentityBody {
        &self.body
    }

    /// The body a signer builds the next version on: this document's, refused when it was
    /// signed with a member or admission mode this version doesn't read
    /// (Dispatch wire 3.3 "Written by a later version"). Every next version starts here,
    /// whoever signed this one.
    ///
    /// # Errors
    ///
    /// [`Error::LaterVersion`] for an unknown admission mode or an unknown member at any depth.
    pub fn next_base(&self) -> Result<IdentityBody> {
        if self.unknown_admission || self.holds_unread_members()? {
            return Err(Error::LaterVersion(
                "Dispatch wire 3.3: identity.json carries a member or an admission mode this \
                 version doesn't read"
                    .into(),
            ));
        }
        Ok(self.body.clone())
    }

    /// Whether the signed bytes carry a member this version doesn't read, at any depth. They
    /// are never compared with its own encoding: writers may use any member order and
    /// whitespace (Dispatch wire 1.1). A member it leaves out when absent or empty may be
    /// written as `null` or empty.
    fn holds_unread_members(&self) -> Result<bool> {
        let signed: Names = serde_json::from_slice(&self.signed.body_bytes()?)?;
        let read: Names = serde_json::from_slice(&self.body.to_json()?)?;
        let (Names::Object(signed), Names::Object(read)) = (signed, read) else {
            return Ok(true);
        };
        for (name, value) in &signed {
            let unread = match read.get(name) {
                Some(known) => value.holds_unread(known),
                // A name it leaves out can only be `null` or empty here: else it would read it.
                None => !Self::left_out_when_empty(name),
            };
            if unread {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `name` is a top-level `IdentityBody` member omitted by serialization when absent
    /// or empty.
    fn left_out_when_empty(name: &str) -> bool {
        matches!(name, "record_max_age" | "service_keys" | "renewed")
    }

    /// The signed document, in its exact bytes.
    pub fn signed(&self) -> &SignedDoc {
        &self.signed
    }

    /// The document hash, as `prev` names it (Dispatch wire 2.2, 3.3).
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// `hash(body bytes)`, which apps keep per version to see equivocation (Dispatch wire 3.3).
    pub fn body_hash(&self) -> [u8; 32] {
        self.body_hash
    }

    /// The identity.
    pub fn identity(&self) -> [u8; 32] {
        self.body.identity
    }

    /// The version.
    pub fn version(&self) -> u64 {
        self.body.version
    }

    /// The generation.
    pub fn generation(&self) -> u64 {
        self.body.generation
    }

    /// The data epoch.
    pub fn data_epoch(&self) -> u64 {
        self.body.data_epoch
    }

    /// The Dispatch and the account's current service key.
    pub fn inbox(&self) -> &Inbox {
        &self.body.inbox
    }

    /// The record age limit in milliseconds: the document's, or 90 days.
    pub fn record_max_age_ms(&self) -> u64 {
        self.body
            .record_max_age
            .unwrap_or(DEFAULT_RECORD_MAX_AGE_S)
            .saturating_mul(1000)
    }

    /// The service key of generation `generation`: `inbox.service_key` for the document's own
    /// generation, otherwise the one `service_keys` lists. `None` for a generation the
    /// document doesn't name, whose proofs date nothing (Dispatch wire 3.3).
    pub fn service_key_of(&self, generation: u64) -> Option<[u8; 32]> {
        if generation == self.body.generation {
            return Some(self.body.inbox.service_key);
        }
        self.body
            .service_keys
            .iter()
            .find(|k| k.generation == generation)
            .map(|k| k.key)
    }

    /// The certificate hash `apps` lists for `app_id`.
    pub fn listed_cert(&self, app_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.body
            .apps
            .iter()
            .find(|a| &a.app_id == app_id)
            .map(|a| a.cert)
    }

    /// Whether `removed` lists `app_id`.
    pub fn lists_removed(&self, app_id: &[u8; 16]) -> bool {
        self.body.removed.iter().any(|r| &r.app_id == app_id)
    }

    /// Whether this version trusts the app of `time` past that time: it still lists the app,
    /// or `removed` distrusts it only from a later one.
    pub fn trusts_past(&self, time: &RemovedApp) -> bool {
        self.listed_cert(&time.app_id).is_some()
            || self
                .body
                .removed
                .iter()
                .any(|r| r.app_id == time.app_id && time.distrust_from < r.distrust_from)
    }

    /// The standing of the certificate with hash `cert` for `app_id` (Dispatch wire 3.8).
    pub fn standing(&self, app_id: &[u8; 16], cert: &[u8; 32]) -> Standing {
        if let Some(removed) = self.body.removed.iter().find(|r| &r.app_id == app_id) {
            return removed.standing(cert, &self.body.renewed);
        }
        let Some(listed) = self.listed_cert(app_id) else {
            return Standing::None;
        };
        if &listed == cert {
            return Standing::Listed;
        }
        match self
            .body
            .renewed
            .iter()
            .find(|r| &r.app_id == app_id && &r.cert == cert)
        {
            Some(RenewedCert { until: None, .. }) => Standing::RenewedOpen,
            Some(RenewedCert {
                until: Some(until), ..
            }) => Standing::RenewedClosed { until: *until },
            None => Standing::None,
        }
    }

    /// Whether the certificate counts for a message accepted at `accepted_at` (Dispatch wire
    /// 3.8 check 5).
    pub fn counts_at(&self, app_id: &[u8; 16], cert: &[u8; 32], accepted_at: u64) -> bool {
        self.standing(app_id, cert).counts_at(accepted_at)
    }

    /// Whether the certificate makes its app current now (Dispatch wire 3.8).
    pub fn current_now(&self, app_id: &[u8; 16], cert: &[u8; 32]) -> bool {
        self.standing(app_id, cert).current_now()
    }

    /// The first-document rule (Dispatch wire 3.3): the first document of an account enrolled
    /// without one has version, generation and data epoch 1, or carries `recovery_from`, its
    /// `generation` less one (a provider loss), at any generation above 1.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] otherwise (`400 bad_request` at the service).
    pub fn check_first(&self) -> Result<()> {
        let b = &self.body;
        let recovers = b.generation > 1 && b.recovery_from == b.generation.checked_sub(1);
        if recovers
            || (b.recovery_from.is_none() && (b.version, b.generation, b.data_epoch) == (1, 1, 1))
        {
            Ok(())
        } else {
            invalid(
                "Dispatch wire 3.3: a first document has version, generation and data_epoch 1, \
                 or recovery_from, its generation less one",
            )
        }
    }

    /// How `other`, a document of the same identity, stands to this one (Dispatch wire 3.3).
    /// Bodies are compared as bytes.
    pub fn compare(&self, other: &IdentityDoc) -> VersionOrder {
        let (mine, theirs) = (&self.body, &other.body);
        if theirs.version == mine.version {
            return if other.signed == self.signed {
                VersionOrder::Same
            } else if other.body_hash == self.body_hash {
                VersionOrder::SameBody
            } else {
                VersionOrder::Equivocation
            };
        }
        if theirs.version > mine.version && theirs.generation >= mine.generation {
            VersionOrder::Newer
        } else {
            VersionOrder::Older
        }
    }

    /// Check that `later` may follow this document at an app of its identity (Dispatch wire 3.3):
    /// a higher version at no lower generation, the same data epoch or a higher one, and no App
    /// ID in `apps` that this one lists in `removed`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] naming the rule `later` breaks: a rollback, equivocation, or
    /// a removed app listed again, which the app shows the user.
    pub fn check_successor(&self, later: &IdentityDoc) -> Result<()> {
        match self.compare(later) {
            VersionOrder::Newer => {}
            VersionOrder::Same | VersionOrder::SameBody => {
                return invalid("Dispatch wire 3.3: not a later version");
            }
            VersionOrder::Older => {
                return invalid("Dispatch wire 3.3: a lower version or generation");
            }
            VersionOrder::Equivocation => {
                return invalid("Dispatch wire 3.3: equivocation: another body at one version");
            }
        }
        if later.body.data_epoch < self.body.data_epoch {
            return invalid("Dispatch wire 3.3: data_epoch only increases");
        }
        if later
            .body
            .apps
            .iter()
            .any(|a| self.lists_removed(&a.app_id))
        {
            return invalid("Dispatch wire 3.3: a later version lists a removed App ID in apps");
        }
        Ok(())
    }
}

/// The `identity.json` bodies an app has seen, one hash per identity and version, from any
/// source, as an app keeps them of its own identity (Dispatch wire 3.3, "Equivocation"). A
/// second body at one version shows equivocation: the app stops acting on anything at all, and
/// alerts the user. Another identity's document goes by the newest one held
/// ([`IdentityDoc::compare`]).
#[derive(Clone, Debug, Default)]
pub struct SeenBodies {
    seen: BTreeMap<([u8; 32], u64), [u8; 32]>,
    equivocating: Vec<[u8; 32]>,
}

impl SeenBodies {
    /// Nothing seen yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// See a verified document.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when another body was seen at its version: the alert.
    pub fn see(&mut self, doc: &IdentityDoc) -> Result<()> {
        let key = (doc.identity(), doc.version());
        match self.seen.get(&key) {
            None => {
                self.seen.insert(key, doc.body_hash());
                Ok(())
            }
            Some(seen) if *seen == doc.body_hash() => Ok(()),
            Some(_) => {
                if !self.equivocating.contains(&key.0) {
                    self.equivocating.push(key.0);
                }
                invalid("Dispatch wire 3.3: equivocation: two bodies at one version")
            }
        }
    }

    /// Whether `identity` was shown to equivocate.
    pub fn equivocates(&self, identity: &[u8; 32]) -> bool {
        self.equivocating.contains(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::fixtures::{app, identity, other_app};

    pub(crate) fn body() -> IdentityBody {
        let mut b = IdentityBody::first(
            identity().public(),
            [7; 16],
            Inbox::new("https://inbox.example", [8; 32]),
            IdentityPolicy::default(),
        );
        b.apps.push(ListedApp {
            app_id: app().app_id_bytes(),
            cert: [1; 32],
        });
        b
    }

    fn sign(b: IdentityBody) -> IdentityDoc {
        IdentityDoc::sign(&identity(), b).unwrap()
    }

    fn resign(value: &serde_json::Value) -> SignedDoc {
        identity().sign_doc(
            labels::sig::IDENTITY,
            &[],
            serde_json::to_vec(value).unwrap(),
        )
    }

    /// The document of [`body`] with its JSON edited.
    fn edited(edit: impl FnOnce(&mut Value)) -> IdentityDoc {
        let mut value = serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        edit(&mut value);
        IdentityDoc::verify(&resign(&value), &identity().public()).unwrap()
    }

    #[test]
    fn test_identity_next_base_refuses_a_member_it_does_not_read() {
        assert_eq!(sign(body()).next_base().unwrap(), body());
        // At any depth and whatever its value: a reader still takes the document.
        for value in [Value::from(1), Value::Null, Value::Array(Vec::new())] {
            let docs = [
                edited(|v| v["later_member"] = value.clone()),
                edited(|v| v["inbox"]["later_member"] = value.clone()),
                edited(|v| v["apps"][0]["later_member"] = value.clone()),
            ];
            for doc in docs {
                assert_eq!(doc.body(), &body());
                assert!(matches!(doc.next_base(), Err(Error::LaterVersion(_))));
            }
        }
    }

    #[test]
    fn test_identity_next_base_takes_members_it_leaves_out_when_empty() {
        let doc = edited(|v| {
            v["record_max_age"] = Value::Null;
            v["service_keys"] = Value::Array(Vec::new());
            v["renewed"] = Value::Array(Vec::new());
        });
        assert_eq!(doc.next_base().unwrap(), body());
        let null_lists = edited(|v| {
            v["record_max_age"] = Value::Null;
            v["service_keys"] = Value::Null;
            v["renewed"] = Value::Null;
        });
        assert_eq!(null_lists.next_base().unwrap(), body());
    }

    #[test]
    fn test_identity_left_out_when_empty_matches_omitted_fields() {
        let empty = body();
        let mut populated = body();
        populated.generation = 2;
        populated.record_max_age = Some(60);
        populated.service_keys.push(ServiceKeyEntry {
            generation: 1,
            key: [3; 32],
        });
        populated.renewed.push(RenewedCert {
            app_id: app().app_id_bytes(),
            cert: [2; 32],
            until: None,
        });

        let empty_value = serde_json::to_value(&empty).unwrap();
        let populated_value = serde_json::to_value(&populated).unwrap();
        let empty_keys = empty_value.as_object().unwrap();
        let populated_keys = populated_value.as_object().unwrap();

        let omitted: BTreeSet<&str> = populated_keys
            .keys()
            .filter(|k| !empty_keys.contains_key(k.as_str()))
            .map(String::as_str)
            .collect();
        assert_eq!(
            omitted,
            BTreeSet::from(["record_max_age", "service_keys", "renewed"])
        );
        for key in populated_keys.keys() {
            assert_eq!(
                IdentityDoc::left_out_when_empty(key),
                !empty_keys.contains_key(key.as_str()),
                "{key}"
            );
        }
    }

    #[test]
    fn test_identity_doc_round_trip_and_member_order() {
        let doc = sign(body());
        let read = IdentityDoc::verify(doc.signed(), &identity().public()).unwrap();
        assert_eq!(read, doc);
        let text = String::from_utf8(doc.signed().body_bytes().unwrap()).unwrap();
        assert!(text.starts_with(r#"{"v":1,"kind":"pubky-dispatch.identity","identity":""#));
        assert!(text.ends_with(r#""removed":[],"data_epoch":1,"recovery_from":null}"#));
        let mut renewed = body();
        renewed.record_max_age = Some(60);
        renewed.renewed.push(RenewedCert {
            app_id: app().app_id_bytes(),
            cert: [2; 32],
            until: None,
        });
        let text = String::from_utf8(sign(renewed).signed().body_bytes().unwrap()).unwrap();
        let (rma, ren) = (
            text.find("record_max_age").unwrap(),
            text.find("renewed").unwrap(),
        );
        assert!(
            text.find("recovery_from").unwrap() < rma && rma < ren,
            "renewed is last"
        );
    }

    #[test]
    fn test_identity_doc_requires_always_written_members() {
        let mut v: serde_json::Value = serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        IdentityDoc::verify(&resign(&v), &identity().public()).unwrap();
        v.as_object_mut().unwrap().remove("recovery_from");
        assert!(IdentityDoc::verify(&resign(&v), &identity().public()).is_err());
        // A renewed entry's `until` is always written, `null` while the renewal is open.
        let mut renewing = body();
        renewing.renewed.push(RenewedCert {
            app_id: app().app_id_bytes(),
            cert: [6; 32],
            until: None,
        });
        let mut v: serde_json::Value =
            serde_json::from_slice(&renewing.to_json().unwrap()).unwrap();
        assert!(v["renewed"][0]["until"].is_null());
        IdentityDoc::verify(&resign(&v), &identity().public()).unwrap();
        v["renewed"][0].as_object_mut().unwrap().remove("until");
        assert!(IdentityDoc::verify(&resign(&v), &identity().public()).is_err());
        let mut no_signer: serde_json::Value =
            serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        no_signer["signer"] = serde_json::json!(crate::enc::b64(&[1; 15]));
        assert!(IdentityDoc::verify(&resign(&no_signer), &identity().public()).is_err());
        let mut extra: serde_json::Value =
            serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        extra["future"] = serde_json::json!({"n": 1});
        IdentityDoc::verify(&resign(&extra), &identity().public())
            .expect("unknown members are ignored");
    }

    #[test]
    fn test_identity_lists_rule() {
        let mut twice = body();
        twice.apps.push(twice.apps[0]);
        assert!(twice.check(&identity().public()).is_err());
        let mut both = body();
        both.removed.push(RemovedApp {
            app_id: app().app_id_bytes(),
            distrust_from: 0,
        });
        let error = both.check(&identity().public()).unwrap_err();
        assert!(error.to_string().contains("both"), "{error}");
        let mut removed_twice = body();
        let r = RemovedApp {
            app_id: other_app().app_id_bytes(),
            distrust_from: 0,
        };
        removed_twice.removed.extend([r, r]);
        assert!(removed_twice.check(&identity().public()).is_err());
        // With several faults the first broken rule is named: those of `apps`, app by app, and
        // `removed` last.
        let named = |b: &IdentityBody| b.check(&identity().public()).unwrap_err().to_string();
        assert!(named(&removed_twice).contains("twice in removed"));
        let mut apps_twice = removed_twice.clone();
        apps_twice.apps.push(apps_twice.apps[0]);
        assert!(named(&apps_twice).contains("twice in apps"));
        // The app in both lists stands after the one removed twice.
        for mut several in [removed_twice, apps_twice] {
            several.removed.push(RemovedApp {
                app_id: app().app_id_bytes(),
                distrust_from: 0,
            });
            assert!(named(&several).contains("both"));
        }
    }

    #[test]
    fn test_identity_counters_policy_and_age_limit() {
        for f in [
            (|b: &mut IdentityBody| b.version = 0) as fn(&mut IdentityBody),
            |b| b.generation = 0,
            |b| b.data_epoch = 0,
            |b| b.record_max_age = Some(0),
            |b| b.inbox.url = "https://inbox.example/".into(),
        ] {
            let mut b = body();
            f(&mut b);
            assert!(b.check(&identity().public()).is_err());
        }
        let mut v: serde_json::Value = serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        v["policy"].as_object_mut().unwrap().remove("admission");
        assert!(IdentityDoc::verify(&resign(&v), &identity().public()).is_err());
        for bad in [
            Value::Null,
            Value::from(1),
            serde_json::json!({"peer_list": null}),
        ] {
            v["policy"]["admission"] = bad;
            assert!(IdentityDoc::verify(&resign(&v), &identity().public()).is_err());
        }
        // Every connect_requests member is required, and none is null.
        let mut v: serde_json::Value = serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        IdentityDoc::verify(&resign(&v), &identity().public()).unwrap();
        v["policy"]["connect_requests"] = serde_json::json!({});
        assert!(IdentityDoc::verify(&resign(&v), &identity().public()).is_err());
        for member in ["enabled", "max_pending", "push"] {
            let mut v: serde_json::Value =
                serde_json::from_slice(&body().to_json().unwrap()).unwrap();
            let connect = v["policy"]["connect_requests"].as_object_mut().unwrap();
            connect.remove(member);
            assert!(
                IdentityDoc::verify(&resign(&v), &identity().public()).is_err(),
                "{member} missing"
            );
            v["policy"]["connect_requests"][member] = serde_json::Value::Null;
            assert!(
                IdentityDoc::verify(&resign(&v), &identity().public()).is_err(),
                "{member} null"
            );
        }
        let mut b = body();
        b.record_max_age = Some(30);
        assert_eq!(sign(b).record_max_age_ms(), 30_000);
        assert_eq!(
            sign(body()).record_max_age_ms(),
            DEFAULT_RECORD_MAX_AGE_S * 1000
        );
    }

    #[test]
    fn test_identity_settings_within_the_json_integers() {
        let key = identity();
        // Above 2^53 - 1, nothing is signed: no reader would take the document.
        for f in [
            (|b: &mut IdentityBody| b.record_max_age = Some(MAX_INT + 1)) as fn(&mut IdentityBody),
            |b| b.record_max_age = Some(u64::MAX),
            |b| b.policy.connect_requests.max_pending = MAX_INT + 1,
            |b| b.policy.connect_requests.max_pending = u64::MAX,
        ] {
            let mut b = body();
            f(&mut b);
            assert!(b.check(&key.public()).is_err());
            assert!(IdentityDoc::sign(&key, b).is_err());
        }
        // Each end of the range is signed, and read back.
        for (age, max_pending) in [(1, 0), (MAX_INT, MAX_INT)] {
            let mut b = body();
            b.record_max_age = Some(age);
            b.policy.connect_requests.max_pending = max_pending;
            let doc = sign(b);
            let read = IdentityDoc::verify(doc.signed(), &key.public()).unwrap();
            assert_eq!(read.body().record_max_age, Some(age));
            assert_eq!(read.body().policy.connect_requests.max_pending, max_pending);
        }
    }

    #[test]
    fn test_identity_service_keys_rules() {
        let key = |generation| ServiceKeyEntry {
            generation,
            key: [generation as u8; 32],
        };
        let at = |generation: u64, keys: Vec<ServiceKeyEntry>| {
            let mut b = body();
            b.generation = generation;
            b.service_keys = keys;
            b
        };
        at(2, vec![key(1)]).check(&identity().public()).unwrap();
        at(300, (1..=256).map(key).collect())
            .check(&identity().public())
            .unwrap();
        for (what, b) in [
            ("257 entries", at(300, (1..=257).map(key).collect())),
            ("descending", at(5, vec![key(2), key(1)])),
            ("twice", at(5, vec![key(1), key(1)])),
            ("its own generation", at(2, vec![key(1), key(2)])),
            ("a later generation", at(2, vec![key(3)])),
            ("generation 0", at(2, vec![key(0)])),
        ] {
            assert!(b.check(&identity().public()).is_err(), "{what}");
        }
        let doc = sign(at(2, vec![key(1)]));
        assert_eq!(doc.service_key_of(1), Some([1; 32]));
        assert_eq!(doc.service_key_of(2), Some([8; 32]));
        assert_eq!(doc.service_key_of(3), None);
        // A present `[]` is none.
        let mut v: serde_json::Value = serde_json::from_slice(&body().to_json().unwrap()).unwrap();
        v["service_keys"] = serde_json::json!([]);
        let read = IdentityDoc::verify(&resign(&v), &identity().public()).unwrap();
        assert!(read.body().service_keys.is_empty());
    }

    #[test]
    fn test_identity_standing_and_counting() {
        let (wallet, gone) = (app().app_id_bytes(), other_app().app_id_bytes());
        let mut b = body();
        b.apps[0].cert = [2; 32];
        b.renewed.push(RenewedCert {
            app_id: wallet,
            cert: [1; 32],
            until: None,
        });
        b.removed.push(RemovedApp {
            app_id: gone,
            distrust_from: 1_000_000,
        });
        let open = sign(b.clone());
        assert_eq!(open.standing(&wallet, &[2; 32]), Standing::Listed);
        assert_eq!(open.standing(&wallet, &[1; 32]), Standing::RenewedOpen);
        assert_eq!(open.standing(&wallet, &[3; 32]), Standing::None);
        assert!(open.current_now(&wallet, &[1; 32]));
        assert_eq!(b.close_renewals(&wallet, 600_000), 1);
        assert_eq!(b.close_renewals(&wallet, 700_000), 0, "only open entries");
        let closed = sign(b);
        assert!(!closed.current_now(&wallet, &[1; 32]));
        let until = 600_000;
        assert!(closed.counts_at(&wallet, &[1; 32], until - CLOCK_TOLERANCE_MS - 1));
        assert!(!closed.counts_at(&wallet, &[1; 32], until - CLOCK_TOLERANCE_MS));
        let distrust = 1_000_000;
        assert!(closed.counts_at(&gone, &[9; 32], distrust - CLOCK_TOLERANCE_MS));
        assert!(!closed.counts_at(&gone, &[9; 32], distrust - CLOCK_TOLERANCE_MS + 1));
        assert!(!closed.current_now(&gone, &[9; 32]));
    }

    /// A message under a removed app's certificate whose closed entry is kept, with the
    /// removal after `until`: accepted only more than the clock tolerance before `until`
    /// (Dispatch wire 5.1 check 7).
    #[test]
    fn test_identity_counts_at_removed_certificate_with_kept_closure() {
        let wallet = app().app_id_bytes();
        let until = 1_000_000;
        let mut b = body();
        b.apps.clear();
        b.removed.push(RemovedApp {
            app_id: wallet,
            distrust_from: 1_600_000,
        });
        b.renewed.push(RenewedCert {
            app_id: wallet,
            cert: [1; 32],
            until: Some(until),
        });
        let doc = sign(b);
        for (accepted_at, counts) in [
            (until - CLOCK_TOLERANCE_MS - 1, true),
            (until - CLOCK_TOLERANCE_MS, false),
            (until - CLOCK_TOLERANCE_MS + 1, false),
        ] {
            assert_eq!(doc.counts_at(&wallet, &[1; 32], accepted_at), counts);
        }
    }

    #[test]
    fn test_removed_certificate_counts_at_both_cutoffs() {
        let wallet = app().app_id_bytes();
        let mut b = body();
        b.apps.clear();
        let until = 480_000;
        let distrust_from = 600_000;
        b.removed.push(RemovedApp {
            app_id: wallet,
            distrust_from,
        });
        b.renewed.extend([
            RenewedCert {
                app_id: wallet,
                cert: [1; 32],
                until: Some(until),
            },
            RenewedCert {
                app_id: other_app().app_id_bytes(),
                cert: [2; 32],
                until: Some(until),
            },
        ]);
        let doc = sign(b.clone());
        let closed = doc.standing(&wallet, &[1; 32]);
        let no_entry = doc.standing(&wallet, &[2; 32]);
        assert!(!closed.current_now());
        assert!(!no_entry.current_now());
        for (time, kept, absent) in [
            (479_999, true, true),
            (480_000, false, true),
            (540_000, false, true),
            (600_000, false, true),
            (600_001, false, false),
        ] {
            for (standing, counts) in [(closed, kept), (no_entry, absent)] {
                assert_eq!(standing.counts_for_write_at(time), counts);
                assert_eq!(standing.counts_at(time - CLOCK_TOLERANCE_MS), counts);
            }
        }
        let backdated = until - 60_000;
        b.removed[0].distrust_from = backdated;
        let standing = sign(b).standing(&wallet, &[1; 32]);
        for (time, counts) in [(backdated, true), (backdated + 1, false)] {
            assert_eq!(standing.counts_for_write_at(time), counts);
            assert_eq!(standing.counts_at(time - CLOCK_TOLERANCE_MS), counts);
        }
    }

    #[test]
    fn test_identity_first_document_rule() {
        sign(body()).check_first().unwrap();
        let mut later = body();
        later.version = 3;
        assert!(sign(later.clone()).check_first().is_err());
        // A provider loss: `recovery_from` is the generation less one, at a generation above 1.
        later.recovery_from = Some(1);
        assert!(
            sign(later.clone()).check_first().is_err(),
            "at generation 1"
        );
        later.generation = 2;
        sign(later.clone()).check_first().unwrap();
        later.generation = 3;
        assert!(
            sign(later.clone()).check_first().is_err(),
            "not the generation less one"
        );
        later.recovery_from = None;
        assert!(
            sign(later).check_first().is_err(),
            "above generation 1 without it"
        );
    }

    #[test]
    fn test_identity_compare_and_successor() {
        let v1 = sign(body());
        let mut b2 = body();
        b2.version = 2;
        let v2 = sign(b2.clone());
        assert_eq!(v1.compare(&v2), VersionOrder::Newer);
        assert_eq!(v2.compare(&v1), VersionOrder::Older);
        assert_eq!(v1.compare(&v1.clone()), VersionOrder::Same);
        let mut other = body();
        other.data_epoch = 2;
        assert_eq!(v1.compare(&sign(other)), VersionOrder::Equivocation);
        let mut resigned = v1.clone();
        resigned.signed.sig = crate::enc::b64(&[3; 64]);
        assert_eq!(v1.compare(&resigned), VersionOrder::SameBody);
        let mut lower_generation = b2.clone();
        lower_generation.generation = 2;
        let at_generation_2 = sign(lower_generation);
        let mut b3 = body();
        b3.version = 3;
        assert_eq!(
            at_generation_2.compare(&sign(b3)),
            VersionOrder::Older,
            "a lower generation"
        );
        v1.check_successor(&v2).unwrap();
        assert!(v2.check_successor(&v1).is_err());
        assert!(v1.check_successor(&v1).is_err());
        // data_epoch only increases: a later version that lowers it is refused (Dispatch wire
        // 3.3 "Lists"); one that keeps or raises it isn't.
        let mut raised = b2.clone();
        raised.data_epoch = 2;
        let raised = sign(raised);
        v1.check_successor(&raised).unwrap();
        let mut lowered = body();
        lowered.version = 3;
        let error = raised.check_successor(&sign(lowered)).unwrap_err();
        assert!(
            error.to_string().contains("data_epoch only increases"),
            "{error}"
        );
        // An App ID once removed is never listed again.
        let mut removed = body();
        removed.version = 4;
        removed.apps.clear();
        removed.removed.push(RemovedApp {
            app_id: app().app_id_bytes(),
            distrust_from: 0,
        });
        let removed_doc = sign(removed);
        let mut back = body();
        back.version = 5;
        let error = removed_doc.check_successor(&sign(back)).unwrap_err();
        assert!(error.to_string().contains("removed"), "{error}");
    }

    #[test]
    fn test_seen_bodies_flags_equivocation_only() {
        let v1 = sign(body());
        let mut seen = SeenBodies::new();
        seen.see(&v1).unwrap();
        seen.see(&v1).unwrap();
        let mut other = body();
        other.data_epoch = 2;
        assert!(seen.see(&sign(other)).is_err());
        assert!(seen.equivocates(&identity().public()));
    }

    #[test]
    fn test_identity_verify_named_reads_the_key_from_the_body() {
        let doc = sign(body());
        assert_eq!(IdentityDoc::verify_named(doc.signed()).unwrap(), doc);
    }
}
