//! The answers of the Dispatch's calls and the bodies the client writes (Dispatch wire 7.4, 8.1),
//! as plain owned types.
//!
//! Every answer is read only after its response signature verified with the pinned key.
//! Documents a reader checks by its own rules, such as a record view's operation or a feed
//! item's proof, stay signed documents here; documents of the account's own identity that
//! the client can check alone are verified into the core's types.

use pubky_dispatch_core::admission::PeerEntry;
use pubky_dispatch_core::chain::{ItemType, SignedHead, Stub, TransitionProof};
use pubky_dispatch_core::claims::ClaimView;
use pubky_dispatch_core::enc::{b64, pubky_id};
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, Freeze, IdentityDoc, KeyBundle, ReceiveKeyBody,
    ReceiveKeyRecord, SignerHandover,
};
use pubky_dispatch_core::shared::ApplicationRef;
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::{Map, Value, json};

use super::read::{self, Obj};
use crate::error::ClientError;
use crate::transport::TimeoutClass;

fn bad(what: &str) -> ClientError {
    ClientError::InvalidResponse(what.to_owned())
}

/// The answer of a write by an own app or the signer: the transition proofs of the chain
/// items it wrote, in order, and the newest head, each verified with the pinned key (Dispatch
/// wire 7.1).
#[derive(Clone, Debug, PartialEq)]
pub struct WriteAnswer {
    /// The transition proofs, verified.
    pub proofs: Vec<TransitionProof>,
    /// The newest head, verified.
    pub head: SignedHead,
}

/// The answer of `POST /v1/{id}/inbox` (Dispatch wire 7.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendAnswer {
    /// The entry's ID.
    pub entry_id: [u8; 16],
    /// When the Dispatch accepted it, in Unix milliseconds.
    pub accepted_at: u64,
    /// The recipient's directory version.
    pub directory_version: u64,
    /// For an app of another identity: the version of its identity's `identity.json` the
    /// service holds; `None` when it holds none, or for an own app.
    pub known_version: Option<u64>,
}

impl AppendAnswer {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            entry_id: o.b64n("entry_id")?,
            accepted_at: o.time("accepted_at")?,
            directory_version: o.u64("directory_version")?,
            known_version: o.opt_u64("known_version")?,
        })
    }
}

/// The query of `GET /v1/{id}/feed` (Dispatch wire 7.4.4); `None` takes the service's default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedQuery {
    /// The position the page starts after.
    pub after: Option<Position>,
    /// Items per page, 0 to 500. A page of 0 shows no item and moves no position: the
    /// read of the signed service time, the head and the cursor (Dispatch wire 7.4.4).
    pub limit: Option<u32>,
    /// Long-poll seconds, at most 25.
    pub wait: Option<u32>,
}

impl FeedQuery {
    /// The path and query after `/v1/{id}/`: `feed`, then `after`, `limit` and `wait`, in
    /// that order.
    pub(crate) fn path(&self) -> String {
        let mut query = Vec::new();
        if let Some(after) = self.after {
            query.push(format!("after={after}"));
        }
        if let Some(limit) = self.limit {
            query.push(format!("limit={limit}"));
        }
        if let Some(wait) = self.wait {
            query.push(format!("wait={wait}"));
        }
        if query.is_empty() {
            "feed".to_owned()
        } else {
            format!("feed?{}", query.join("&"))
        }
    }

    /// How long the read may take: the long poll's wait and a page, a page, or, for a page
    /// with no items, a small answer.
    pub(crate) fn timeout(&self) -> TimeoutClass {
        match (self.wait, self.limit) {
            (Some(wait_s), _) if wait_s > 0 => TimeoutClass::LongPoll { wait_s },
            (_, Some(0)) => TimeoutClass::Ordinary,
            _ => TimeoutClass::Bulk,
        }
    }
}

/// An `entry` feed item: an inbox entry for one of the app's targets (Dispatch wire 7.5).
#[derive(Clone, Debug, PartialEq)]
pub struct EntryItem {
    /// Its `seq`.
    pub seq: u64,
    /// The entry's ID.
    pub entry_id: [u8; 16],
    /// The sender's identity.
    pub sender: [u8; 32],
    /// The sender app's certificate.
    pub cert: SignedDoc,
    /// When the Dispatch accepted it, in Unix milliseconds.
    pub accepted_at: u64,
    /// The hash of the invite code redeemed for this delivery, if any.
    pub invite_code_hash: Option<[u8; 32]>,
    /// The envelope bytes.
    pub envelope: Vec<u8>,
}

/// A `chain` feed item: a chain item the app may read in full (Dispatch wire 7.5).
#[derive(Clone, Debug, PartialEq)]
pub struct ChainItem {
    /// Its `seq`.
    pub seq: u64,
    /// The chain stub.
    pub stub: Stub,
    /// The item's type.
    pub item_type: ItemType,
    /// The signed document.
    pub item: SignedDoc,
    /// A signed operation's transition proof, unverified: the reader checks it with the
    /// service key of its generation (Dispatch wire 6.5).
    pub proof: Option<SignedDoc>,
}

/// One item of a feed page (Dispatch wire 7.5).
#[derive(Clone, Debug, PartialEq)]
pub enum FeedItem {
    /// An inbox entry.
    Entry(EntryItem),
    /// An entry no current app can open after its targets departed.
    Unreadable {
        /// Its `seq`.
        seq: u64,
        /// The entry's ID.
        entry_id: [u8; 16],
        /// The sender's identity.
        sender: [u8; 32],
        /// When the Dispatch accepted it, in Unix milliseconds.
        accepted_at: u64,
    },
    /// Entries the service deleted before the lagging app read them (Dispatch wire 7.4.4).
    Missed {
        /// Its `seq`.
        seq: u64,
        /// How many entries.
        entries: u64,
        /// The first acceptance time, in Unix milliseconds; `None` when it doesn't parse.
        /// An item either of whose times doesn't parse asks for no re-send, but still owes
        /// the listing (Dispatch wire 7.4.4).
        accepted_from: Option<u64>,
        /// The last acceptance time, as `accepted_from`.
        accepted_until: Option<u64>,
    },
    /// A chain item in full.
    Chain(ChainItem),
    /// A chain item's stub only.
    Stub {
        /// Its `seq`.
        seq: u64,
        /// The chain stub.
        stub: Stub,
    },
}

impl FeedItem {
    /// The item's `seq`.
    pub fn seq(&self) -> u64 {
        match self {
            FeedItem::Entry(EntryItem { seq, .. })
            | FeedItem::Unreadable { seq, .. }
            | FeedItem::Missed { seq, .. }
            | FeedItem::Chain(ChainItem { seq, .. })
            | FeedItem::Stub { seq, .. } => *seq,
        }
    }

    /// Read an item; `None` for one whose `type` this version doesn't know and that carries
    /// no stub. Such an item that carries a stub reads as [`FeedItem::Stub`], so its stub is
    /// still checked in the chain and nothing else is taken from it (Dispatch wire 7.5).
    fn read(o: Obj<'_>) -> Result<Option<Self>, ClientError> {
        let seq = o.u64("seq")?;
        let stub = |o: &Obj<'_>| {
            let stub = o
                .get("stub")
                .and_then(|value| Stub::from_value(value).ok())
                .ok_or_else(|| bad("Dispatch wire 7.5: a feed item's stub doesn't read"))?;
            if stub.open().is_ok_and(|envelope| envelope.seq != seq) {
                return Err(bad(
                    "Dispatch wire 7.5: a feed item's stub is of another seq",
                ));
            }
            Ok(stub)
        };
        Ok(Some(match o.str("type")? {
            "entry" => FeedItem::Entry(EntryItem {
                seq,
                entry_id: o.b64n("entry_id")?,
                sender: o.pubky("sender")?,
                cert: o.doc("cert")?,
                accepted_at: o.time("accepted_at")?,
                invite_code_hash: o.nullable_b64n("invite_code_hash")?,
                envelope: o.bytes("envelope")?,
            }),
            "unreadable" => FeedItem::Unreadable {
                seq,
                entry_id: o.b64n("entry_id")?,
                sender: o.pubky("sender")?,
                accepted_at: o.time("accepted_at")?,
            },
            "missed" => FeedItem::Missed {
                seq,
                entries: o.u64("entries")?,
                accepted_from: o.time("accepted_from").ok(),
                accepted_until: o.time("accepted_until").ok(),
            },
            "chain" => {
                let item_type = o.str("item_type")?;
                let item_type = [ItemType::Op, ItemType::Identity, ItemType::Service]
                    .into_iter()
                    .find(|known| known.as_str() == item_type)
                    .ok_or_else(|| bad("Dispatch wire 7.5: a chain item's item_type is unknown"))?;
                FeedItem::Chain(ChainItem {
                    seq,
                    stub: stub(&o)?,
                    item_type,
                    item: o.doc("item")?,
                    proof: o.opt_doc("proof")?,
                })
            }
            "stub" => FeedItem::Stub {
                seq,
                stub: stub(&o)?,
            },
            _ if o.get("stub").is_some() => FeedItem::Stub {
                seq,
                stub: stub(&o)?,
            },
            _ => return Ok(None),
        }))
    }
}

/// A page of `GET /v1/{id}/feed` (Dispatch wire 7.4.4).
#[derive(Clone, Debug, PartialEq)]
pub struct FeedPage {
    /// The time stamped on this verified response, in Unix milliseconds.
    pub server_time_ms: u64,
    /// The pinned service key that verified this response.
    pub service_key: [u8; 32],
    /// The items, in `seq` order.
    pub items: Vec<FeedItem>,
    /// The position to pass as the next `after`.
    pub next: Position,
    /// The last `seq` this page examined.
    pub scanned_through: u64,
    /// Whether items follow `scanned_through`.
    pub more: bool,
    /// The `seq` of the caller's cursor the service holds, 0 before its first move (Dispatch
    /// spec 8.3). Required: a page without it is malformed.
    pub cursor: u64,
    /// The newest head, verified with the pinned key.
    pub head: SignedHead,
    /// The service's latest checkpoint, verified with the pinned key.
    pub checkpoint: Option<SignedHead>,
    /// The freeze of a frozen account, verified with the identity key; the app treats its
    /// writes as `410 moved` would.
    pub freeze: Option<Freeze>,
}

impl FeedPage {
    pub(crate) fn read(
        o: Obj<'_>,
        account: &[u8; 32],
        server_time_ms: u64,
        service_key: [u8; 32],
    ) -> Result<Self, ClientError> {
        let next = Position::parse(o.str("next")?)
            .map_err(|_| bad("Dispatch wire 7.4.4: a feed page's next isn't a position"))?;
        let freeze = match o.opt_doc("freeze")? {
            None => None,
            Some(signed) => Some(Freeze::verify(&signed, account)?),
        };
        let scanned_through = o.u64("scanned_through")?;
        let objects = o.required_objects("items")?;
        // Each position holds one item, and a page shows its items in `seq` order within the
        // positions it covers, those of a type this version skips included: a page showing
        // two items at one `seq`, or one past `scanned_through`, is malformed and refused
        // before anything of it is used (Dispatch wire 7.4.4).
        let mut last = None;
        for item in &objects {
            let seq = item.u64("seq")?;
            if last.is_some_and(|last| seq <= last) || seq > scanned_through {
                return Err(bad(
                    "Dispatch wire 7.4.4: a feed page's items aren't in increasing seq order within the positions it covers",
                ));
            }
            last = Some(seq);
        }
        let items: Vec<FeedItem> = objects
            .into_iter()
            .filter_map(|item| FeedItem::read(item).transpose())
            .collect::<Result<_, _>>()?;
        // The head is the newest of the page's own snapshot, its checkpoint an earlier one or
        // the same, and a page with nothing after it covers every `seq` given out: one that
        // ends the feed before its head would leave out what lies between without showing it,
        // and is malformed too.
        let head = o.head("head")?;
        let checkpoint = o.opt_head("checkpoint")?;
        let more = o.bool("more")?;
        if checkpoint.is_some_and(|checkpoint| checkpoint.seq > head.seq)
            || (!more && head.seq > scanned_through)
        {
            return Err(bad(
                "Dispatch wire 7.4.4: a feed page's checkpoint is after its head, or the page ends the feed before its head",
            ));
        }
        // The service's facts about an entry are checked here, once, before anything of the
        // page is kept: an inbox accepts an entry before any page shows it, so no `entry` or
        // `unreadable` item is accepted after the page's own time, which the app keeps as
        // the entry's first observation (Dispatch wire 7.4.4).
        if items.iter().any(|item| match item {
            FeedItem::Entry(entry) => entry.accepted_at > server_time_ms,
            FeedItem::Unreadable { accepted_at, .. } => *accepted_at > server_time_ms,
            _ => false,
        }) {
            return Err(bad(
                "Dispatch wire 7.4.4: a feed page shows an entry accepted after the page's time",
            ));
        }
        Ok(Self {
            server_time_ms,
            service_key,
            items,
            next,
            scanned_through,
            more,
            cursor: o.u64("cursor")?,
            head,
            checkpoint,
            freeze,
        })
    }
}

/// The answer of `PUT /v1/{id}/peers` (Dispatch wire 7.4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeersAnswer {
    /// The version the service now holds.
    pub version: u64,
    /// For an app of another identity, the version of its identity's `identity.json` the
    /// service holds.
    pub known_version: Option<u64>,
}

impl PeersAnswer {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            version: o.u64("version")?,
            known_version: o.opt_u64("known_version")?,
        })
    }
}

/// A flagged sender of `GET /v1/{id}/allow` (Dispatch wire 7.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flagged {
    /// The sender.
    pub pubky: [u8; 32],
    /// How many times it hit a rate limit.
    pub hits: u64,
}

/// A live invite code of `GET /v1/{id}/allow` (Dispatch wire 7.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InviteCodeStatus {
    /// The code's hash.
    pub code_hash: [u8; 32],
    /// When it expires, in Unix milliseconds.
    pub expires_at: u64,
    /// The most uses.
    pub max_uses: u64,
    /// The uses so far.
    pub uses: u64,
    /// The app that registered it.
    pub written_by: [u8; 16],
}

/// The answer of `GET /v1/{id}/allow` (Dispatch wire 7.4.6).
#[derive(Clone, Debug, PartialEq)]
pub struct AllowList {
    /// Peers with at least one admission reason, in encoded Pubky ID order.
    pub peers: Vec<PeerEntry>,
    /// The deny list.
    pub deny: Vec<[u8; 32]>,
    /// Senders that hit their own rate limits at least `flag_after` times. The list is
    /// empty when the service's `flag_after` is 0 (Dispatch wire 9.4).
    pub flagged: Vec<Flagged>,
    /// The live invite codes.
    pub invite_codes: Vec<InviteCodeStatus>,
}

pub(crate) struct ObservedAllowList {
    pub(crate) list: AllowList,
    pub(crate) position: Option<Position>,
    pub(crate) at_ms: u64,
}

impl AllowList {
    pub(crate) fn kept_peers(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.peers
            .iter()
            .filter(|peer| peer.kept)
            .map(|peer| peer.pubky)
    }

    /// Every list is required (Dispatch wire 7.4.6): an answer missing one is malformed, so
    /// a missing `flagged` never reads as no flagged sender.
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        let rows = o.required_list("peers")?;
        if !rows
            .iter()
            .map(|row| row["pubky"].as_str())
            .is_sorted_by(|a, b| a < b)
        {
            return Err(bad("Dispatch wire 7.4.6: peers must be unique and ordered"));
        }
        let peers = rows
            .iter()
            .map(|row| {
                PeerEntry::from_value(row).map_err(|_| bad("Dispatch wire 7.4.6: invalid peer"))
            })
            .collect::<Result<_, _>>()?;
        let flagged = o
            .required_objects("flagged")?
            .into_iter()
            .map(|f| {
                Ok(Flagged {
                    pubky: f.pubky("pubky")?,
                    hits: f.u64("hits")?,
                })
            })
            .collect::<Result<_, ClientError>>()?;
        let invite_codes = o
            .required_objects("invite_codes")?
            .into_iter()
            .map(|i| {
                Ok(InviteCodeStatus {
                    code_hash: i.b64n("code_hash")?,
                    expires_at: i.time("expires_at")?,
                    max_uses: i.u64("max_uses")?,
                    uses: i.u64("uses")?,
                    written_by: i.app_id("written_by")?,
                })
            })
            .collect::<Result<_, ClientError>>()?;
        Ok(Self {
            peers,
            deny: o.required_each("deny", read::pubky)?,
            flagged,
            invite_codes,
        })
    }
}

/// The answer of `POST /v1/{id}/connect` (Dispatch wire 7.4.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectAnswer {
    /// Always `true`: the request is pending, or was answered as if it were.
    pub pending: bool,
    /// The version of the caller's identity's `identity.json` the service holds.
    pub known_version: Option<u64>,
}

impl ConnectAnswer {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            pending: o.bool("pending")?,
            known_version: o.opt_u64("known_version")?,
        })
    }
}

/// A pending connect request (Dispatch wire 7.4.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectRequest {
    /// The sender.
    pub pubky: [u8; 32],
    /// When it asked, in Unix milliseconds.
    pub at: u64,
}

/// The answer of `GET /v1/{id}/connect` (Dispatch wire 7.4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectList {
    /// The requests, oldest first.
    pub requests: Vec<ConnectRequest>,
    /// The cap that applies.
    pub max_pending: u64,
    /// Whether the list is full.
    pub full: bool,
}

impl ConnectList {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            requests: o
                .required_objects("requests")?
                .into_iter()
                .map(|r| {
                    Ok(ConnectRequest {
                        pubky: r.pubky("pubky")?,
                        at: r.time("at")?,
                    })
                })
                .collect::<Result<_, ClientError>>()?,
            max_pending: o.u64("max_pending")?,
            full: o.bool("full")?,
        })
    }
}

/// One entry of a claim (Dispatch wire 7.4.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimEntryItem {
    /// The claim's step before it, the operation's `expected_step`.
    pub step: u64,
    /// The operation's `seq`.
    pub seq: u64,
    /// The signed operation; the reader checks it (Dispatch wire 6.2).
    pub op: SignedDoc,
    /// Its transition proof; the reader checks it (Dispatch wire 6.5).
    pub proof: SignedDoc,
}

/// The answer of `GET /v1/{id}/claims/{claim_key}` (Dispatch wire 7.4.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimAnswer {
    /// The claim view.
    pub claim: ClaimView,
    /// The entries; none for a tombstone.
    pub entries: Vec<ClaimEntryItem>,
}

impl ClaimAnswer {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        let claim = o
            .get("claim")
            .ok_or_else(|| bad("Dispatch wire 7.4.8: the answer has no claim"))?;
        Ok(Self {
            claim: ClaimView::from_value(claim)?,
            entries: o
                .required_objects("entries")?
                .into_iter()
                .map(|e| {
                    Ok(ClaimEntryItem {
                        step: e.u64("step")?,
                        seq: e.u64("seq")?,
                        op: e.doc("op")?,
                        proof: e.doc("proof")?,
                    })
                })
                .collect::<Result<_, ClientError>>()?,
        })
    }
}

/// A page of `GET /v1/{id}/claims` (Dispatch wire 7.4.8).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClaimPage {
    /// The claims' views, tombstones included, by key.
    pub claims: Vec<ClaimView>,
    /// The newest `seq` when the page was read.
    pub seq: u64,
    /// The key to pass as `after` for the next page; `None` on the last page.
    pub next: Option<[u8; 32]>,
    /// `Dispatch-Head` of the answer the page came with, verified with the service key, which
    /// every own app's answer carries (Dispatch wire 7.1). Not in the body.
    pub head: SignedHead,
}

impl ClaimPage {
    pub(crate) fn read(o: Obj<'_>, head: SignedHead) -> Result<Self, ClientError> {
        Ok(Self {
            claims: o.required_each("claims", |view| ClaimView::from_value(view).ok())?,
            seq: o.u64("seq")?,
            next: o.nullable_b64n("next")?,
            head,
        })
    }
}

/// A record view of `GET /v1/{id}/records` (Dispatch wire 7.4.9). Readers take nothing from
/// it on trust: the writer, the version, `deleted` and the content come from the checks of
/// Dispatch wire 6.2 on `op`, `proof` and `cert`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedRecordView {
    /// The record key.
    pub key: [u8; 32],
    /// The collection ID.
    pub collection: [u8; 32],
    /// The policy's read scope.
    pub read_scope: String,
    /// The policy's write scopes.
    pub write_scopes: Vec<String>,
    /// The current version's generation.
    pub generation: u64,
    /// The current version.
    pub version: u64,
    /// The write's `seq`.
    pub seq: u64,
    /// The current write's application at the service (Dispatch wire 6.3): at its version
    /// for a write a batch applied, the `upload` transition's for one taken from a recovery
    /// upload.
    pub revision: ApplicationRef,
    /// Whether the current write is a delete.
    pub deleted: bool,
    /// The writer.
    pub writer: [u8; 16],
    /// The `record.put` that wrote the current version, with its sealed value.
    pub op: SignedDoc,
    /// Whether uploads after a provider loss conflict with it.
    pub divergent: bool,
    /// The transition proof that gives this version; absent for a record taken from a
    /// recovery upload.
    pub proof: Option<SignedDoc>,
    /// The writer's certificate the service checked the write against.
    pub cert: SignedDoc,
}

impl SharedRecordView {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            key: o.b64n("key")?,
            collection: o.b64n("collection")?,
            read_scope: o.string("read_scope")?,
            write_scopes: o.required_each("write_scopes", read::string)?,
            generation: o.u64("generation")?,
            version: o.u64("version")?,
            seq: o.u64("seq")?,
            revision: {
                let shown = o.object("revision")?;
                let revision = ApplicationRef {
                    generation: shown.u64("generation")?,
                    seq: shown.u64("seq")?,
                    item_hash: shown.b64n("item_hash")?,
                };
                revision
                    .check()
                    .map_err(|e| ClientError::InvalidResponse(e.to_string()))?;
                revision
            },
            deleted: o.bool("deleted")?,
            writer: o.app_id("writer")?,
            op: o.doc("op")?,
            divergent: o.opt_bool("divergent")?.unwrap_or(false),
            proof: o.opt_doc("proof")?,
            cert: o.doc("cert")?,
        })
    }
}

/// The answer of `GET /v1/{id}/records/{key}` (Dispatch wire 7.4.9): the record view and the
/// head it came with.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordAnswer {
    /// The record's view: its current write as of `head`.
    pub view: SharedRecordView,
    /// `Dispatch-Head`, verified with the service key, which every own app's answer carries
    /// (Dispatch wire 7.1): what the view is current at (Dispatch spec 10.3).
    pub head: SignedHead,
}

/// A page of `GET /v1/{id}/records?collection=` (Dispatch wire 7.4.9).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordPage {
    /// The current records the caller may read, deleted ones left out.
    pub records: Vec<SharedRecordView>,
    /// The newest `seq` when the page was read.
    pub seq: u64,
    /// The key to pass as `after` for the next page; `None` on the last page.
    pub next: Option<[u8; 32]>,
    /// `Dispatch-Head` of the answer the page came with, verified with the service key, which
    /// every own app's answer carries (Dispatch wire 7.1): its generation is the one `seq`
    /// counts in (Dispatch spec 10.3). Not in the body.
    pub head: SignedHead,
}

impl RecordPage {
    pub(crate) fn read(o: Obj<'_>, head: SignedHead) -> Result<Self, ClientError> {
        Ok(Self {
            records: o
                .required_objects("records")?
                .into_iter()
                .map(SharedRecordView::read)
                .collect::<Result<_, _>>()?,
            seq: o.u64("seq")?,
            next: o.opt_b64n("next")?,
            head,
        })
    }
}

/// A current app of a directory (Dispatch wire 7.4.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryApp {
    /// The App ID.
    pub app_id: [u8; 16],
    /// Its app record, verified for the account's identity.
    pub record: AppRecord,
    /// Its current receive key record, verified with the record's certificate.
    pub receive_key: Option<ReceiveKeyRecord>,
}

/// The answer of `GET /v1/{id}/directory` (Dispatch wire 7.4.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    /// The newest `identity.json` the service holds, verified with the account's identity.
    pub identity: IdentityDoc,
    /// The current apps.
    pub apps: Vec<DirectoryApp>,
    /// Changes whenever the directory changes.
    pub directory_version: u64,
    /// Changes when an app becomes reachable or stops being reachable.
    pub apps_version: u64,
    /// For an app of another identity, the version of its identity's `identity.json` the
    /// service holds.
    pub known_version: Option<u64>,
    /// The App IDs of the entries left out of `apps`: a record or receive key record that
    /// doesn't verify. A sender skips those apps and uses the others (Dispatch spec 8.1).
    pub skipped: Vec<[u8; 16]>,
}

/// One part of the app's own directory entry.
#[derive(Clone, Debug, Default)]
pub(crate) enum EntryPart<T> {
    /// It is there and verifies.
    Verified(T),
    /// It is there and doesn't verify.
    Unreadable,
    /// It isn't there.
    #[default]
    Missing,
}

impl<T> EntryPart<T> {
    fn read(verified: Result<T, ClientError>) -> Self {
        verified.map_or(Self::Unreadable, Self::Verified)
    }

    pub(crate) fn verified(&self) -> Option<&T> {
        match self {
            Self::Verified(part) => Some(part),
            Self::Unreadable | Self::Missing => None,
        }
    }

    pub(crate) fn into_verified(self) -> Option<T> {
        match self {
            Self::Verified(part) => Some(part),
            Self::Unreadable | Self::Missing => None,
        }
    }

    pub(crate) fn is_unreadable(&self) -> bool {
        matches!(self, Self::Unreadable)
    }
}

/// The app's own entry in its directory (Dispatch wire 7.4.10), each part read by itself: one
/// that verifies counts whatever the other is, and is never written over unread (Dispatch
/// spec 4.2). Without an entry both parts are missing.
#[derive(Clone, Debug, Default)]
pub(crate) struct OwnEntry {
    /// The app's record, which every entry has: one without it doesn't verify.
    pub(crate) record: EntryPart<AppRecord>,
    /// The time the record names, also when it doesn't verify.
    pub(crate) record_ms: Option<u64>,
    /// The current receive key record, read with the certificate of the record beside it, or
    /// with the one the app presents when that record doesn't verify.
    pub(crate) receive_key: EntryPart<ReceiveKeyRecord>,
    /// The number the receive key record names, also when it doesn't verify.
    pub(crate) key_n: Option<u64>,
}

impl OwnEntry {
    /// Whether the entry as a whole verifies, or there is none.
    pub(crate) fn verifies(&self) -> bool {
        !self.record.is_unreadable() && !self.receive_key.is_unreadable()
    }

    fn read(a: &Obj<'_>, cert: &AppCert, account: &[u8; 32]) -> Self {
        let record = EntryPart::read(Directory::read_record(a, cert.app_id(), account));
        let record_ms = a
            .doc("record")
            .and_then(|signed| Ok(signed.peek::<AppRecordBody>()?.updated_at))
            .ok();
        let cert = record.verified().map_or(cert, AppRecord::cert);
        let signed = a.opt_doc("receive_key");
        let key_n = signed
            .as_ref()
            .ok()
            .and_then(|s| receive_key_n(s.as_ref()?));
        let receive_key = match signed {
            Ok(None) => EntryPart::Missing,
            Ok(Some(signed)) => {
                EntryPart::read(ReceiveKeyRecord::verify(&signed, cert).map_err(ClientError::from))
            }
            Err(_) => EntryPart::Unreadable,
        };
        Self {
            record,
            record_ms,
            receive_key,
            key_n,
        }
    }
}

/// The number the receive key record `signed` names, whether or not it verifies.
pub(crate) fn receive_key_n(signed: &SignedDoc) -> Option<u64> {
    ReceiveKeyRecord::check_size(signed).ok()?;
    Some(signed.peek::<ReceiveKeyBody>().ok()?.n)
}

/// An answer of the app's own directory (Dispatch wire 7.4.10), with the signed head it
/// must carry (Dispatch wire 7.1).
pub(crate) struct OwnDirectory {
    /// The directory.
    pub(crate) directory: Directory,
    /// The signed head the answer carried (Dispatch wire 7.1).
    pub(crate) head: SignedHead,
    /// The app's own entry.
    pub(crate) entry: Box<OwnEntry>,
}

impl Directory {
    /// Read a directory. One that names an App ID twice is refused whole (Dispatch wire
    /// 7.4.10 "Each App ID once"). With `own`, the certificate the reading app presents, also
    /// that app's entry, part by part.
    pub(crate) fn read(
        o: Obj<'_>,
        account: &[u8; 32],
        own: Option<&AppCert>,
    ) -> Result<(Self, OwnEntry), ClientError> {
        let identity = IdentityDoc::verify(&o.doc("identity")?, account)?;
        let mut apps: Vec<DirectoryApp> = Vec::new();
        let mut skipped: Vec<[u8; 16]> = Vec::new();
        let mut own_entry = OwnEntry::default();
        let mut seen = std::collections::HashSet::new();
        for a in o.required_objects("apps")? {
            // An entry without an App ID that reads can't be named; it is left out.
            let Ok(app_id) = a.app_id("app_id") else {
                continue;
            };
            if !seen.insert(app_id) {
                return Err(bad(
                    "Dispatch wire 7.4.10: a directory names an App ID twice",
                ));
            }
            if let Some(cert) = own.filter(|cert| cert.app_id() == app_id) {
                own_entry = OwnEntry::read(&a, cert, account);
            }
            match Self::read_app(&a, app_id, account) {
                Ok(app) => apps.push(app),
                Err(_) => skipped.push(app_id),
            }
        }
        let directory = Self {
            identity,
            apps,
            skipped,
            directory_version: o.u64("directory_version")?,
            apps_version: o.u64("apps_version")?,
            known_version: o.opt_u64("known_version")?,
        };
        Ok((directory, own_entry))
    }

    /// One app of the directory, its record verified for `account` and its receive key
    /// record with the record's certificate (Dispatch spec 8.1).
    fn read_app(
        a: &Obj<'_>,
        app_id: [u8; 16],
        account: &[u8; 32],
    ) -> Result<DirectoryApp, ClientError> {
        let record = Self::read_record(a, app_id, account)?;
        let receive_key = match a.opt_doc("receive_key")? {
            None => None,
            Some(signed) => Some(ReceiveKeyRecord::verify(&signed, record.cert())?),
        };
        Ok(DirectoryApp {
            app_id,
            record,
            receive_key,
        })
    }

    fn read_record(
        a: &Obj<'_>,
        app_id: [u8; 16],
        account: &[u8; 32],
    ) -> Result<AppRecord, ClientError> {
        let record = AppRecord::verify(&a.doc("record")?, account)?;
        if record.cert().app_id() != app_id {
            return Err(bad(
                "Dispatch wire 7.4.10: an app record of another App ID than it is listed under",
            ));
        }
        Ok(record)
    }
}

/// A key bundle part the service stores for the app (Dispatch wire 7.4.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBundle {
    /// The key bundle; the app reads it by the rules of Dispatch wire 3.5 "Reading".
    pub bundle: KeyBundle,
    /// The `seq` of its `key_bundle.put`.
    pub seq: u64,
    /// Its first data epoch.
    pub first_epoch: u64,
    /// Its last data epoch.
    pub last_epoch: u64,
}

/// The answer of `GET /v1/{id}/apps/{app_id}/keys` (Dispatch wire 7.4.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysAnswer {
    /// The parts, ordered by `first_epoch`.
    pub bundles: Vec<StoredBundle>,
}

impl KeysAnswer {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            bundles: o
                .required_objects("bundles")?
                .into_iter()
                .map(|b| {
                    let bundle = b
                        .get("bundle")
                        .and_then(|value| serde_json::from_value(value.clone()).ok())
                        .ok_or_else(|| bad("Dispatch wire 7.4.11: a key bundle doesn't read"))?;
                    Ok(StoredBundle {
                        bundle,
                        seq: b.u64("seq")?,
                        first_epoch: b.u64("first_epoch")?,
                        last_epoch: b.u64("last_epoch")?,
                    })
                })
                .collect::<Result<_, ClientError>>()?,
        })
    }
}

/// The body of `PUT /v1/{id}/push` (Dispatch wire 8.1). Its `Debug` shows the relay and how
/// many handles, never the handles.
#[derive(Clone, PartialEq, Eq)]
pub struct PushSetting {
    /// The relay URL: `https://` on port 443, with no user info.
    pub relay_url: String,
    /// The handles, at most 8, one per device; empty when starting a registration.
    pub handles: Vec<String>,
    /// The push key of the registration whose handles this sets; `None` to start one.
    pub push_key: Option<[u8; 32]>,
    /// On a start only: the push key of the registration it replaces.
    pub replaces: Option<[u8; 32]>,
}

impl std::fmt::Debug for PushSetting {
    // The handles reach the device through the relay: they stay out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushSetting")
            .field("relay_url", &self.relay_url)
            .field("handles", &self.handles.len())
            .field("push_key", &self.push_key.is_some())
            .field("replaces", &self.replaces.is_some())
            .finish()
    }
}

impl PushSetting {
    pub(crate) fn to_json(&self) -> Vec<u8> {
        let mut body = Map::new();
        body.insert("relay_url".into(), json!(self.relay_url));
        body.insert("handles".into(), json!(self.handles));
        if let Some(key) = &self.push_key {
            body.insert("push_key".into(), json!(b64(key)));
        }
        if let Some(key) = &self.replaces {
            body.insert("replaces".into(), json!(b64(key)));
        }
        Value::Object(body).to_string().into_bytes()
    }
}

/// The answer of `PUT /v1/{id}/push` (Dispatch wire 8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushAnswer {
    /// The relay URL.
    pub relay_url: String,
    /// The number of handles kept.
    pub handles: u64,
    /// The registration's push key.
    pub push_key: [u8; 32],
}

impl PushAnswer {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            relay_url: o.string("relay_url")?,
            handles: o.u64("handles")?,
            push_key: o.b64n("push_key")?,
        })
    }
}

/// An open attempt of an app (Dispatch wire 7.4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAttempt {
    /// The claim key.
    pub claim_key: [u8; 32],
    /// The attempt ID.
    pub attempt_id: [u8; 16],
    /// `open` or `unknown`.
    pub outcome: String,
}

/// A key bundle part's epoch range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochRange {
    /// The first data epoch.
    pub first: u64,
    /// The last data epoch.
    pub last: u64,
}

/// An app's status in `GET /v1/{id}/apps` (Dispatch wire 7.4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppStatus {
    /// The App ID.
    pub app_id: [u8; 16],
    /// Whether it is current.
    pub current: bool,
    /// When the service last saw it.
    pub last_seen: Option<u64>,
    /// When it was revoked.
    pub revoked_at: Option<u64>,
    /// When it departed.
    pub departed_at: Option<u64>,
    /// A departure whose rotation isn't done.
    pub awaiting_rotation: bool,
    /// Its open attempts.
    pub open_attempts: Vec<OpenAttempt>,
    /// Inbox entries targeting it that it hasn't read.
    pub unread_entries: u64,
    /// Of those, the ones it is the only current target of.
    pub sole_target_unread: u64,
    /// The document hash of the certificate the app record the service holds carries.
    pub record_cert: Option<[u8; 32]>,
    /// When the service took that record.
    pub record_at: Option<u64>,
    /// The certificate the newest `identity.json` lists for it, as the service shows it. Not
    /// checked here: a reader takes it only once the identity key verifies it and its hash is
    /// the listed one. `None` when the service holds none, or shows one that doesn't read.
    pub listed_cert: Option<SignedDoc>,
    /// Marked lagging.
    pub lagging: bool,
    /// The newest data epoch through which the app holds every scope key.
    pub keys_through: Option<u64>,
    /// A pending full-bundle request.
    pub full_bundle_requested: Option<u64>,
    /// The epoch range of each key bundle part the service stores for it, in order.
    pub bundle_ranges: Vec<EpochRange>,
    /// The expiry of the certificate the service checks the app against.
    pub cert_expires_at: Option<u64>,
}

impl AppStatus {
    fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        let bundle_ranges = o
            .required_list("bundle_ranges")?
            .iter()
            .map(|range| match range.as_array().map(Vec::as_slice) {
                Some([first, last]) => Some(EpochRange {
                    first: first.as_u64()?,
                    last: last.as_u64()?,
                }),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("Dispatch wire 7.4.12: a bundle range isn't two integers"))?;
        Ok(Self {
            app_id: o.app_id("app_id")?,
            current: o.bool("current")?,
            last_seen: o.opt_time("last_seen")?,
            revoked_at: o.opt_time("revoked_at")?,
            departed_at: o.opt_time("departed_at")?,
            awaiting_rotation: o.opt_bool("awaiting_rotation")?.unwrap_or(false),
            // Required: a missing list never reads as no open or `unknown` attempt, the
            // condition for purging a revoked app (Dispatch wire 9.1).
            open_attempts: o
                .required_objects("open_attempts")?
                .into_iter()
                .map(|a| {
                    Ok(OpenAttempt {
                        claim_key: a.b64n("claim_key")?,
                        attempt_id: a.b64n("attempt_id")?,
                        outcome: a.string("outcome")?,
                    })
                })
                .collect::<Result<_, ClientError>>()?,
            unread_entries: o.opt_u64("unread_entries")?.unwrap_or(0),
            sole_target_unread: o.opt_u64("sole_target_unread")?.unwrap_or(0),
            record_cert: o.opt_b64n("record_cert")?,
            record_at: o.opt_time("record_at")?,
            // One that doesn't read counts as none, never as a malformed answer: a recovery
            // with the key alone reads this answer (Dispatch wire 7.4.12, spec 12.8).
            listed_cert: o.opt_doc("listed_cert").unwrap_or_default(),
            lagging: o.opt_bool("lagging")?.unwrap_or(false),
            keys_through: o.opt_u64("keys_through")?,
            full_bundle_requested: o.opt_time("full_bundle_requested")?,
            bundle_ranges,
            cert_expires_at: o.opt_time("cert_expires_at")?,
        })
    }
}

/// A recovery in progress, in `GET /v1/{id}/apps` (Dispatch wire 7.4.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryState {
    /// The lost generation.
    pub recovery_from: u64,
    /// When the recovery was declared.
    pub declared_at: u64,
    /// Whether admission is still staged.
    pub admission_staged: bool,
}

/// The answer of `GET /v1/{id}/apps` (Dispatch wire 7.4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppsAnswer {
    /// Every app the service knows or `identity.json` lists.
    pub apps: Vec<AppStatus>,
    /// The recovery in progress, if any.
    pub recovery: Option<RecoveryState>,
    /// The generations whose service keys `identity.json` keeps, ascending; the answer
    /// leaves the member out when there are none.
    pub proof_generations: Vec<u64>,
    /// The newest `identity.json` the service holds, as signed.
    pub identity: Option<SignedDoc>,
    /// The service time the answer is signed at (`Dispatch-Server-Time`, Dispatch wire 7.1).
    pub server_time: u64,
}

impl AppsAnswer {
    pub(crate) fn read(o: Obj<'_>, server_time: u64) -> Result<Self, ClientError> {
        let recovery = match o.get("recovery") {
            None => None,
            Some(value) => {
                let r = Obj::of(value, "Dispatch wire 7.4.12: the recovery")?;
                Some(RecoveryState {
                    recovery_from: r.u64("recovery_from")?,
                    declared_at: r.time("declared_at")?,
                    admission_staged: r.bool("admission_staged")?,
                })
            }
        };
        Ok(Self {
            apps: o
                .required_objects("apps")?
                .into_iter()
                .map(AppStatus::read)
                .collect::<Result<_, _>>()?,
            recovery,
            proof_generations: o.opt_each("proof_generations", read::int)?,
            identity: o.opt_doc("identity")?,
            server_time,
        })
    }
}

/// The answer of the public read `GET /v1/{id}/identity` (Dispatch wire 7.4.15). It binds no
/// request, so it may be an earlier answer sent again (Dispatch wire 7.1 "Identical
/// requests"): it shows what the identity key signed, and nothing about the account now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    /// The time the service signed for this answer, in Unix milliseconds.
    server_time_ms: u64,
    /// The newest `identity.json` the service holds, verified with the account's identity.
    pub identity: IdentityDoc,
    /// The freeze while the account is frozen, verified with the account's identity.
    pub freeze: Option<Freeze>,
}

impl PublicIdentity {
    /// The verified service time for this public response, in Unix milliseconds. A reader
    /// caching the document measures its age from the earlier of this time and its request
    /// start (Dispatch wire 3.3).
    pub fn server_time_ms(&self) -> u64 {
        self.server_time_ms
    }

    pub(crate) fn read(
        o: Obj<'_>,
        account: &[u8; 32],
        server_time_ms: u64,
    ) -> Result<Self, ClientError> {
        let freeze = match o.opt_doc("freeze")? {
            None => None,
            Some(signed) => Some(Freeze::verify(&signed, account)?),
        };
        Ok(Self {
            identity: IdentityDoc::verify(&o.doc("identity")?, account)?,
            freeze,
            server_time_ms,
        })
    }
}

/// The answer of `PUT /v1/{id}/handover` (Dispatch wire 7.4.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoverStored {
    /// The target app.
    pub app_id: [u8; 16],
    /// The number of parts stored.
    pub parts: u64,
}

impl HandoverStored {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            app_id: o.app_id("app_id")?,
            parts: o.u64("parts")?,
        })
    }
}

/// The answer of `GET /v1/{id}/handover`: the body of the `PUT` the Dispatch holds (Dispatch wire
/// 7.4.17). The target checks it as Dispatch wire 3.12 says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHandover {
    /// The target app.
    pub app_id: [u8; 16],
    /// The hand-over.
    pub handover: SignerHandover,
}

impl StoredHandover {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        let handover = o
            .get("handover")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .ok_or_else(|| bad("Dispatch wire 7.4.17: the hand-over doesn't read"))?;
        Ok(Self {
            app_id: o.app_id("app_id")?,
            handover,
        })
    }

    /// The `PUT` body: `{ "app_id", "handover": { "envelopes", "sig" } }`.
    pub(crate) fn to_json(&self) -> Result<Vec<u8>, ClientError> {
        let handover = serde_json::to_value(&self.handover)
            .map_err(|_| ClientError::Usage("the hand-over can't be written".into()))?;
        Ok(json!({
            "app_id": pubky_dispatch_core::enc::zbase32_encode(&self.app_id),
            "handover": handover,
        })
        .to_string()
        .into_bytes())
    }
}

/// An uploaded operation of `POST /v1/{id}/recovery/upload` (Dispatch wire 7.4.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadedOp {
    /// The signed operation, with its sealed value.
    pub op: SignedDoc,
    /// Its writer's certificate.
    pub cert: SignedDoc,
    /// The old service's transition proof, if the app holds it.
    pub proof: Option<SignedDoc>,
}

/// The lists of a recovery upload (Dispatch wire 7.4.14).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadLists {
    /// Kept peers, only from an app with `lists.manage`: `None` leaves them out. Any, an empty
    /// list included, ends staged admission (Dispatch spec 12.6 step 2).
    pub kept: Option<Vec<[u8; 32]>>,
    /// Deny entries, from an app with `lists.read` or `lists.manage`.
    pub deny: Vec<[u8; 32]>,
}

/// The body of `POST /v1/{id}/recovery/upload` (Dispatch wire 7.4.14).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryUpload {
    /// An `identity.json` of the lost generation, after a provider loss.
    pub lost_identity: Option<SignedDoc>,
    /// `record.put` operations with their sealed values.
    pub records: Vec<UploadedOp>,
    /// Claim entries.
    pub claims: Vec<UploadedOp>,
    /// The old service's heads.
    pub heads: Vec<SignedHead>,
    /// The old service's transition proofs.
    pub proofs: Vec<SignedDoc>,
    /// The admission lists, if the app uploads them.
    pub lists: Option<UploadLists>,
}

impl RecoveryUpload {
    pub(crate) fn to_json(&self) -> Vec<u8> {
        let op = |u: &UploadedOp| {
            let mut m = Map::new();
            m.insert("op".into(), json!(u.op));
            m.insert("cert".into(), json!(u.cert));
            if let Some(proof) = &u.proof {
                m.insert("proof".into(), json!(proof));
            }
            Value::Object(m)
        };
        let mut body = Map::new();
        if let Some(doc) = &self.lost_identity {
            body.insert("lost_identity".into(), json!(doc));
        }
        body.insert(
            "records".into(),
            Value::Array(self.records.iter().map(op).collect()),
        );
        body.insert(
            "claims".into(),
            Value::Array(self.claims.iter().map(op).collect()),
        );
        body.insert(
            "heads".into(),
            Value::Array(self.heads.iter().map(SignedHead::to_value).collect()),
        );
        body.insert("proofs".into(), json!(self.proofs));
        if let Some(lists) = &self.lists {
            let ids = |keys: &[[u8; 32]]| keys.iter().map(pubky_id).collect::<Vec<_>>();
            let mut members = Map::new();
            if let Some(kept) = &lists.kept {
                members.insert("kept".into(), json!(ids(kept)));
            }
            members.insert("deny".into(), json!(ids(&lists.deny)));
            body.insert("lists".into(), Value::Object(members));
        }
        Value::Object(body).to_string().into_bytes()
    }
}

/// What a recovery upload changed (Dispatch wire 7.4.14).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadChanges {
    /// Records filled in.
    pub records: Vec<[u8; 32]>,
    /// Records made divergent.
    pub divergent: Vec<[u8; 32]>,
    /// Claims filled in.
    pub claims: Vec<[u8; 32]>,
    /// Claims made divergent.
    pub divergent_claims: Vec<[u8; 32]>,
    /// Uploads without a verifiable proof.
    pub unverified: u64,
    /// Removed apps' operations without a proof meeting their cutoffs (Dispatch wire 7.4.14).
    pub distrusted: u64,
    /// Claim entries the writer rules refused.
    pub refused: u64,
    /// Heads taken.
    pub heads: u64,
    /// Whether the lists changed.
    pub lists: bool,
}

impl UploadChanges {
    pub(crate) fn read(o: Obj<'_>) -> Result<Self, ClientError> {
        Ok(Self {
            records: o.required_each("records", read::b64_32)?,
            divergent: o.required_each("divergent", read::b64_32)?,
            claims: o.required_each("claims", read::b64_32)?,
            divergent_claims: o.required_each("divergent_claims", read::b64_32)?,
            // Every member is required, as the wire's answer lists them (7.4.14) and the
            // core's `UploadChanges` reads them.
            unverified: o.u64("unverified")?,
            distrusted: o.u64("distrusted")?,
            refused: o.u64("refused")?,
            heads: o.u64("heads")?,
            lists: o.bool("lists")?,
        })
    }
}

/// The answer of `POST /v1/{id}/recovery/upload` (Dispatch wire 7.4.14), whose members depend
/// on where the account stands: after a provider loss `result`, `proof` and `head`; at a
/// staged service `heads` and `proofs`; after a published move also `merged` and `head`.
#[derive(Clone, Debug, PartialEq)]
pub struct UploadAnswer {
    /// What the upload changed, after a provider loss.
    pub result: Option<UploadChanges>,
    /// The `upload` transition's proof, verified with the pinned key.
    pub proof: Option<TransitionProof>,
    /// The newest head, verified with the pinned key.
    pub head: Option<SignedHead>,
    /// The heads counted.
    pub heads: Option<u64>,
    /// The proofs kept or checked.
    pub proofs: Option<u64>,
    /// What merged, after a published move.
    pub merged: Option<UploadChanges>,
}

impl UploadAnswer {
    /// The counts and changes; the proof and the head are the caller's to verify.
    pub(crate) fn read_counts(o: Obj<'_>) -> Result<Self, ClientError> {
        let changes = |name: &str| match o.get(name) {
            None => Ok(None),
            Some(_) => UploadChanges::read(o.object(name)?).map(Some),
        };
        Ok(Self {
            result: changes("result")?,
            proof: None,
            head: None,
            heads: o.opt_u64("heads")?,
            proofs: o.opt_u64("proofs")?,
            merged: changes("merged")?,
        })
    }
}

#[cfg(test)]
mod tests {
    mod future;

    use super::*;
    use ed25519_dalek::SigningKey;
    use pubky_dispatch_core::chain::{ChainTip, ZERO_HASH};
    use pubky_dispatch_core::enc::zbase32_encode;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey, ReceiveKey};
    use pubky_dispatch_core::records::{AppRecordBody, IdentityBody, IdentityPolicy, Inbox};
    use pubky_dispatch_core::time::rfc3339;

    const ACCOUNT_SECRET: [u8; 32] = [1; 32];
    const AT: u64 = 1_767_225_600_000;

    fn account() -> [u8; 32] {
        IdentityKey::from_secret(ACCOUNT_SECRET).public()
    }

    /// `read` takes `valid`, and refuses it as malformed with the member at `pointer`
    /// missing and with it `null`.
    fn requires(valid: &Value, pointer: &str, read: impl Fn(&Value) -> Result<(), ClientError>) {
        read(valid).unwrap_or_else(|error| panic!("{pointer}: the valid form: {error:?}"));
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        for null in [false, true] {
            let mut value = valid.clone();
            let object = value.pointer_mut(parent).unwrap().as_object_mut().unwrap();
            if null {
                object.insert(member.into(), Value::Null);
            } else {
                object.remove(member);
            }
            let read = read(&value);
            assert!(
                matches!(read, Err(ClientError::InvalidResponse(_))),
                "{pointer} (null: {null}): {read:?}"
            );
        }
    }

    fn head_value() -> Value {
        let tip = ChainTip {
            generation: 1,
            seq: 9,
            chain_hash: ZERO_HASH,
        };
        SignedHead::sign(&SigningKey::from_bytes(&[5; 32]), &account(), &tip).to_value()
    }

    fn doc_value() -> Value {
        json!({ "body": "e30", "sig": "AA" })
    }

    fn record_view() -> Value {
        json!({
            "key": b64(&[1; 32]), "collection": b64(&[2; 32]), "read_scope": "scope-a",
            "write_scopes": ["scope-a"], "generation": 1, "version": 1, "seq": 3,
            "deleted": false, "writer": zbase32_encode(&[3; 16]), "op": doc_value(),
            "cert": doc_value(),
            "revision": { "generation": 1, "seq": 3, "item_hash": b64(&[4; 32]) }
        })
    }

    fn app_status() -> Value {
        json!({
            "app_id": zbase32_encode(&[3; 16]), "current": false,
            "open_attempts": [
                { "claim_key": b64(&[4; 32]), "attempt_id": b64(&[5; 16]), "outcome": "unknown" }
            ],
            "bundle_ranges": [[1, 2]]
        })
    }

    fn apps_answer() -> Value {
        json!({ "apps": [app_status()], "identity": null, "recovery": null })
    }

    fn read_apps(value: &Value) -> Result<AppsAnswer, ClientError> {
        AppsAnswer::read(Obj::of(value, "apps")?, AT)
    }

    fn allow_answer() -> Value {
        serde_json::json!({
            "peers": [], "deny": [], "flagged": [], "invite_codes": []
        })
    }

    #[test]
    fn test_upload_changes_require_every_member() {
        // The wire's answer lists every member (Dispatch wire 7.4.14), as core's reader reads
        // them: a count left out is malformed, not 0.
        let changes = pubky_dispatch_core::recovery::UploadChanges::default().to_value();
        let full = serde_json::json!({ "result": changes });
        assert!(UploadAnswer::read_counts(Obj::of(&full, "answer").unwrap()).is_ok());
        for member in ["unverified", "distrusted", "refused", "heads", "lists"] {
            let mut answer = full.clone();
            answer["result"].as_object_mut().unwrap().remove(member);
            assert!(
                UploadAnswer::read_counts(Obj::of(&answer, "answer").unwrap()).is_err(),
                "{member}"
            );
        }
    }

    #[test]
    fn test_allow_list_reads_every_list() {
        let value = allow_answer();
        let list = AllowList::read(Obj::of(&value, "allow").unwrap()).unwrap();
        assert!(list.flagged.is_empty() && list.deny.is_empty());
    }

    #[test]
    fn test_allow_list_missing_a_list_is_malformed() {
        for member in ["peers", "deny", "flagged", "invite_codes"] {
            let mut value = allow_answer();
            value.as_object_mut().unwrap().remove(member);
            let read = AllowList::read(Obj::of(&value, "allow").unwrap());
            assert!(
                matches!(read, Err(ClientError::InvalidResponse(_))),
                "{member}: {read:?}"
            );
            value[member] = Value::Null;
            assert!(
                AllowList::read(Obj::of(&value, "allow").unwrap()).is_err(),
                "{member}"
            );
        }
    }

    #[test]
    fn test_app_status_requires_open_attempts() {
        // A missing list never reads as "owns no open or unknown attempt", which would let a
        // signer purge a revoked app (Dispatch wire 9.1).
        requires(&apps_answer(), "/apps/0/open_attempts", |value| {
            let answer = read_apps(value)?;
            assert_eq!(answer.apps[0].open_attempts[0].outcome, "unknown");
            Ok(())
        });
    }

    #[test]
    fn test_app_status_requires_bundle_ranges() {
        requires(&apps_answer(), "/apps/0/bundle_ranges", |value| {
            let answer = read_apps(value)?;
            assert_eq!(
                answer.apps[0].bundle_ranges,
                [EpochRange { first: 1, last: 2 }]
            );
            Ok(())
        });
    }

    #[test]
    fn test_app_status_reads_a_listed_cert_or_none() {
        let read = |shown: Option<Value>| {
            let mut value = apps_answer();
            // A member this reader doesn't know is ignored (Dispatch wire 1.1).
            value["apps"][0]["a_later_member"] = json!({ "any": [1] });
            if let Some(shown) = shown {
                value["apps"][0]["listed_cert"] = shown;
            }
            let mut answer = read_apps(&value).unwrap();
            assert_eq!(answer.apps.len(), 1);
            answer.apps.remove(0).listed_cert
        };
        let signed: SignedDoc = serde_json::from_value(doc_value()).unwrap();
        assert_eq!(read(Some(doc_value())), Some(signed));
        // Absent, `null` or unreadable is none, and the answer still reads (Dispatch wire 3.13).
        assert_eq!(read(None), None);
        for unreadable in [
            Value::Null,
            json!(7),
            json!("e30"),
            json!([doc_value()]),
            json!({ "body": "e30" }),
        ] {
            assert_eq!(read(Some(unreadable.clone())), None, "{unreadable}");
        }
    }

    /// The bounds of Dispatch wire 7.1 "Answer sizes" for `GET /apps`, with every app at its
    /// limits and a certificate at its size cap: 4 MiB at 32 apps, and at 255, with every App ID
    /// one enrollment can name, within the largest answer the transport reads by default.
    #[cfg(feature = "http")]
    #[test]
    fn test_apps_answer_fits_the_transports_default_limit() {
        use pubky_dispatch_core::records::MAX_CERT_BODY_BYTES;

        let time = "2026-01-01T00:00:00.000Z";
        let status = |attempts: usize, record: Value, listed: Value, at: Value| {
            let attempt = json!({
                "claim_key": b64(&[4; 32]), "attempt_id": b64(&[5; 16]), "outcome": "unknown"
            });
            let status = json!({
                "app_id": zbase32_encode(&[3; 16]), "current": false, "last_seen": at,
                "revoked_at": time, "departed_at": at, "awaiting_rotation": false,
                "open_attempts": vec![attempt; attempts], "unread_entries": 1_000_000,
                "sole_target_unread": 1_000_000, "record_cert": record, "record_at": at,
                "listed_cert": listed, "lagging": false, "keys_through": 1,
                "full_bundle_requested": at, "bundle_ranges": [[1, 1]], "cert_expires_at": at
            });
            serde_json::to_vec(&status).unwrap().len() + 1
        };
        let cert = json!({ "body": b64(&vec![0; MAX_CERT_BODY_BYTES]), "sig": b64(&[0; 64]) });
        assert_eq!(serde_json::to_vec(&cert).unwrap().len(), 3_592);
        let app = status(1_000, json!(b64(&[6; 32])), cert, json!(time));
        // `identity.json` at its cap, and the other members.
        let rest = 262_119 + 1_024;
        assert!(32 * app + rest <= 4 << 20, "{}", 32 * app + rest);
        let purged = status(0, Value::Null, Value::Null, Value::Null);
        let largest = 255 * app + rest + 6_766 * purged;
        let limit = crate::transport::HttpConfig::default().max_response_bytes;
        assert!(largest as u64 <= limit, "{largest} of {limit}");
    }

    #[test]
    fn test_apps_answer_requires_apps() {
        requires(&apps_answer(), "/apps", |value| {
            assert_eq!(read_apps(value)?.apps.len(), 1);
            Ok(())
        });
    }

    #[test]
    fn test_apps_answer_reads_absent_proof_generations_as_none() {
        // Absent when none (Dispatch wire 7.4.12).
        let mut value = apps_answer();
        assert!(read_apps(&value).unwrap().proof_generations.is_empty());
        value["proof_generations"] = Value::Null;
        assert!(read_apps(&value).unwrap().proof_generations.is_empty());
        value["proof_generations"] = json!([1, 2]);
        assert_eq!(read_apps(&value).unwrap().proof_generations, [1, 2]);
    }

    #[test]
    fn test_entry_requires_the_redeemed_invite_hash_or_null() {
        let mut entry = json!({
            "type": "entry", "seq": 1, "entry_id": b64(&[1; 16]),
            "sender": pubky_id(&account()), "cert": doc_value(),
            "accepted_at": "2026-01-01T00:00:00.000Z", "envelope": b64(&[2]),
        });
        let parse = |value: &Value| FeedItem::read(Obj::of(value, "entry")?);
        assert!(parse(&entry).is_err());
        for invalid in [json!(4), json!("!"), json!(b64(&[1; 31]))] {
            entry["invite_code_hash"] = invalid;
            assert!(parse(&entry).is_err());
        }
        for expected in [None, Some([8; 32])] {
            entry["invite_code_hash"] = json!(expected.as_ref().map(|hash| b64(hash)));
            let Some(FeedItem::Entry(item)) = parse(&entry).unwrap() else {
                panic!("expected entry");
            };
            assert_eq!(item.invite_code_hash, expected);
        }
    }

    #[test]
    fn test_feed_page_requires_items() {
        let page = json!({
            "items": [{ "type": "missed", "seq": 4, "entries": 2 }], "next": "1:9",
            "scanned_through": 9, "more": false, "cursor": 0, "head": head_value()
        });
        requires(&page, "/items", |value| {
            let page = FeedPage::read(Obj::of(value, "feed")?, &account(), 1, [1; 32])?;
            assert_eq!(page.items.len(), 1);
            Ok(())
        });
    }

    /// Dispatch wire 7.4.4: a page that ends the feed covers its head, whether it carries a
    /// checkpoint or not; one that has more to follow may end before it. No checkpoint is
    /// after the head.
    #[test]
    fn test_feed_page_ends_the_feed_no_sooner_than_its_head() {
        let read = |head: &Value, scanned: u64, more: bool, checkpoint: Value| {
            let page = json!({
                "items": [], "next": format!("1:{scanned}"), "scanned_through": scanned,
                "more": more, "cursor": 0, "head": head, "checkpoint": checkpoint
            });
            FeedPage::read(Obj::of(&page, "feed")?, &account(), 1, [1; 32])
        };
        let value = head_value();
        let seq = SignedHead::from_value(&value).unwrap().seq;
        assert!(seq > 0);
        for checkpoint in [Value::Null, value.clone()] {
            assert!(read(&value, seq - 1, false, checkpoint.clone()).is_err());
            assert!(read(&value, seq - 1, true, checkpoint.clone()).is_ok());
            assert!(read(&value, seq, false, checkpoint).is_ok());
        }
        let mut earlier = value.clone();
        earlier["seq"] = json!(seq - 1);
        assert!(read(&earlier, seq, false, value.clone()).is_err());
        assert!(read(&value, seq, false, earlier).is_ok());
    }

    /// Dispatch wire 7.5: a stub shown at another `seq` than its own is malformed, or the
    /// checks of the chain and of the items would each go by another one.
    #[test]
    fn test_feed_item_stub_is_of_the_items_seq() {
        let tip = ChainTip {
            generation: 1,
            seq: 0,
            chain_hash: ZERO_HASH,
        };
        let (stub, _) = tip
            .append(5, AT, ItemType::Identity, [9; 32], None)
            .unwrap();
        for (seq, reads) in [(5, true), (6, false)] {
            let item = json!({ "type": "stub", "seq": seq, "stub": stub.to_value() });
            let read = FeedItem::read(Obj::of(&item, "item").unwrap());
            assert_eq!(read.is_ok(), reads, "{seq}");
        }
    }

    /// Dispatch wire 7.4.4: `cursor` is required; a page without it is refused.
    #[test]
    fn test_feed_page_requires_cursor() {
        let page = json!({
            "items": [], "next": "1:9", "scanned_through": 9, "more": false, "cursor": 3,
            "head": head_value()
        });
        requires(&page, "/cursor", |value| {
            let page = FeedPage::read(Obj::of(value, "feed")?, &account(), 1, [1; 32])?;
            assert_eq!(page.cursor, 3);
            Ok(())
        });
    }

    /// Dispatch wire 7.4.4: a page holds one item per position, in `seq` order within the
    /// positions it covers; a page that shows two at one `seq`, an unknown type's among
    /// them, one out of order, or one past `scanned_through` is refused.
    #[test]
    fn test_feed_page_items_out_of_seq_order_are_refused() {
        let missed = |seq: u64| json!({ "type": "missed", "seq": seq, "entries": 1 });
        let page = |items: Vec<Value>| {
            json!({
                "items": items, "next": "1:9", "scanned_through": 9, "more": false,
                "cursor": 0, "head": head_value()
            })
        };
        let read = |value: &Value| FeedPage::read(Obj::of(value, "feed")?, &account(), 1, [1; 32]);
        let shown = read(&page(vec![
            missed(4),
            json!({ "type": "later", "seq": 5 }),
            missed(9),
        ]));
        assert_eq!(shown.unwrap().items.len(), 2);
        for items in [
            vec![missed(4), missed(4)],
            vec![json!({ "type": "later", "seq": 4 }), missed(4)],
            vec![missed(5), missed(4)],
            vec![missed(10)],
        ] {
            let error = read(&page(items.clone())).unwrap_err();
            assert!(
                matches!(&error, ClientError::InvalidResponse(why) if why.contains("increasing seq order")),
                "{items:?}: {error:?}"
            );
        }
    }

    #[test]
    fn test_connect_list_requires_requests() {
        let list = json!({
            "requests": [{ "pubky": pubky_id(&[6; 32]), "at": rfc3339(AT) }],
            "max_pending": 50, "full": false
        });
        requires(&list, "/requests", |value| {
            assert_eq!(
                ConnectList::read(Obj::of(value, "connect")?)?
                    .requests
                    .len(),
                1
            );
            Ok(())
        });
    }

    #[test]
    fn test_claim_answer_requires_entries() {
        let claim = json!({ "claim_key": b64(&[4; 32]), "state": "FREE", "step": 1,
                            "attempts": [] });
        let answer = json!({
            "claim": claim,
            "entries": [{ "step": 0, "seq": 3, "op": doc_value(), "proof": doc_value() }]
        });
        requires(&answer, "/entries", |value| {
            assert_eq!(
                ClaimAnswer::read(Obj::of(value, "claim")?)?.entries.len(),
                1
            );
            Ok(())
        });
    }

    #[test]
    fn test_record_view_requires_write_scopes() {
        requires(&record_view(), "/write_scopes", |value| {
            let view = SharedRecordView::read(Obj::of(value, "record")?)?;
            assert_eq!(view.write_scopes, ["scope-a"]);
            Ok(())
        });
    }

    #[test]
    fn test_record_view_requires_a_revision() {
        requires(&record_view(), "/revision", |value| {
            let view = SharedRecordView::read(Obj::of(value, "record")?)?;
            assert_eq!(view.revision.item_hash, [4; 32]);
            Ok(())
        });
        let mut zero = record_view();
        zero["revision"]["seq"] = json!(0);
        assert!(SharedRecordView::read(Obj::of(&zero, "record").unwrap()).is_err());
    }

    #[test]
    fn test_claim_page_requires_claims() {
        let claim = json!({ "claim_key": b64(&[4; 32]), "state": "FREE", "step": 1,
                            "attempts": [] });
        let page = json!({ "claims": [claim], "seq": 3, "next": b64(&[4; 32]) });
        requires(&page, "/claims", |value| {
            let head = SignedHead::from_value(&head_value()).unwrap();
            let page = ClaimPage::read(Obj::of(value, "claims")?, head)?;
            assert_eq!((page.claims.len(), page.next), (1, Some([4; 32])));
            Ok(())
        });
    }

    #[test]
    fn test_record_page_requires_records() {
        let page = json!({ "records": [record_view()], "seq": 3, "next": null });
        requires(&page, "/records", |value| {
            assert_eq!(
                RecordPage::read(
                    Obj::of(value, "records")?,
                    SignedHead::from_value(&head_value()).unwrap()
                )?
                .records
                .len(),
                1
            );
            Ok(())
        });
    }

    fn identity_value() -> Value {
        let identity = IdentityKey::from_secret(ACCOUNT_SECRET);
        let body = IdentityBody::first(
            account(),
            [7; 16],
            Inbox::new("https://dispatch.example", [5; 32]),
            IdentityPolicy::default(),
        );
        let doc = IdentityDoc::sign(&identity, body).unwrap();
        serde_json::to_value(doc.signed()).unwrap()
    }

    #[test]
    fn test_directory_requires_apps() {
        // An entry whose record doesn't verify is skipped, not refused (Dispatch spec 8.1).
        let directory = json!({
            "identity": identity_value(),
            "apps": [{ "app_id": zbase32_encode(&[3; 16]), "record": doc_value() }],
            "directory_version": 1, "apps_version": 1
        });
        requires(&directory, "/apps", |value| {
            let (directory, _) = Directory::read(Obj::of(value, "directory")?, &account(), None)?;
            assert_eq!(directory.skipped, [[3; 16]]);
            Ok(())
        });
    }

    /// The certificate of the app with the signing key `secret`, with a record and the
    /// receive key record `n` that verify.
    fn verifying_entry(secret: u8, n: u64) -> (AppCert, Value, Value) {
        let identity = IdentityKey::from_secret(ACCOUNT_SECRET);
        let keys = AppKeys::from_secrets([secret; 32], [9; 32]);
        let cert = crate::testing::issue_cert(
            &identity,
            &keys,
            &crate::testing::AppSpec::new(&["tasks"]),
            AT,
        )
        .unwrap();
        let record = AppRecord::sign(&keys, AppRecordBody::new(&cert, Vec::new(), AT)).unwrap();
        let key = ReceiveKey::from_secret(n, [10; 32]);
        let receive_key =
            ReceiveKeyRecord::sign(&keys, &cert, ReceiveKeyBody::new(&cert, &key)).unwrap();
        let value = |signed| serde_json::to_value(signed).unwrap();
        let (record, receive_key) = (value(record.signed()), value(receive_key.signed()));
        (cert, record, receive_key)
    }

    /// A directory that shows `entry`, as the app that presents `cert` reads it.
    fn own_entry(cert: &AppCert, entry: &Value) -> (Directory, OwnEntry) {
        let directory = json!({
            "identity": identity_value(), "apps": [entry],
            "directory_version": 1, "apps_version": 1
        });
        let directory = Obj::of(&directory, "directory").unwrap();
        Directory::read(directory, &account(), Some(cert)).unwrap()
    }

    #[test]
    fn test_directory_own_entry_reads_each_part_that_verifies() {
        let (cert, record, receive_key) = verifying_entry(8, 0);
        let id = zbase32_encode(&cert.app_id());
        let entry = |record: &Value, receive_key: &Value| {
            let entry = json!({ "app_id": id, "record": record, "receive_key": receive_key });
            own_entry(&cert, &entry)
        };
        let bad = json!({ "body": "e30", "sig": "AA" });

        let (directory, shown) = entry(&record, &receive_key);
        assert_eq!(directory.apps.len(), 1);
        assert!(shown.verifies() && shown.key_n == Some(0));
        assert!(shown.record.verified().is_some() && shown.receive_key.verified().is_some());

        let (directory, shown) = entry(&record, &bad);
        assert_eq!(directory.skipped, [cert.app_id()]);
        assert!(shown.record.verified().is_some() && shown.receive_key.is_unreadable());
        assert_eq!(shown.key_n, None);

        let shown = entry(&bad, &receive_key).1;
        assert!(shown.record.is_unreadable() && shown.receive_key.verified().is_some());
        assert_eq!(shown.record_ms, None);

        let shown = entry(&bad, &Value::Null).1;
        assert!(shown.record.is_unreadable());
        assert!(matches!(shown.receive_key, EntryPart::Missing));

        // A key record of another app doesn't verify; its number reads.
        let (_, _, other) = verifying_entry(7, 4);
        let shown = entry(&record, &other).1;
        assert!(shown.receive_key.is_unreadable() && shown.key_n == Some(4));

        // Another app's entry is only left out.
        let other = json!({ "app_id": zbase32_encode(&[3; 16]), "record": bad });
        let (directory, shown) = own_entry(&cert, &other);
        assert_eq!(directory.skipped, [[3; 16]]);
        assert!(shown.verifies() && shown.record.verified().is_none());
    }

    #[test]
    fn test_keys_answer_requires_bundles() {
        requires(&json!({ "bundles": [] }), "/bundles", |value| {
            assert!(
                KeysAnswer::read(Obj::of(value, "keys")?)?
                    .bundles
                    .is_empty()
            );
            Ok(())
        });
    }

    #[test]
    fn test_upload_changes_require_every_list() {
        let changes = json!({
            "records": [b64(&[1; 32])], "divergent": [], "claims": [], "divergent_claims": [],
            "unverified": 0, "distrusted": 0, "refused": 0, "heads": 0, "lists": false
        });
        let answer = json!({ "result": changes, "merged": changes });
        for changes in ["result", "merged"] {
            for list in ["records", "divergent", "claims", "divergent_claims"] {
                requires(&answer, &format!("/{changes}/{list}"), |value| {
                    let answer = UploadAnswer::read_counts(Obj::of(value, "upload")?)?;
                    assert_eq!(answer.result.unwrap().records, [[1; 32]]);
                    Ok(())
                });
            }
        }
    }
}
