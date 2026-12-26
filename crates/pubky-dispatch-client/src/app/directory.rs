//! Routing: counterparties' `identity.json` and directories, the receive key checks, and
//! the deliveries of the own `identity.json` to their Dispatches (Dispatch spec 4.3, 6.1, 8.1,
//! 12.2 step 5; Dispatch wire 3.8, 7.4.3, 7.4.5, 7.4.10).
//!
//! - **`identity.json`** of a counterparty is the newest copy the app took from any source
//!   (its Homeserver, its Dispatch's directory), under the version floor and the equivocation
//!   check part 1 keeps (`ident/`). A copy older than 10 minutes is read again before a send;
//!   if the Homeserver can't be read the held copy still routes, as a cached directory may.
//!   A send reads it in the counterparty's lane, without the app (`lane.rs`). Neither a lane
//!   nor one public call asks a Homeserver that didn't give one a second time
//!   ([`App::begin_reads`]).
//! - **A directory** (`dir/<pubky>`) is cached while the counterparty's `identity.json`
//!   names the same Dispatch and generation, and only for the `identity.json` version it was
//!   read under: a newer version, a newer `directory_version` in an append answer, or an
//!   answer naming apps no longer current, has it read again before the next send. A protocol
//!   that is to know the counterparty's apps without sending to them asks for it by itself
//!   ([`App::ask_peer_directory`]), and the next send goes by what that brought. Such a read may
//!   be out while a send learns of the directory: its answer, which may be older, is then not
//!   kept ([`App::take_directory_read`]).
//! - **Recipients** are the current apps whose certificate allows receiving the kind and
//!   whose record lists it in `accepts`, narrowed by the protocol, each with a receive key
//!   record that passes the six checks of Dispatch spec 8.1 against the highest `n` seen for
//!   the app (`rkn/<pubky>/<app_id>`), in any directory read or `stale_key` answer. An app that
//!   fails one counts as unreachable, and the message goes to the others.
//! - **The own `identity.json`** goes to a counterparty's Dispatch (`PUT /peers`) before the
//!   first append there and whenever an answer shows the Dispatch holds an older version
//!   (`peer/<pubky>`, from `known_version`), and, after an own delivery that removes an app
//!   or closes a renewal, to the Dispatches the app wrote to in the last 30 days.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};

use futures_util::FutureExt;
use pubky_dispatch_core::enc::{b64, pubky_id, serde_b64, zbase32_encode};
use pubky_dispatch_core::envelope::Recipient;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::message::Message;
use pubky_dispatch_core::records::{
    AppCert, AppRecord, IdentityDoc, ReceiveKeyRecord, VersionOrder,
};
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::context::LocalView;
use super::error::{Alarm, Refusal};
use super::events::AppEvent;
use super::identity::{self, DOC_CACHE_MS};
use super::lane::{Brought, Came, LaneRequest};
use super::peer::{Asked, IdentityRead, PeerAnswer, PeerAsk, PeerRead, ReadBegan, ReadEnd};
use super::state::{SourceReads, Tx};
use super::{App, AppError};
use crate::client::answers::{Directory, PeersAnswer};
use crate::client::read::Obj;
use crate::client::{Credentials, DispatchClient};
use crate::error::{ClientError, StoreError};

/// How long the app keeps delivering its own `identity.json` to the Dispatches it wrote to:
/// the 30 days senders keep sent messages (Dispatch spec 12.2 step 5).
pub const PEER_DELIVERY_MS: u64 = 30 * pubky_dispatch_core::records::DAY_MS;

const DIR_PREFIX: &str = "dir/";
const PEER_PREFIX: &str = "peer/";
const PEERS_DOC: &str = "peers_doc";

fn dir_key(pubky: &[u8; 32]) -> String {
    format!("{DIR_PREFIX}{}", pubky_id(pubky))
}

fn peer_key(pubky: &[u8; 32]) -> String {
    format!("{PEER_PREFIX}{}", pubky_id(pubky))
}

/// Write what the app keeps of `pubky`'s Dispatch into `tx`.
pub(crate) fn put_peer(
    tx: &mut super::state::Tx,
    pubky: &[u8; 32],
    peer: &PeerDispatch,
) -> Result<(), AppError> {
    tx.put(&peer_key(pubky), peer)
}

fn highest_n_key(pubky: &[u8; 32], app_id: &[u8; 16]) -> String {
    format!("rkn/{}/{}", pubky_id(pubky), zbase32_encode(app_id))
}

/// One app of a cached directory, as signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedApp {
    #[serde(with = "serde_b64")]
    pub(crate) app_id: [u8; 16],
    pub(crate) record: SignedDoc,
    pub(crate) receive_key: Option<SignedDoc>,
}

/// `dir/<pubky>`: a counterparty's directory as the app read it (Dispatch spec 8.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedDirectory {
    pub(crate) origin: String,
    #[serde(with = "serde_b64")]
    pub(crate) service_key: [u8; 32],
    pub(crate) generation: u64,
    /// The `identity.json` version it was read under.
    pub(crate) identity_version: u64,
    pub(crate) directory_version: u64,
    pub(crate) apps_version: u64,
    pub(crate) apps: Vec<CachedApp>,
    /// Read again before the next send.
    pub(crate) stale: bool,
    /// When it was read, app clock.
    pub(crate) read_ms: u64,
}

impl CachedDirectory {
    /// Whether it is the directory of the Dispatch `doc` names, read under `doc` or a newer
    /// copy.
    pub(super) fn is_under(&self, doc: &IdentityDoc) -> bool {
        self.origin == doc.inbox().url
            && self.generation == doc.generation()
            && self.identity_version >= doc.version()
    }

    /// The directory without its apps, always stale, for one too large to keep: what the
    /// next read compares with, the Dispatch, generation, versions and read time, so a
    /// provider loss since is still found and its re-sends made (Dispatch spec 8.1). It
    /// sends to nothing: a stale copy is read again before any send.
    fn stub(&self) -> Self {
        Self {
            apps: Vec::new(),
            stale: true,
            ..self.clone()
        }
    }
}

/// `peer/<pubky>`: what a counterparty's Dispatch holds of the own `identity.json`, and when
/// the app last wrote there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PeerDispatch {
    /// The version its last answer named (`known_version`); `None` when it holds none.
    pub(crate) known_version: Option<u64>,
    /// When the Dispatch last accepted a message from the app, app clock.
    pub(crate) last_sent_ms: Option<u64>,
}

/// `peers_doc`: the own `identity.json` the deliveries of Dispatch spec 12.2 step 5 were last
/// judged against: its version, removed apps and closed renewals, and the counterparties
/// whose Dispatches are still owed the delivery.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PeersDoc {
    version: u64,
    removed: Vec<String>,
    closed: Vec<String>,
    /// The Pubky IDs of the counterparties still owed the delivery, tried again at each
    /// flush until it goes or they stop being recent.
    owed: Vec<String>,
}

/// Where a counterparty's messages go: the Dispatch its `identity.json` names, at its
/// generation. What an earlier address answered says nothing about the one named now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Address {
    pub(super) origin: String,
    pub(super) generation: u64,
}

impl Address {
    pub(super) fn of(doc: &IdentityDoc) -> Self {
        Self {
            origin: doc.inbox().url.clone(),
            generation: doc.generation(),
        }
    }
}

/// What a counterparty's Dispatch answered to the own `identity.json` ([`App::ask_hand_over`]).
pub(super) struct HandedOver {
    own: IdentityDoc,
    pub(super) result: Result<PeersAnswer, ClientError>,
}

impl HandedOver {
    /// Whether the answer shows what that Dispatch holds of the own document: the version, or
    /// another body at the same one, which is equivocation.
    pub(super) fn shows_own(&self) -> bool {
        matches!(
            self.result,
            Ok(_)
                | Err(ClientError::Dispatch {
                    code: ErrorCode::StaleIdentity,
                    ..
                })
        )
    }
}

/// What a read of a counterparty's directory gave ([`App::ask_directory`],
/// [`App::ask_peer_directory`]).
#[derive(Clone)]
pub(super) struct DirectoryRead {
    /// The document it was read under.
    doc: IdentityDoc,
    /// Tells whether the app learnt of that directory otherwise since
    /// ([`super::peer::PeerRequests::directory_read`]).
    mark: Arc<()>,
    began_ms: u64,
    pub(super) result: Result<Directory, ClientError>,
}

/// A directory asked for by itself ([`App::ask_peer_directory`]), with what the request was
/// made under besides the document.
#[derive(Clone)]
pub(super) struct AskedDirectory {
    read: DirectoryRead,
    /// The authority it presented ([`App::authority`]).
    authority: [[u8; 32]; 2],
    /// What marks the app value that asked ([`super::peer::PeerRequests::load`]).
    load: Weak<()>,
}

/// `ident/<pubky>/dispatch_read`: when the app last looked up a counterparty's Dispatch copy of its
/// `identity.json`, and whether the read succeeded (Dispatch spec 4.3, "The Dispatch's copy").
/// `lookup` is the number the lookup took when it began ([`dispatch_lookups_key`]): which
/// lookup is the newer is judged by it, not by the clock, which may give two lookups the
/// same millisecond or move back between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DispatchRead {
    at_ms: u64,
    outcome: DispatchCopy,
    version: u64,
    lookup: u64,
}

fn dispatch_read_key(pubky: &[u8; 32]) -> String {
    format!("ident/{}/dispatch_read", pubky_id(pubky))
}

/// `ident/<pubky>/dispatch_lookups`: the number of the last Dispatch lookup begun for a counterparty, one
/// higher at each. It is kept in the store with the lookup's outcome, so the order holds
/// across restarts as the outcome does.
fn dispatch_lookups_key(pubky: &[u8; 32]) -> String {
    format!("ident/{}/dispatch_lookups", pubky_id(pubky))
}

/// Where a counterparty's copy came from.
#[derive(Clone, Debug)]
pub(super) enum CopySource {
    /// Its Homeserver, by this read.
    Homeserver(ReadBegan),
    /// Its Dispatch's public read (Dispatch wire 7.4.15), bounded by request and service time.
    Dispatch(u64),
    /// A directory answer of its Dispatch: no fresh read of the document.
    Directory,
}

/// Whether the Homeserver's copy of a counterparty's `identity.json` was read at a lookup
/// ([`App::identity_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HomeserverCopy {
    /// Read at this lookup, and taken under the version floor.
    Read,
    /// Not read at this lookup: the Homeserver couldn't be read, or publishes no
    /// `identity.json`. The document stands on the copies held.
    Unavailable,
    /// Not read at this lookup: the copy held and the last Dispatch lookup were under 10
    /// minutes old ([`super::DOC_CACHE_MS`]).
    Held,
}

/// Whether a counterparty's Dispatch confirmed its `identity.json` (Dispatch spec 4.3, "The
/// Dispatch's copy"). A lookup's answer counts until the next lookup, once the copy is more
/// than 10 minutes old.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DispatchCopy {
    /// The Dispatch's copy was read with the Homeserver's, and the higher version taken.
    Read,
    /// The Dispatch's copy couldn't be read: the document stands on the Homeserver's copy
    /// and the copies held. An action that relies on it goes ahead only as the protocol
    /// allows without the Dispatch's confirmation (Dispatch spec 4.3, "No silent fallback").
    Unavailable,
    /// The pinned service signed an answer outside the reader's time window. Retry later.
    Stale,
    /// The Dispatch's half of this lookup is still running ([`IdentityLookup::ask`]).
    Pending,
}

/// Who starts an action on a counterparty's public app records (Dispatch spec 4.3, "No
/// silent fallback").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Initiator {
    /// The user starts it, and can confirm it.
    User,
    /// The app acts without the user.
    Automatic,
}

/// Whether an action on a counterparty's public app records may go ahead on a lookup's
/// copy, by Dispatch spec 4.3, "The Dispatch's copy" ([`PeerIdentity::may_act`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MayAct {
    /// The Dispatch confirmed the copy within the last 10 minutes: act on it.
    Now,
    /// The Dispatch's lookup is still running and the grace hasn't passed: wait for it, at
    /// most until this time, app clock, and ask again.
    WaitUntil(u64),
    /// The Dispatch couldn't confirm the copy in time: the action, which the user started,
    /// goes ahead only once the user explicitly confirms it although the identity's Dispatch
    /// couldn't confirm the identity's apps, and the app records an event for it. A lookup
    /// still running keeps running: an answer that arrives before the action takes effect
    /// is still used ([`App::continue_identity_lookup`]).
    IfUserConfirms,
    /// An action without the user: wait for the Dispatch's lookup, with the client's usual
    /// timeout. It never acts on the Homeserver's copy alone.
    WaitForLookup,
    /// An action without the user, and the Dispatch's lookup failed: it isn't taken on this
    /// copy. It may look up once more ([`App::identity_of`] with `refresh`); if that fails
    /// too, the action isn't taken.
    No,
    /// The copy is more than 10 minutes old: look it up again before acting.
    LookUpAgain,
}

/// A counterparty's `identity.json` as a lookup found it ([`App::identity_of`]), with what
/// was read and when, so a protocol applies Dispatch spec 4.3 to it ([`PeerIdentity::may_act`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerIdentity {
    /// The newest copy held: the higher of the Homeserver's and the Dispatch's, under the
    /// version floor the app keeps.
    pub doc: IdentityDoc,
    /// When the copy held was last read from the Homeserver or the Dispatch, app clock: not
    /// the lookup's time when neither could be read at it. A directory-only version has no time.
    pub read_at_ms: Option<u64>,
    /// Whether the Homeserver's copy was read at this lookup.
    pub homeserver: HomeserverCopy,
    /// When the Homeserver last supplied this version, on the app clock.
    pub homeserver_read_ms: Option<u64>,
    /// What the last lookup of the Dispatch's copy found: at this lookup, or, with
    /// [`HomeserverCopy::Held`], at the one before.
    pub dispatch_copy: DispatchCopy,
    /// When the Dispatch was looked up, app clock: when the lookup began while it is
    /// [`DispatchCopy::Pending`], otherwise bounded by the request and signed response time.
    pub dispatch_lookup_ms: u64,
    /// When a public Dispatch read last supplied this version, on the app clock.
    pub dispatch_read_ms: Option<u64>,
}

impl PeerIdentity {
    /// Until when the copy is used without reading it again, app clock: 10 minutes from
    /// the earlier of its last read and the last Dispatch lookup ([`super::DOC_CACHE_MS`]).
    pub fn fresh_until_ms(&self) -> u64 {
        self.read_at_ms.map_or(0, |at| {
            at.min(self.dispatch_lookup_ms).saturating_add(DOC_CACHE_MS)
        })
    }

    /// Whether an action on the counterparty's public app records, such as acting on data
    /// one of them publishes, may go ahead on this copy now (Dispatch spec 4.3, "The Dispatch's
    /// copy"): only once the Dispatch confirmed it, unless the Dispatch's lookup failed or
    /// hasn't answered within `grace_ms` after the Homeserver's read, when a user's action
    /// goes ahead on the user's explicit confirmation and an automatic one waits or isn't
    /// taken. A copy more than 10 minutes old is looked up again first; while a lookup
    /// still runs on such a copy, every action waits for it. `now_ms` is the app clock.
    pub fn may_act(&self, now_ms: u64, by: Initiator, grace_ms: u64) -> MayAct {
        let stale = self.read_at_ms.is_none_or(|at| at > now_ms)
            || self.dispatch_lookup_ms > now_ms
            || now_ms >= self.fresh_until_ms();
        let grace_end = self.dispatch_lookup_ms.saturating_add(grace_ms);
        match (self.dispatch_copy, by) {
            (DispatchCopy::Pending, _) if now_ms < grace_end => MayAct::WaitUntil(grace_end),
            (DispatchCopy::Pending, _) if stale => MayAct::WaitForLookup,
            _ if stale => MayAct::LookUpAgain,
            (DispatchCopy::Read, _) => MayAct::Now,
            (
                DispatchCopy::Pending | DispatchCopy::Unavailable | DispatchCopy::Stale,
                Initiator::User,
            ) => MayAct::IfUserConfirms,
            (DispatchCopy::Pending, Initiator::Automatic) => MayAct::WaitForLookup,
            (DispatchCopy::Unavailable | DispatchCopy::Stale, Initiator::Automatic) => MayAct::No,
        }
    }
}

/// Where a lookup of a counterparty's `identity.json` for acting on its public app records
/// stands ([`App::begin_identity_lookup`], [`App::continue_identity_lookup`]).
#[derive(Debug)]
pub struct IdentityLookup {
    /// The copy as it stands: `None` while its Homeserver is to be asked,
    /// [`DispatchCopy::Pending`] while its Dispatch is.
    pub identity: Option<PeerIdentity>,
    /// What to ask next, apart from the app: the Homeserver, then the Dispatch the newest copy
    /// names (Dispatch wire 7.4.15), following a freeze once to the next service. A caller
    /// waits for the Dispatch at most a grace and lets it run on (Dispatch spec 4.3, "No added
    /// latency"). The answer goes to [`App::continue_identity_lookup`]. `None` once the lookup
    /// is done.
    pub ask: Option<PeerAsk>,
}

/// What the Dispatch's half of a lookup found ([`PeerAnswer::dispatch`]), for
/// [`App::continue_identity_lookup`]. Its copies are verified with the identity's key, and
/// still go through the version floor and the equivocation check there. Its freshness
/// counts from its request and signed response time, however long the answer is held before it is
/// taken (Dispatch spec 4.3); whether it is newer than another lookup's outcome is judged
/// by the order the lookups began in.
#[derive(Clone, Debug)]
pub struct DispatchAnswer {
    pubky: [u8; 32],
    lookup: u64,
    /// The app value whose store numbered the lookup.
    load: Weak<()>,
    read_ms: u64,
    version: u64,
    outcome: DispatchCopy,
    copies: Vec<(IdentityDoc, u64)>,
    terminal_read: bool,
}

impl DispatchAnswer {
    /// The counterparty looked up.
    pub fn identity(&self) -> [u8; 32] {
        self.pubky
    }

    /// Whether the whole Dispatch lookup succeeded. Take the answer even after a failed
    /// successor lookup to retain a verified copy from the preceding service.
    pub fn read(&self) -> bool {
        self.outcome == DispatchCopy::Read
    }

    /// Whether the successful terminal service response supplied this exact signed
    /// document. A staged successor can complete [`Self::read`] without confirming any
    /// document. A failed, stale or frozen successor confirms none either.
    ///
    /// Check the already authorized document before passing this answer to
    /// [`App::continue_identity_lookup`]. Before acting, require its returned document to
    /// still match and apply [`PeerIdentity::may_act`] and the current-app checks. This
    /// observation does not replace the version floor, equivocation or freshness checks.
    pub fn confirms(&self, expected: &IdentityDoc) -> bool {
        self.read()
            && self.terminal_read
            && self
                .copies
                .last()
                .is_some_and(|(doc, _)| doc.signed() == expected.signed())
    }

    /// Whether the lookup learned nothing from any service: no verified copy of the
    /// identity, and so no freeze or version, was obtained, as when the Dispatch can't be
    /// reached or answers only with an error. A lookup that failed after a service gave a
    /// verified copy or a freeze is not one: [`Self::read`] is `false` for it too, but it
    /// carries what that service answered.
    pub fn learned_nothing(&self) -> bool {
        self.copies.is_empty()
    }

    /// The lookup start, capped by the signed time of each service needed to complete it.
    pub fn read_ms(&self) -> u64 {
        self.read_ms
    }
}

/// The ask for the copy of `doc` at the Dispatch it names.
fn dispatch_copy_of(doc: &IdentityDoc) -> Asked {
    let inbox = doc.inbox();
    Asked::Dispatch(inbox.url.clone(), inbox.service_key, doc.version())
}

fn no_copy() -> AppError {
    let why = "Dispatch spec 4.3: no identity.json of the counterparty can be read";
    Refusal::NotNow(why.into()).into()
}

fn lookup_failure(error: &ClientError) -> DispatchCopy {
    match error {
        ClientError::StaleAnswer { .. } => DispatchCopy::Stale,
        _ => DispatchCopy::Unavailable,
    }
}

/// The identities whose `identity.json` the public call under way couldn't read from their
/// Homeservers. It counts only while the call holds its [`CallReads`], so it ends with the
/// call, however that ends: done, failed or dropped midway. Nothing of it is stored.
#[derive(Default)]
pub(super) struct FailedReads {
    call: Weak<()>,
    identities: HashSet<[u8; 32]>,
}

/// Held by a public call for as long as its failed reads count ([`App::begin_reads`]).
#[must_use = "the call's failed reads are forgotten once this is dropped"]
pub(super) struct CallReads {
    _call: Arc<()>,
}

/// What [`App::routes`] answers: the recipients and the `apps_version` they were chosen
/// for.
pub(crate) type Routed = Result<(Vec<Route>, u64), AppError>;

/// One recipient app of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) app_id: [u8; 16],
    pub(crate) recipient: Recipient,
}

impl App {
    // ---------------------------------------------------------------------------------
    // identity.json of a counterparty

    /// The newest `identity.json` of `pubky`: the own one, or a copy at most 10 minutes old,
    /// read again from the Homeserver otherwise (`force` reads it again whatever its age). A
    /// held copy routes on when the Homeserver can't be read. One this call
    /// ([`App::begin_reads`]) or the lane open just couldn't read isn't read again, `force` or
    /// not.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] for an identity seen equivocating, or one the app can get no copy
    /// of.
    pub(crate) fn peer_identity<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        force: bool,
    ) -> std::pin::Pin<
        Box<impl std::future::Future<Output = Result<IdentityDoc, AppError>> + Send + 'a>,
    > {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(self.peer_identity_inner(pubky, force))
    }

    async fn peer_identity_inner(
        &mut self,
        pubky: &[u8; 32],
        force: bool,
    ) -> Result<IdentityDoc, AppError> {
        if *pubky == self.state.meta.identity {
            return Ok(self.state.own_doc.clone());
        }
        let held = identity::held_copy(&self.reader(), pubky).await?;
        let now = self.now();
        if let Some((doc, reads)) = &held
            && !force
            && reads.is_fresh(now)
        {
            self.refuse_equivocated(pubky).await?;
            return Ok(doc.clone());
        }
        match self.read_once(pubky).await {
            Some((fetched, source)) => self.take_peer_copy(pubky, fetched, source).await,
            None => {
                self.refuse_equivocated(pubky).await?;
                held.map(|(doc, _)| doc).ok_or_else(no_copy)
            }
        }
    }

    /// Begin a public call that reads the `identity.json` of others: while the call holds the
    /// answer, it asks no Homeserver again for one that it couldn't read ([`App::read_once`]).
    /// A call made within another goes on with the outer one's.
    pub(super) fn begin_reads(&mut self) -> CallReads {
        let call = self.failed_reads.call.upgrade().unwrap_or_else(|| {
            let call = Arc::new(());
            self.failed_reads = FailedReads {
                call: Arc::downgrade(&call),
                identities: HashSet::new(),
            };
            call
        });
        CallReads { _call: call }
    }

    /// Whether the call under way already couldn't read `pubky`'s `identity.json`.
    fn read_failed(&self, pubky: &[u8; 32]) -> bool {
        self.failed_reads.call.strong_count() > 0 && self.failed_reads.identities.contains(pubky)
    }

    /// `pubky`'s `identity.json` as its Homeserver gives it now ([`App::ask_identity`]), while
    /// the app waits; `None` when it can't be read or there is none, which stands for the rest
    /// of the call ([`App::begin_reads`]). One the lane open just couldn't read isn't asked
    /// for either.
    pub(super) async fn read_once(
        &mut self,
        pubky: &[u8; 32],
    ) -> Option<(IdentityDoc, CopySource)> {
        if self.just_looked_up(pubky, self.now()) == Some(true) {
            return None;
        }
        let answer = self.ask_identity(pubky, None).ask().await;
        let read = answer.identity().ok()?;
        let Some(copy) = read.copy.clone() else {
            self.read_brought_none(read);
            return None;
        };
        Some((copy, CopySource::Homeserver(read.began.clone())))
    }

    /// A read of an `identity.json` brought no copy, which stands for the rest of the call
    /// under way.
    fn read_brought_none(&mut self, read: &IdentityRead) {
        self.peer_read_ended(&read.pubky, read.began.clone(), ReadEnd::Failed);
        if self.failed_reads.call.strong_count() > 0 {
            self.failed_reads.identities.insert(read.pubky);
        }
    }

    /// Whether this call couldn't read `pubky`'s `identity.json`, or its lane, still open, read
    /// it, and then whether that read couldn't. A read of the lane that was cut short doesn't count.
    pub(super) fn just_looked_up(&self, pubky: &[u8; 32], now: u64) -> Option<bool> {
        if self.read_failed(pubky) {
            return Some(true);
        }
        match self.lanes.just_read(pubky, now)? {
            Brought::Copy(..) => Some(false),
            Brought::Nothing => Some(true),
            Brought::Cut => None,
        }
    }

    /// Whether a send to `pubky` would read its `identity.json` ([`App::peer_identity`]).
    pub(super) async fn read_is_due(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        let (reader, now) = (self.reader(), self.now());
        Ok(*pubky != self.state.meta.identity
            && !identity::held_copy(&reader, pubky)
                .await?
                .is_some_and(|(_, reads)| reads.is_fresh(now)))
    }

    /// Whether this app value asked what marked its answer `load`.
    pub(super) fn asked_here(&self, load: &Weak<()>) -> bool {
        std::ptr::eq(load.as_ptr(), Arc::as_ptr(&self.peer_requests.load))
    }

    /// Take what a read of an `identity.json` made without the app gave, however long ago and
    /// whatever the app did since: the copy as a send would take it now, from the time its read
    /// began, so it replaces no newer one and lowers no floor (Dispatch spec 4.3).
    pub(super) async fn take_identity(&mut self, read: &IdentityRead) -> Result<(), AppError> {
        // Whoever's turn it was in goes on in the next one.
        if read.cut {
            return Ok(());
        }
        // No copy is ever taken of the own one here, whose copies have checks of their own.
        if let Some(copy) = &read.copy
            && read.pubky != self.state.meta.identity
        {
            let source = CopySource::Homeserver(read.began.clone());
            let copy = copy.clone();
            match self.observe_peer_copy(&read.pubky, copy, source).await {
                // Taken, or equivocating, for which every use of the document is refused: how
                // the read ended is noted with it.
                Ok(_) => return Ok(()),
                // As good as not read: the copy held, if any, still stands.
                Err(AppError::Store(StoreError::TooLarge { .. })) => self.reload_now().await?,
                // The read counts as not made: a sender is due again.
                Err(error) if super::send::is_local(&error) => return Err(error),
                Err(_) => {}
            }
        }
        // It brought no copy that could be taken.
        self.peer_read_ended(&read.pubky, read.began.clone(), ReadEnd::Failed);
        Ok(())
    }

    /// A counterparty's `identity.json` for acting on its public app records (Dispatch spec
    /// 4.3, "The Dispatch's copy"): the copy held while it and the last Dispatch lookup are
    /// under 10 minutes old ([`super::DOC_CACHE_MS`]), unless `refresh`; otherwise the
    /// Homeserver copy, then the public copy of the Dispatch the newest document names
    /// (following a freeze once to the next service), the higher version taken. Every copy
    /// is checked against the one held (Dispatch spec 4.3): another body at its version marks
    /// the identity, reported as [`super::AppEvent::PeerEquivocation`], and no copy of it is
    /// used from then on but a newer one, which ends that.
    ///
    /// The call holds the app until both reads end. A caller that keeps the app free
    /// meanwhile, or waits for the Dispatch at most a grace after the Homeserver's read, as
    /// Dispatch spec 4.3 "No added latency" has it, uses [`App::begin_identity_lookup`] and
    /// [`App::continue_identity_lookup`] instead.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the own identity ([`App::own_identity`]); [`Refusal::NotNow`]
    /// for an identity seen equivocating, or one the app can get no copy of; a store
    /// failure.
    pub async fn identity_of(
        &mut self,
        pubky: &[u8; 32],
        refresh: bool,
    ) -> Result<PeerIdentity, AppError> {
        Box::pin(async move {
            let mut lookup = self.begin_inner(pubky, refresh).await?;
            while let Some(ask) = lookup.ask {
                lookup = self.continue_inner(ask.ask().await).await?;
            }
            lookup.identity.ok_or_else(no_copy)
        })
        .await
    }

    /// Begin what [`App::identity_of`] does, without a request: the copy held when it is
    /// fresh, or else what to ask first. The caller makes the request while the app is free
    /// ([`PeerAsk::ask`]) and gives the answer to [`App::continue_identity_lookup`], until
    /// nothing is left to ask. A request already under way for the same is shared, and so is
    /// a lookup of the Dispatch for a fresh copy held. With `refresh` neither is: the caller
    /// may know of a newer document, as from an event of the Homeserver (Dispatch spec 4.3,
    /// "Watching for changes"), so it gets only answers to requests that began after the call.
    ///
    /// # Errors
    ///
    /// As [`App::identity_of`].
    pub async fn begin_identity_lookup(
        &mut self,
        pubky: &[u8; 32],
        refresh: bool,
    ) -> Result<IdentityLookup, AppError> {
        Box::pin(self.begin_inner(pubky, refresh)).await
    }

    /// Take the answer to [`IdentityLookup::ask`], and go on. The Homeserver's copy is taken
    /// from the time its read began, and the Dispatch is next: the caller races it against its
    /// grace ([`PeerIdentity::may_act`]) and lets it run on while the user confirms.
    ///
    /// The Dispatch's copies are taken under the version floor and the equivocation check, and
    /// when the Dispatch was looked up and whether it answered counts until the next lookup.
    /// The answer counts from the request and signed response time
    /// ([`DispatchAnswer::read_ms`]): one held more than 10 minutes gives a copy to look up
    /// again. An answer of a lookup begun before the one whose outcome is kept leaves that
    /// outcome standing, whatever the clock read at either. One of another app value, such as
    /// this app before it was closed or restored, isn't taken: the lookup begins anew.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] for an identity seen equivocating, or that equivocates now, and for
    /// one the app can get no copy of; [`Refusal::Usage`] for the answer to another ask; a
    /// store failure.
    pub async fn continue_identity_lookup(
        &mut self,
        answer: PeerAnswer,
    ) -> Result<IdentityLookup, AppError> {
        Box::pin(self.continue_inner(answer)).await
    }

    /// Whether `pubky` was seen equivocating, and no newer copy of its `identity.json` was
    /// taken since: none that the app holds counts then.
    pub(super) async fn has_equivocated(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        let mark = super::state::key::ident_equivocated(pubky);
        self.reader().exists(&mark).await
    }

    /// The own `identity.json` has checks of its own.
    fn refuse_own(&self, pubky: &[u8; 32]) -> Result<(), AppError> {
        if *pubky == self.state.meta.identity {
            return Err(Refusal::Usage("the own identity.json is the app's own".into()).into());
        }
        Ok(())
    }

    pub(super) async fn refuse_equivocated(&self, pubky: &[u8; 32]) -> Result<(), AppError> {
        if self.has_equivocated(pubky).await? {
            return Err(Refusal::NotNow(
                "Dispatch spec 4.3: the counterparty's identity.json equivocated".into(),
            )
            .into());
        }
        Ok(())
    }

    /// The copy held of `pubky`, with what was read and when.
    async fn peer_identity_held(
        &self,
        pubky: &[u8; 32],
        homeserver: HomeserverCopy,
        dispatch_copy: DispatchCopy,
        dispatch_lookup_ms: u64,
    ) -> Result<PeerIdentity, AppError> {
        let reader = self.reader();
        let (doc, reads) = identity::held_copy(&reader, pubky)
            .await?
            .ok_or_else(no_copy)?;
        Ok(PeerIdentity {
            doc,
            read_at_ms: reads.latest(),
            homeserver,
            homeserver_read_ms: reads.homeserver_ms,
            dispatch_copy,
            dispatch_lookup_ms,
            dispatch_read_ms: reads.dispatch_ms,
        })
    }

    async fn begin_inner(
        &mut self,
        pubky: &[u8; 32],
        refresh: bool,
    ) -> Result<IdentityLookup, AppError> {
        self.ready_local().await?;
        self.refuse_own(pubky)?;
        if refresh {
            self.ask_identity_anew(pubky);
        }
        let reader = self.reader();
        let now = self.now();
        let held = identity::held_copy(&reader, pubky).await?;
        let last: Option<DispatchRead> = reader.get(&dispatch_read_key(pubky)).await?;
        let fresh = |at: u64| now.checked_sub(at).is_some_and(|age| age < DOC_CACHE_MS);
        if !refresh
            && let Some((doc, reads)) = &held
            && reads.is_fresh(now)
        {
            self.refuse_equivocated(pubky).await?;
            if let Some(last) = last
                && last.version == doc.version()
                && fresh(last.at_ms)
            {
                let identity = self
                    .peer_identity_held(pubky, HomeserverCopy::Held, last.outcome, last.at_ms)
                    .await?;
                return Ok(IdentityLookup {
                    identity: Some(identity),
                    ask: None,
                });
            }
            if let Some((ask, began_ms)) = self.open_ask(pubky, &dispatch_copy_of(doc)) {
                return self
                    .dispatch_half(pubky, HomeserverCopy::Held, ask, began_ms)
                    .await;
            }
        }
        // The Homeserver's copy first; one that can't be read leaves the copy held.
        if self.just_looked_up(pubky, now) == Some(true) {
            return self.ask_dispatch(pubky, HomeserverCopy::Unavailable).await;
        }
        Ok(IdentityLookup {
            identity: None,
            ask: Some(self.ask_identity(pubky, None)),
        })
    }

    async fn continue_inner(&mut self, answer: PeerAnswer) -> Result<IdentityLookup, AppError> {
        self.ready_local().await?;
        let (pubky, load) = match answer.dispatch() {
            Some(dispatch) => (dispatch.pubky, &dispatch.load),
            None => answer
                .identity()
                .map(|read| (read.pubky, &read.began.load))?,
        };
        if !self.asked_here(load) {
            return self.begin_inner(&pubky, false).await;
        }
        self.refuse_own(&pubky)?;
        if let Some(dispatch) = answer.dispatch() {
            let identity = self
                .take_dispatch_answer(dispatch.clone(), answer.homeserver)
                .await?;
            return Ok(IdentityLookup {
                identity: Some(identity),
                ask: None,
            });
        }
        let read = answer.identity()?;
        let homeserver = match read.copy.clone() {
            Some(copy) => {
                let source = CopySource::Homeserver(read.began.clone());
                self.take_peer_copy(&read.pubky, copy, source).await?;
                HomeserverCopy::Read
            }
            None => {
                self.read_brought_none(read);
                HomeserverCopy::Unavailable
            }
        };
        self.ask_dispatch(&read.pubky, homeserver).await
    }

    /// The Dispatch's half of a lookup of `pubky`, at the Dispatch the newest copy names: the
    /// one under way, or a new one. A new one takes the next number now, so a later one is
    /// newer whatever the clock does.
    async fn ask_dispatch(
        &mut self,
        pubky: &[u8; 32],
        homeserver: HomeserverCopy,
    ) -> Result<IdentityLookup, AppError> {
        self.refuse_equivocated(pubky).await?;
        let (named, _) = identity::held_copy(&self.reader(), pubky)
            .await?
            .ok_or_else(no_copy)?;
        let asked = dispatch_copy_of(&named);
        if let Some((ask, began_ms)) = self.open_ask(pubky, &asked) {
            return self.dispatch_half(pubky, homeserver, ask, began_ms).await;
        }
        let lookup = self
            .reader()
            .get::<u64>(&dispatch_lookups_key(pubky))
            .await?
            .unwrap_or(0)
            .saturating_add(1);
        let mut tx = self.tx()?;
        tx.put(&dispatch_lookups_key(pubky), &lookup)?;
        self.commit(tx).await?;
        let began_ms = self.now();
        let request = self.dispatch_lookup(pubky, &named, lookup);
        let ask = self.share_ask(pubky, asked, request, false);
        self.dispatch_half(pubky, homeserver, ask, began_ms).await
    }

    /// A lookup whose Dispatch half `ask` runs since `began_ms`, and that found `homeserver`.
    async fn dispatch_half(
        &self,
        pubky: &[u8; 32],
        homeserver: HomeserverCopy,
        mut ask: PeerAsk,
        began_ms: u64,
    ) -> Result<IdentityLookup, AppError> {
        ask.homeserver = homeserver;
        let identity = self
            .peer_identity_held(pubky, homeserver, DispatchCopy::Pending, began_ms)
            .await?;
        Ok(IdentityLookup {
            identity: Some(identity),
            ask: Some(ask),
        })
    }

    async fn take_dispatch_answer(
        &mut self,
        answer: DispatchAnswer,
        homeserver: HomeserverCopy,
    ) -> Result<PeerIdentity, AppError> {
        let pubky = answer.pubky;
        for (copy, read_ms) in answer.copies {
            self.observe_peer_copy(&pubky, copy, CopySource::Dispatch(read_ms))
                .await?;
        }
        self.refuse_equivocated(&pubky).await?;
        // An answer of a lookup begun before the last outcome does not replace it: a
        // lookup begun later, perhaps on a newer copy, that failed still counts until the
        // reader looks up again (Dispatch spec 4.3). The order is the lookups' numbers, not
        // their times, which may be equal or run backward.
        let last: Option<DispatchRead> = self.reader().get(&dispatch_read_key(&pubky)).await?;
        let outcome = match last {
            Some(last) if last.lookup >= answer.lookup => last,
            _ => {
                let outcome = DispatchRead {
                    at_ms: answer.read_ms.min(self.now()),
                    outcome: answer.outcome,
                    version: answer.version,
                    lookup: answer.lookup,
                };
                let mut tx = self.tx()?;
                tx.put(&dispatch_read_key(&pubky), &outcome)?;
                self.commit(tx).await?;
                outcome
            }
        };
        let mut identity = self
            .peer_identity_held(&pubky, homeserver, outcome.outcome, outcome.at_ms)
            .await?;
        if identity.doc.version() != outcome.version && identity.dispatch_copy == DispatchCopy::Read
        {
            identity.dispatch_copy = DispatchCopy::Unavailable;
        }
        Ok(identity)
    }

    /// The Dispatch's half of a lookup of `pubky`, at the Dispatch `doc` names, and, when it is
    /// frozen, at the next service its freeze names, once (Dispatch wire 7.4.15). Each
    /// verified answer keeps its copy even when the complete lookup fails. A fresh staged
    /// answer leaves the first service's copy in use.
    fn dispatch_lookup(
        &self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        lookup: u64,
    ) -> crate::transport::BoxFuture<'static, PeerRead> {
        let first = self.peer_client(pubky, doc).ok();
        let credentials = Credentials::App {
            identity: self.state.meta.identity,
            keys: self.state.keys.clone(),
            cert: self.state.cert.clone(),
        };
        let transport = std::sync::Arc::clone(&self.env.transport);
        let clock = std::sync::Arc::clone(&self.env.clock);
        let account = *pubky;
        let version = doc.version();
        let load = Arc::downgrade(&self.peer_requests.load);
        let request = async move {
            let started = clock.now_ms();
            let mut answer = DispatchAnswer {
                pubky: account,
                lookup,
                load,
                version,
                read_ms: started,
                outcome: DispatchCopy::Unavailable,
                copies: Vec::new(),
                terminal_read: false,
            };
            let Some(first) = first else { return answer };
            let public = match first.public_identity().await {
                Ok(public) => public,
                Err(error) => {
                    answer.outcome = lookup_failure(&error);
                    return answer;
                }
            };
            let observed = started.min(public.server_time_ms()).min(clock.now_ms());
            answer.read_ms = observed;
            answer.version = answer.version.max(public.identity.version());
            answer.copies.push((public.identity, observed));
            answer.terminal_read = public.freeze.is_none();
            if let Some(freeze) = public.freeze {
                let Ok(next) = DispatchClient::new(
                    &freeze.next().url,
                    account,
                    credentials,
                    Some(freeze.next().service_key),
                    transport,
                    std::sync::Arc::clone(&clock),
                ) else {
                    return answer;
                };
                let next_started = clock.now_ms();
                let mut signed_time = None;
                match next.public_identity_with_time(&mut signed_time).await {
                    Ok(public) => {
                        let observed = next_started
                            .min(public.server_time_ms())
                            .min(clock.now_ms());
                        answer.version = answer.version.max(public.identity.version());
                        answer.copies.push((public.identity, observed));
                        if public.freeze.is_some() {
                            return answer;
                        }
                        answer.terminal_read = true;
                    }
                    Err(ClientError::Dispatch {
                        code: ErrorCode::Staged,
                        ..
                    }) => {}
                    Err(error) => {
                        answer.outcome = lookup_failure(&error);
                        return answer;
                    }
                }
                let Some(signed_time) = signed_time else {
                    return answer;
                };
                answer.read_ms = answer
                    .read_ms
                    .min(next_started)
                    .min(signed_time)
                    .min(clock.now_ms());
            }
            answer.outcome = DispatchCopy::Read;
            answer
        };
        Box::pin(request.map(PeerRead::Dispatch))
    }

    /// Take a counterparty's copy, from its Homeserver, its Dispatch's public read or a
    /// directory answer, and return the newest held. A Homeserver or public read is kept as
    /// its source's last read of that version, measured from the request. It refreshes the copy
    /// held only when it gave that copy or a newer one ([`identity::take_peer_read`]).
    async fn take_peer_copy(
        &mut self,
        pubky: &[u8; 32],
        doc: IdentityDoc,
        source: CopySource,
    ) -> Result<IdentityDoc, AppError> {
        self.observe_peer_copy(pubky, doc, source)
            .await?
            .ok_or_else(|| {
                Refusal::NotNow(
                    "Dispatch spec 4.3: the counterparty's identity.json equivocated".into(),
                )
                .into()
            })
    }

    /// Apply the same source and version rule to lookup and receive (Dispatch spec 4.3).
    pub(super) async fn observe_peer_copy(
        &mut self,
        pubky: &[u8; 32],
        doc: IdentityDoc,
        source: CopySource,
    ) -> Result<Option<IdentityDoc>, AppError> {
        let reader = self.reader();
        let held = identity::held_copy(&reader, pubky).await?;
        let now = self.now();
        let version = doc.version();
        let equivocated = self.has_equivocated(pubky).await?;
        let mut tx = self.tx()?;
        let mut observed = SourceReads::default();
        match &source {
            CopySource::Homeserver(began) => observed.homeserver_ms = Some(began.at_ms.min(now)),
            CopySource::Dispatch(at) => observed.dispatch_ms = Some((*at).min(now)),
            CopySource::Directory => {}
        }
        let (newest, reads, equivocates) =
            identity::take_peer_read(&mut tx, doc, held, equivocated, observed, now)?;
        self.commit(tx).await?;
        // Only now can an entry be judged by it, if it is still fresh.
        let is_fresh = reads.is_fresh(self.now());
        if let CopySource::Homeserver(began) = source {
            let end = if is_fresh {
                ReadEnd::Taken
            } else if newest.version() == version {
                ReadEnd::Aged
            } else {
                ReadEnd::Older
            };
            self.peer_read_ended(pubky, began, end);
        }
        if equivocates {
            if !equivocated {
                self.events.push(AppEvent::PeerEquivocation {
                    identity: *pubky,
                    version: newest.version(),
                });
            }
            return Ok(None);
        }
        self.sender_read(pubky, is_fresh.then(|| newest.version()), equivocated);
        Ok(Some(newest))
    }

    // ---------------------------------------------------------------------------------
    // Directories

    pub(crate) async fn cached_directory(
        &self,
        pubky: &[u8; 32],
    ) -> Result<Option<CachedDirectory>, AppError> {
        self.reader().get(&dir_key(pubky)).await
    }

    /// A client for `pubky`'s account at the Dispatch its `identity.json` names, presenting
    /// the app's certificate (Dispatch wire 7.2).
    pub(crate) fn peer_client(
        &self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
    ) -> Result<DispatchClient, AppError> {
        Ok(DispatchClient::new(
            &doc.inbox().url,
            *pubky,
            Credentials::App {
                identity: self.state.meta.identity,
                keys: self.state.keys.clone(),
                cert: self.state.cert.clone(),
            },
            Some(doc.inbox().service_key),
            std::sync::Arc::clone(&self.env.transport),
            std::sync::Arc::clone(&self.env.clock),
        )?)
    }

    /// `pubky`'s directory: the cached one while it still holds (module docs), otherwise
    /// read again. `invite_code` admits a read at a Dispatch that doesn't admit the app yet
    /// (Dispatch wire 7.4.10).
    ///
    /// # Errors
    ///
    /// As [`App::peer_identity`]; a failed read or commit.
    pub(crate) fn directory_of<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        invite_code: Option<&'a str>,
    ) -> std::pin::Pin<
        Box<impl std::future::Future<Output = Result<CachedDirectory, AppError>> + Send + 'a>,
    > {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(self.directory_of_inner(pubky, invite_code))
    }

    async fn directory_of_inner(
        &mut self,
        pubky: &[u8; 32],
        invite_code: Option<&str>,
    ) -> Result<CachedDirectory, AppError> {
        let doc = self.peer_identity(pubky, false).await?;
        match self.usable_directory(pubky, &doc).await? {
            Some(cached) => Ok(cached),
            None => self.read_directory(pubky, &doc, invite_code).await,
        }
    }

    /// The cached directory of `pubky`, if a send under `doc` goes by it.
    pub(super) async fn usable_directory(
        &self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
    ) -> Result<Option<CachedDirectory>, AppError> {
        let cached = self.cached_directory(pubky).await?;
        Ok(cached.filter(|cached| !cached.stale && cached.is_under(doc)))
    }

    /// The read of `pubky`'s directory at the Dispatch `doc` names, for the lane to `pubky`.
    /// [`App::take_directory_read`] takes what it gives.
    pub(super) fn ask_directory(
        &mut self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        invite_code: Option<String>,
    ) -> Result<LaneRequest, AppError> {
        let client = Arc::new(self.peer_client(pubky, doc)?);
        let mark = self.peer_requests.directory_read(pubky);
        let doc = doc.clone();
        let (at, began_ms) = (Address::of(&doc), self.now());
        let asks = Arc::clone(&client);
        let start = async move { asks.start_directory(invite_code.as_deref()).await };
        Ok(
            self.lane_request(at, false, false, start, move |started| async move {
                let result = match started {
                    Ok(call) => client.finish_directory(call).await,
                    Err(error) => Err(error),
                };
                Came::Directory(Box::new(DirectoryRead {
                    doc,
                    mark,
                    began_ms,
                    result,
                }))
            }),
        )
    }

    /// Take a directory read without the app, for a send or by itself. It is kept unless the app
    /// learnt of that directory otherwise since the read was asked for: by another read, by
    /// `409 stale_key`, by an answer that showed a newer one than this, or because it was dropped
    /// ([`App::forget_directory`]). Only what the answer shows by itself counts then: the copy of
    /// `identity.json` in it (Dispatch spec 4.3), which own one the Dispatch holds (Dispatch spec
    /// 6.1), the numbers of its receive keys, and its version (Dispatch spec 8.1). A read asked
    /// for later isn't affected, unless it turns out to be older than that.
    ///
    /// Returns the directory to send by, `None` when it is to be read again.
    pub(super) async fn take_directory_read(
        &mut self,
        pubky: &[u8; 32],
        read: DirectoryRead,
    ) -> Result<Option<CachedDirectory>, AppError> {
        let directory = read.result?;
        let version = directory.directory_version;
        if self.peer_requests.shows_newest(&read.mark, version) {
            let kept = self
                .keep_read_directory(pubky, &read.doc, read.began_ms, directory)
                .await?;
            return Ok(Some(kept));
        }
        let newest = self.see_documents(pubky, &directory).await?;
        let mut tx = self.tx()?;
        self.see_receive_keys(pubky, &newest, &directory, &mut tx)
            .await?;
        self.commit(tx).await?;
        self.see_directory_version(pubky, version).await?;
        self.usable_directory(pubky, &newest).await
    }

    /// Judge the copy of `identity.json` in a directory that doesn't count any more, as one from a
    /// Dispatch the counterparty left. They signed it, so it may still show an equivocation or a
    /// newer version (Dispatch spec 4.3). Nothing else of the directory is taken.
    pub(super) async fn see_identity_alone(
        &mut self,
        pubky: &[u8; 32],
        read: &DirectoryRead,
    ) -> Result<(), AppError> {
        if let Ok(directory) = &read.result
            && *pubky != self.state.meta.identity
        {
            let copy = directory.identity.clone();
            self.observe_peer_copy(pubky, copy, CopySource::Directory)
                .await?;
        }
        Ok(())
    }

    /// Take the copy of `identity.json` a counterparty's directory brought (Dispatch spec 4.3),
    /// and which own one its Dispatch holds (Dispatch spec 6.1). Returns the newest copy held.
    async fn see_documents(
        &mut self,
        pubky: &[u8; 32],
        directory: &Directory,
    ) -> Result<IdentityDoc, AppError> {
        let copy = directory.identity.clone();
        let held = self
            .take_peer_copy(pubky, copy, CopySource::Directory)
            .await?;
        self.note_known_version(pubky, directory.known_version)
            .await?;
        Ok(held)
    }

    /// The read of `pubky`'s directory at the Dispatch the copy held of its `identity.json`
    /// names (Dispatch wire 7.4.10), as a request that runs without the app, for a protocol
    /// that is to know the counterparty's apps before it sends them anything: a send reads the
    /// directory by itself. One already asked for under the same copy, by the app as it acts
    /// now, is shared. [`App::take_peer_directory`] takes the answer, and
    /// [`App::peer_certificates`] then has the certificates. The app asks in its own name, and a
    /// Dispatch that doesn't admit it (Dispatch spec 7) refuses.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the own identity; [`Refusal::NotNow`] for one seen equivocating,
    /// or one the app holds no copy of ([`App::begin_identity_lookup`]); a refusal of an app
    /// that is stopped; a store failure.
    pub async fn ask_peer_directory(&mut self, pubky: &[u8; 32]) -> Result<PeerAsk, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.refuse_own(pubky)?;
            self.refuse_equivocated(pubky).await?;
            let held = identity::held_copy(&self.reader(), pubky).await?;
            let (doc, _) = held.ok_or_else(no_copy)?;
            let inbox = doc.inbox();
            let authority = self.authority();
            let (url, version) = (inbox.url.clone(), doc.version());
            let asked = Asked::Directory(url, inbox.service_key, version, authority);
            let client = self.peer_client(pubky, &doc)?;
            let clock = Arc::clone(&self.env.clock);
            let load = Arc::downgrade(&self.peer_requests.load);
            let mark = self.peer_requests.directory_read(pubky);
            let request = async move {
                let began_ms = clock.now_ms();
                let result = client.directory(None).await;
                let read = DirectoryRead {
                    doc,
                    mark,
                    began_ms,
                    result,
                };
                let asked = AskedDirectory {
                    read,
                    authority,
                    load,
                };
                PeerRead::Directory(Box::new(asked))
            };
            Ok(self.share_ask(pubky, asked, Box::pin(request), false))
        })
        .await
    }

    /// Take the answer to [`App::ask_peer_directory`], as a send takes its own read of the
    /// directory. The copy of `identity.json` in it goes through the version floor and the
    /// equivocation check (Dispatch spec 4.3), and the number of each receive key counts as seen
    /// (Dispatch spec 8.1). The directory itself is held from then on, unless the app learnt of it
    /// otherwise since the ask, as by a send: this answer may be older.
    ///
    /// Only that copy counts where what the request was made under no longer stands (the
    /// counterparty moved to another Dispatch or was seen equivocating, or this app acts by
    /// another certificate or `identity.json` of its own), and where another app value asked, such
    /// as this app before it was closed. The answer changes nothing where it brought no directory.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for the answer to another ask; a refusal of an app that is stopped,
    /// which takes no answer; a store failure.
    pub async fn take_peer_directory(&mut self, answer: PeerAnswer) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let AskedDirectory {
                read,
                authority,
                load,
            } = answer.directory()?;
            let (pubky, at) = (read.doc.identity(), Address::of(&read.doc));
            let counts = self.asked_here(load) && self.still_stands(&pubky, &at, authority).await?;
            let taken = if counts {
                let directory = self.take_directory_read(&pubky, read.clone()).await;
                directory.map(|_| ())
            } else {
                self.see_identity_alone(&pubky, read).await
            };
            match taken {
                // As good as not read.
                Err(AppError::Store(StoreError::TooLarge { .. })) => self.reload_now().await,
                Err(error) if super::send::is_local(&error) => Err(error),
                Ok(()) | Err(_) => Ok(()),
            }
        })
        .await
    }

    /// The certificates of `pubky`'s current apps, as far as the app holds them: those in the
    /// directory it holds, each verified with that identity's key, that a send would go by now
    /// (Dispatch wire 3.8). So each is unexpired, and current in the newest copy held of
    /// `identity.json` ([`IdentityDoc::current_now`]), wherever and whenever the directory was
    /// read. No request is made.
    ///
    /// While a renewal is open, the earlier certificate counts like the listed one, and it is what
    /// the directory shows until the app takes the renewal. [`IdentityDoc::listed_cert`] tells
    /// them apart, for a caller that goes by the listed one alone. Where the certificate of a
    /// listed app is missing here, another read of the directory may bring it
    /// ([`App::ask_peer_directory`]).
    ///
    /// Empty when the app holds no directory, as one too large to keep, or no copy of
    /// `identity.json`, and for an identity seen equivocating (Dispatch spec 4.3).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn peer_certificates(&self, pubky: &[u8; 32]) -> Result<Vec<AppCert>, AppError> {
        if self.has_equivocated(pubky).await? {
            return Ok(Vec::new());
        }
        let Some((doc, _)) = identity::held_copy(&self.reader(), pubky).await? else {
            return Ok(Vec::new());
        };
        let held = self.cached_directory(pubky).await?;
        let apps = held.map(|held| held.apps).unwrap_or_default();
        let now = self.now();
        let records = apps
            .iter()
            .filter_map(|app| AppRecord::verify(&app.record, pubky).ok());
        let current = records.filter(|record| is_current(record, &doc, now));
        Ok(current.map(|record| record.cert().clone()).collect())
    }

    /// The directory of `pubky` read again, while the app waits.
    fn read_directory<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        doc: &'a IdentityDoc,
        invite_code: Option<&'a str>,
    ) -> std::pin::Pin<
        Box<impl std::future::Future<Output = Result<CachedDirectory, AppError>> + Send + 'a>,
    > {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(self.read_directory_inner(pubky, doc, invite_code))
    }

    async fn read_directory_inner(
        &mut self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        invite_code: Option<&str>,
    ) -> Result<CachedDirectory, AppError> {
        let began_ms = self.now();
        let directory = if *pubky == self.state.meta.identity {
            let result = self.client.directory(None).await;
            self.take(result).await?
        } else {
            let client = self.peer_client(pubky, doc)?;
            client.directory(invite_code).await?
        };
        // The app waited, so it learnt nothing else meanwhile.
        self.keep_read_directory(pubky, doc, began_ms, directory)
            .await
    }

    /// Keep `directory`, read under `doc` from `began_ms` on, and send again what a provider
    /// loss since the one held may have lost.
    async fn keep_read_directory(
        &mut self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        began_ms: u64,
        directory: Directory,
    ) -> Result<CachedDirectory, AppError> {
        let own = *pubky == self.state.meta.identity;
        // Read now, not before the request: the re-sends after a loss are then made once.
        let previous = self.cached_directory(pubky).await?;
        // Apps whose entry didn't verify are left out of the directory, and the others used
        // (Dispatch spec 8.1).
        for app_id in &directory.skipped {
            self.unreachable(pubky, *app_id);
        }
        let mut newest = doc.clone();
        let held = if own {
            // The directory's copy is newer than the one held: taken (Dispatch spec 4.3).
            if doc.compare(&directory.identity) == VersionOrder::Newer {
                self.take_own_copy(directory.identity.clone()).await?;
                newest = self.state.own_doc.clone();
            }
            newest.clone()
        } else {
            // The version the directory shows, though the app may hold a newer one since.
            if directory.identity.version() > newest.version() {
                newest = directory.identity.clone();
            }
            self.see_documents(pubky, &directory).await?
        };
        let cached = CachedDirectory {
            origin: doc.inbox().url.clone(),
            service_key: doc.inbox().service_key,
            generation: doc.generation(),
            identity_version: newest.version(),
            directory_version: directory.directory_version,
            apps_version: directory.apps_version,
            apps: directory
                .apps
                .iter()
                .map(|app| CachedApp {
                    app_id: app.app_id,
                    record: app.record.signed().clone(),
                    receive_key: app.receive_key.as_ref().map(|k| k.signed().clone()),
                })
                .collect(),
            stale: false,
            read_ms: began_ms.min(self.now()),
        };
        let mut tx = self.tx()?;
        let floors = self
            .see_receive_keys(pubky, &held, &directory, &mut tx)
            .await?;
        // One that names another Dispatch or generation is read again there, and that read
        // compares with the directory held before (Dispatch spec 8.1).
        if !cached.is_under(&newest) {
            self.commit(tx).await?;
            return Ok(cached);
        }
        self.commit_directory(tx, pubky, &cached, &floors).await?;
        // A provider loss since the copy held: the old Dispatch's accepted messages since the
        // previous check are sent again to the new one (Dispatch spec 8.1).
        if let Some(previous) = previous
            && !own
            && (previous.origin != cached.origin || previous.generation != cached.generation)
            && newest
                .body()
                .recovery_from
                .is_some_and(|lost| lost >= previous.generation)
        {
            self.resend_since(pubky, previous.read_ms).await?;
        }
        Ok(cached)
    }

    /// Commit `tx` with `cached` as `pubky`'s directory. A store that refuses it as too large
    /// keeps its stub and `floors`, the highest `n` seen of its receive keys: what the
    /// recipient's Dispatch answers never decides whether a message to it stays queued, and an
    /// older key is refused at the next read all the same (Dispatch spec 8.1).
    async fn commit_directory(
        &mut self,
        mut tx: Tx,
        pubky: &[u8; 32],
        cached: &CachedDirectory,
        floors: &HashMap<String, u64>,
    ) -> Result<(), AppError> {
        self.peer_requests.directory_learnt(pubky);
        keep_directory(&mut tx, pubky, cached)?;
        match self.commit(tx).await {
            Err(AppError::Store(StoreError::TooLarge { .. })) => {
                self.reload_now().await?;
                let mut tx = self.tx()?;
                tx.put(&dir_key(pubky), &cached.stub())?;
                for (slot, n) in floors {
                    tx.put(slot, n)?;
                }
                self.commit(tx).await
            }
            committed => committed,
        }
    }

    /// Drop `pubky`'s cached directory, so the next send reads it again. The answer to a read
    /// asked for before isn't kept either.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn forget_directory(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.peer_requests.directory_learnt(pubky);
            let mut tx = self.tx()?;
            tx.delete(&dir_key(pubky))?;
            self.commit(tx).await
        })
        .await
    }

    /// An answer of `pubky`'s Dispatch shows its directory at `version`: an older one held is read
    /// again before the next send (Dispatch spec 8.1), and one that a read still out brings isn't
    /// kept.
    pub(super) async fn see_directory_version(
        &mut self,
        pubky: &[u8; 32],
        version: u64,
    ) -> Result<(), AppError> {
        self.peer_requests.directory_shown(pubky, version);
        if let Some(mut held) = self.cached_directory(pubky).await?
            && version > held.directory_version
        {
            self.peer_requests.ask_directory_anew(pubky);
            held.stale = true;
            let mut tx = self.tx()?;
            keep_directory(&mut tx, pubky, &held)?;
            self.commit(tx).await?;
        }
        Ok(())
    }

    /// Read `pubky`'s directory again before the next send, also when an answer to an earlier
    /// read of it comes until then.
    pub(crate) async fn mark_directory_stale(&mut self, pubky: &[u8; 32]) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        self.mark_directory_stale_in(&mut tx, pubky).await?;
        self.commit(tx).await
    }

    /// [`App::mark_directory_stale`] in the commit of `tx`.
    pub(super) async fn mark_directory_stale_in(
        &mut self,
        tx: &mut Tx,
        pubky: &[u8; 32],
    ) -> Result<(), AppError> {
        self.peer_requests.directory_learnt(pubky);
        if let Some(mut held) = self.cached_directory(pubky).await? {
            held.stale = true;
            keep_directory(tx, pubky, &held)?;
        }
        Ok(())
    }

    /// The apps of `pubky` a message of `kind` would go to now (Dispatch spec 8.1), reading
    /// its `identity.json` and directory as a send would.
    ///
    /// # Errors
    ///
    /// As a send's directory read.
    pub async fn recipients_for(
        &mut self,
        pubky: &[u8; 32],
        message: &Message,
    ) -> Result<Vec<[u8; 16]>, AppError> {
        Box::pin(async move {
            let _reads = self.begin_reads();
            self.ready_local().await?;
            let (routes, _) = self.routes(pubky, message, None).await?;
            Ok(routes.into_iter().map(|r| r.app_id).collect())
        })
        .await
    }

    /// The recipients of `message` and the `apps_version` they were chosen for. A cached
    /// directory that leaves no app is read again once before the counterparty counts as
    /// unreachable (Dispatch spec 8.1).
    pub(crate) fn routes<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        message: &'a Message,
        invite_code: Option<&'a str>,
    ) -> std::pin::Pin<Box<impl std::future::Future<Output = Routed> + Send + 'a>> {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(self.routes_inner(pubky, message, invite_code))
    }

    async fn routes_inner(
        &mut self,
        pubky: &[u8; 32],
        message: &Message,
        invite_code: Option<&str>,
    ) -> Routed {
        let directory = self.directory_of(pubky, invite_code).await?;
        let doc = self.peer_identity(pubky, false).await?;
        let routes = self.choose(pubky, &doc, &directory, message).await?;
        if !routes.is_empty() {
            return Ok((routes, directory.apps_version));
        }
        let directory = self.read_directory(pubky, &doc, invite_code).await?;
        let doc = self.peer_identity(pubky, false).await?;
        let routes = self.choose(pubky, &doc, &directory, message).await?;
        if routes.is_empty() {
            return Err(no_reachable_app());
        }
        Ok((routes, directory.apps_version))
    }

    /// The apps of a directory a message goes to, each with a checked receive key.
    pub(super) fn choose<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        doc: &'a IdentityDoc,
        directory: &'a CachedDirectory,
        message: &'a Message,
    ) -> std::pin::Pin<
        Box<impl std::future::Future<Output = Result<Vec<Route>, AppError>> + Send + 'a>,
    > {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(self.choose_inner(pubky, doc, directory, message))
    }

    async fn choose_inner(
        &mut self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        directory: &CachedDirectory,
        message: &Message,
    ) -> Result<Vec<Route>, AppError> {
        let now = self.now();
        let own = *pubky == self.state.meta.identity;
        let mut routes = Vec::new();
        let mut tx = self.tx()?;
        let mut floors = HashMap::new();
        // Each app is listed once (Dispatch wire 7.4.10): one listed twice can't be judged,
        // and goes unreachable.
        let mut listed: HashMap<[u8; 16], usize> = HashMap::new();
        for app in &directory.apps {
            let count = listed.entry(app.app_id).or_insert(0);
            *count = count.saturating_add(1);
        }
        for app in &directory.apps {
            if own && app.app_id == self.state.meta.app_id {
                continue;
            }
            match listed.get_mut(&app.app_id) {
                Some(count) if *count > 1 => {
                    // Reported once, every copy skipped.
                    if *count != usize::MAX {
                        *count = usize::MAX;
                        self.unreachable(pubky, app.app_id);
                    }
                    continue;
                }
                _ => {}
            }
            let Ok(record) = AppRecord::verify(&app.record, pubky) else {
                self.unreachable(pubky, app.app_id);
                continue;
            };
            let cert = record.cert();
            if cert.app_id() != app.app_id || !is_current(&record, doc, now) {
                continue;
            }
            // Dispatch spec 3.4: the certificate allows the kind and `accepts` lists it, and
            // the protocol's narrower rule holds.
            if !self.protocols.receives(&message.kind, cert) || !record.accepts(&message.kind) {
                continue;
            }
            // The kind's protocol has `receives` above; its narrower rule reads its own state.
            let Some(owner) = self.protocols.of_kind(&message.kind).cloned() else {
                continue;
            };
            let store = std::sync::Arc::clone(self.env.store.store());
            let view = LocalView::new(
                self.state.meta.identity,
                self.state.meta.app_id,
                store.as_ref(),
                &self.ns,
                &owner.name,
            );
            if !owner.protocol.sends_to(message, &record, &view) {
                continue;
            }
            let checked = match &app.receive_key {
                Some(signed) => {
                    self.check_receive_key(pubky, &record, signed, &mut floors, &mut tx)
                        .await?
                }
                None => None,
            };
            match checked {
                Some(key) => routes.push(Route {
                    app_id: app.app_id,
                    recipient: Recipient::new(key.x25519()),
                }),
                None => self.unreachable(pubky, app.app_id),
            }
        }
        self.commit(tx).await?;
        Ok(routes)
    }

    fn unreachable(&mut self, pubky: &[u8; 32], app_id: [u8; 16]) {
        self.events.push(AppEvent::UnreachableApp {
            identity: *pubky,
            app_id,
        });
    }

    /// Count the receive keys `directory` shows as seen, whether or not a message goes to them:
    /// from then on a key with a lower number is refused (Dispatch spec 8.1, check 4). Only those
    /// of an app current in `doc`, the newest `identity.json` held, count: a certificate that a
    /// renewal replaced says nothing about the app's keys any more. Returns the highest numbers,
    /// as [`App::check_receive_key`] does in `floors`.
    async fn see_receive_keys(
        &mut self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        directory: &Directory,
        tx: &mut Tx,
    ) -> Result<HashMap<String, u64>, AppError> {
        let now = self.now();
        let own = *pubky == self.state.meta.identity;
        let mut floors = HashMap::new();
        for app in &directory.apps {
            let Some(key) = &app.receive_key else {
                continue;
            };
            // Another identity may list an app with this app's signing key, and so its App ID.
            let me = own && app.app_id == self.state.meta.app_id;
            if !me && is_current(&app.record, doc, now) {
                self.check_receive_key(pubky, &app.record, key.signed(), &mut floors, tx)
                    .await?;
            }
        }
        Ok(floors)
    }

    /// The checks of Dispatch spec 8.1 on one receive key record: its signature with the
    /// record's key, its identity and App ID, its kid derived from a key not of low order
    /// (the core's [`ReceiveKeyRecord::verify`]), and an `n` not below the highest seen for
    /// the app, which then moves up.
    ///
    /// `floors` holds the highest `n` taken so far in this answer, ahead of `tx`'s commit,
    /// so a second record of the same app in one answer is checked against the first: the
    /// floor only goes up (Dispatch spec 4.4).
    async fn check_receive_key(
        &mut self,
        pubky: &[u8; 32],
        record: &AppRecord,
        signed: &SignedDoc,
        floors: &mut HashMap<String, u64>,
        tx: &mut super::state::Tx,
    ) -> Result<Option<ReceiveKeyRecord>, AppError> {
        let Ok(key) = ReceiveKeyRecord::verify(signed, record.cert()) else {
            return Ok(None);
        };
        if key.body().identity != *pubky {
            return Ok(None);
        }
        let slot = highest_n_key(pubky, &record.cert().app_id());
        let highest: u64 = match floors.get(&slot) {
            Some(highest) => *highest,
            None => self.reader().get(&slot).await?.unwrap_or(0),
        };
        if key.n() < highest {
            floors.insert(slot, highest);
            return Ok(None);
        }
        if key.n() > highest {
            tx.put(&slot, &key.n())?;
        }
        floors.insert(slot, key.n());
        Ok(Some(key))
    }

    /// The records of a `409 stale_key` answer (Dispatch wire 7.6): each current record is
    /// checked as a directory's and replaces the cached one; apps no longer current leave
    /// the cache; apps added since are checked against `doc`, which was read again if the copy
    /// held didn't list them ([`names_unlisted_app`]), and join it; the `apps_version` moves on.
    /// An app no longer current, or a kid the service doesn't know, makes the next seal read
    /// the directory again. A `current` whose `receive_keys`, `not_current` and `added_apps`
    /// together name an App ID twice is refused: nothing is taken from it, and the directory
    /// is read again. So is one missing any member the wire lists as required, or holding one
    /// as `null`: `receive_keys`, `not_current`, `unknown_kids`, `added_apps` and
    /// `apps_version`. A sender then never seals again for a set of apps that part of an
    /// answer left out.
    pub(crate) fn take_stale_key<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        doc: &'a IdentityDoc,
        current: &'a Value,
    ) -> std::pin::Pin<Box<impl std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(self.take_stale_key_inner(pubky, doc, current))
    }

    async fn take_stale_key_inner(
        &mut self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        current: &Value,
    ) -> Result<(), AppError> {
        if !stale_key_reads(current) || names_an_app_twice(current) {
            return self.mark_directory_stale(pubky).await;
        }
        let Some(mut cached) = self.cached_directory(pubky).await? else {
            return Ok(());
        };
        if cached.stale && cached.apps.is_empty() {
            // A stub, or a copy without apps read again before the next seal anyway: the
            // answer has nothing to update.
            return Ok(());
        }
        let mut tx = self.tx()?;
        let mut floors = HashMap::new();
        for entry in array(current, "receive_keys") {
            let (Some(app_id), Some(signed)) =
                (app_id_of(entry, "app_id"), doc_of(entry, "record"))
            else {
                continue;
            };
            let Some(index) = cached.apps.iter().position(|a| a.app_id == app_id) else {
                continue;
            };
            let Some(app) = cached.apps.get(index) else {
                continue;
            };
            let Ok(record) = AppRecord::verify(&app.record, pubky) else {
                continue;
            };
            if self
                .check_receive_key(pubky, &record, &signed, &mut floors, &mut tx)
                .await?
                .is_some()
                && let Some(app) = cached.apps.get_mut(index)
            {
                app.receive_key = Some(signed);
            }
        }
        let gone: Vec<[u8; 16]> = current
            .get("not_current")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .filter_map(|text| pubky_dispatch_core::enc::app_id_decode(text).ok())
            .collect();
        cached.apps.retain(|app| !gone.contains(&app.app_id));
        for (app_id, signed_record, receive_key) in added_apps(current) {
            let Ok(record) = AppRecord::verify(&signed_record, pubky) else {
                continue;
            };
            if record.cert().app_id() != app_id || !doc.current_now(&app_id, &record.cert().hash())
            {
                // If the Homeserver's `identity.json` hasn't caught up to an updated
                // certificate carried in `added_apps`, mark the directory stale so the
                // next send reads `GET /directory` (Dispatch wire 7.4.10, 7.6).
                if record.cert().app_id() == app_id {
                    cached.stale = true;
                }
                continue;
            }
            if self
                .check_receive_key(pubky, &record, &receive_key, &mut floors, &mut tx)
                .await?
                .is_some()
            {
                cached.apps.retain(|a| a.app_id != app_id);
                cached.apps.push(CachedApp {
                    app_id,
                    record: signed_record,
                    receive_key: Some(receive_key),
                });
            }
        }
        if let Some(version) = current.get("apps_version").and_then(Value::as_u64) {
            cached.apps_version = version;
        }
        // A kid in `unknown_kids` names no app, so the copy held still seals to it: the
        // directory says which key replaced it, or that its app has none (Dispatch wire
        // 7.6). A service that always answers so costs at most a read for each re-seal of a
        // try.
        if !gone.is_empty() || array(current, "unknown_kids").next().is_some() {
            cached.stale = true;
        }
        self.commit_directory(tx, pubky, &cached, &floors).await
    }

    // ---------------------------------------------------------------------------------
    // The own identity.json at counterparties' Dispatches (Dispatch spec 6.1, 12.2 step 5)

    pub(crate) async fn peer_dispatch(&self, pubky: &[u8; 32]) -> Result<PeerDispatch, AppError> {
        Ok(self
            .reader()
            .get(&peer_key(pubky))
            .await?
            .unwrap_or_default())
    }

    /// The version of the own `identity.json` a counterparty's Dispatch named in a signed
    /// answer: its word, which may be lower than what the app delivered (a rollback, a
    /// provider change).
    pub(crate) async fn note_known_version(
        &mut self,
        pubky: &[u8; 32],
        known: Option<u64>,
    ) -> Result<(), AppError> {
        let mut peer = self.peer_dispatch(pubky).await?;
        if peer.known_version == known {
            return Ok(());
        }
        peer.known_version = known;
        let mut tx = self.tx()?;
        tx.put(&peer_key(pubky), &peer)?;
        self.commit(tx).await
    }

    /// Whether `pubky`'s Dispatch, by its last answer, holds the own `identity.json` in no
    /// version or an older one.
    pub(super) async fn owes_identity(&self, pubky: &[u8; 32]) -> Result<bool, AppError> {
        let current = self.state.own_doc.version();
        self.lacks_own_version(pubky, current).await
    }

    async fn lacks_own_version(&self, pubky: &[u8; 32], version: u64) -> Result<bool, AppError> {
        let known = self.peer_dispatch(pubky).await?.known_version;
        Ok(known.is_none_or(|known| known < version))
    }

    /// The delivery of the own `identity.json` to the Dispatch `doc` names (`PUT /peers`,
    /// Dispatch wire 7.4.5), for the lane to `pubky`. [`App::take_handed_over`] takes the
    /// answer.
    pub(super) fn ask_hand_over(
        &self,
        pubky: &[u8; 32],
        doc: &IdentityDoc,
        invite_code: Option<String>,
    ) -> Result<LaneRequest, AppError> {
        let client = Arc::new(self.peer_client(pubky, doc)?);
        let own = self.state.own_doc.clone();
        let at = Address::of(doc);
        let (asks, signed) = (Arc::clone(&client), own.signed().clone());
        let start = async move {
            let invite_code = invite_code.as_deref();
            asks.start_put_peers(&signed, invite_code).await
        };
        Ok(
            self.lane_request(at, false, false, start, move |started| async move {
                let result = match started {
                    Ok(call) => client.finish_put_peers(call).await,
                    Err(error) => Err(error),
                };
                Came::HandedOver(Box::new(HandedOver { own, result }))
            }),
        )
    }

    /// Take the answer to a delivery of the own `identity.json`.
    ///
    /// # Errors
    ///
    /// The equivocation alarm when the Dispatch holds another body of the own document at
    /// this version (Dispatch wire 7.4.5); a failed call.
    pub(super) async fn take_handed_over(
        &mut self,
        pubky: &[u8; 32],
        handed: HandedOver,
    ) -> Result<(), AppError> {
        match handed.result {
            Ok(answer) => {
                self.note_known_version(pubky, Some(answer.known_version.unwrap_or(answer.version)))
                    .await
            }
            Err(ClientError::Dispatch {
                code: ErrorCode::StaleIdentity,
                current,
                ..
            }) => self.held_elsewhere(pubky, &handed.own, &current).await,
            Err(error) => Err(error.into()),
        }
    }

    /// Deliver the own `identity.json` to `pubky`'s Dispatch whatever version its last answer
    /// named, while the app waits.
    ///
    /// # Errors
    ///
    /// As [`App::take_handed_over`].
    pub(crate) fn deliver_own_identity<'a>(
        &'a mut self,
        pubky: &'a [u8; 32],
        doc: &'a IdentityDoc,
    ) -> std::pin::Pin<Box<impl std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        // Boxed where it is made, as `App::try_item` says.
        Box::pin(async move {
            let client = self.peer_client(pubky, doc)?;
            let own = self.state.own_doc.clone();
            let handed = HandedOver {
                result: client.put_peers(own.signed(), None).await,
                own,
            };
            self.take_handed_over(pubky, handed).await
        })
    }

    /// Whether the copy held of `pubky`'s `identity.json` names `address`.
    pub(super) async fn is_at(
        &self,
        pubky: &[u8; 32],
        address: &Address,
    ) -> Result<bool, AppError> {
        let held = identity::held_copy(&self.reader(), pubky).await?;
        Ok(held.is_some_and(|(doc, _)| Address::of(&doc) == *address))
    }

    /// `409 stale_identity` at `PUT /peers`: the Dispatch holds another body of the own
    /// document at this version, which is equivocation (an alarm), or a newer version,
    /// which the app reads from its Homeserver.
    async fn held_elsewhere(
        &mut self,
        pubky: &[u8; 32],
        own: &IdentityDoc,
        current: &Value,
    ) -> Result<(), AppError> {
        if let Some(held) = doc_of(current, "identity")
            && let Ok(held) = IdentityDoc::verify(&held, &self.state.meta.identity)
            && held.version() == own.version()
            && held.body_hash() != own.body_hash()
        {
            return Err(self
                .raise(Alarm::Equivocation {
                    version: own.version(),
                })
                .await);
        }
        let version = current.get("version").and_then(Value::as_u64);
        let me = self.state.meta.identity;
        let newer = |app: &Self| version.is_some_and(|v| v > app.state.own_doc.version());
        // The answer shows no newer document, so a read that brought none isn't made again for
        // each such answer: a counterparty would decide how often the app reads.
        if newer(self) && self.may_reread(&me) {
            self.refresh_identity().await?;
            if newer(self) {
                self.peer_rereads.insert(me, self.now());
            }
        }
        self.note_known_version(pubky, version).await
    }

    /// After an own `identity.json` that removes an app or closes a renewal, note that it goes
    /// to the Dispatches the app wrote to in the last 30 days whose copy is older, by the
    /// `known_version` they last answered (Dispatch spec 12.2 step 5, 3.2). Each goes in its
    /// counterparty's lane, of whom it `may_go` to. One that doesn't go or fails stays owed, and
    /// the next flush notes it again.
    pub(super) async fn note_owed_identities(
        &mut self,
        may_go: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<(), AppError> {
        let own = self.state.own_doc.clone();
        let mut judged: PeersDoc = self.reader().get(PEERS_DOC).await?.unwrap_or_default();
        let before = judged.clone();
        let mut owed = Vec::new();
        for rest in std::mem::take(&mut judged.owed) {
            if let Ok(pubky) = pubky_dispatch_core::enc::pubky_key(&rest)
                && self.lacks_own_version(&pubky, judged.version).await?
            {
                owed.push(rest);
            }
        }
        if own.version() > judged.version {
            let removed = own.body().removed.iter();
            let removed: Vec<String> = removed.map(|r| zbase32_encode(&r.app_id)).collect();
            let renewed = own.body().renewed.iter();
            let closed: Vec<String> = renewed
                .filter(|r| r.until.is_some())
                .map(|r| b64(&r.cert))
                .collect();
            // Without an earlier judgement, any removal or closed renewal counts as new.
            if removed.iter().any(|r| !judged.removed.contains(r))
                || closed.iter().any(|c| !judged.closed.contains(c))
            {
                let peers = self.reader().scan::<PeerDispatch>(PEER_PREFIX).await?;
                for (rest, _) in peers {
                    if !owed.contains(&rest) {
                        owed.push(rest);
                    }
                }
            }
            judged = PeersDoc {
                version: own.version(),
                removed,
                closed,
                owed: Vec::new(),
            };
        }
        let now = self.now();
        for rest in owed {
            let Ok(pubky) = pubky_dispatch_core::enc::pubky_key(&rest) else {
                continue;
            };
            let sent = self.peer_dispatch(&pubky).await?.last_sent_ms;
            let is_recent = sent.is_some_and(|at| now.saturating_sub(at) < PEER_DELIVERY_MS);
            if is_recent && self.owes_identity(&pubky).await? {
                if may_go(&pubky) {
                    self.lanes.identity_due(pubky);
                }
                judged.owed.push(rest);
            }
        }
        if judged == before {
            return Ok(());
        }
        let mut tx = self.tx()?;
        tx.put(PEERS_DOC, &judged)?;
        self.commit(tx).await
    }
}

/// No app of a counterparty's directory takes a message (Dispatch spec 8.1).
pub(super) fn no_reachable_app() -> AppError {
    Refusal::NotNow("Dispatch spec 8.1: no reachable app of the counterparty takes the kind".into())
        .into()
}

/// Dispatch wire 3.8 checks 1 to 6 for a sender, of a record that verified: the certificate it
/// carries is unexpired now, and current with it in `doc`, the newest `identity.json` held.
fn is_current(record: &AppRecord, doc: &IdentityDoc, now: u64) -> bool {
    let cert = record.cert();
    !cert.expired_at(now) && !record.is_ahead(now) && doc.current_now(&cert.app_id(), &cert.hash())
}

/// Cache `cached` as `pubky`'s directory, or, when it is over the store's value size, its
/// stub ([`CachedDirectory::stub`]): a directory may take up to 104 MiB at an app limit of
/// 255 (Dispatch wire 9), and one too large to keep is read again at each send instead, which
/// then still goes, and still finds a provider loss since the read before (Dispatch spec 8.1).
fn keep_directory(tx: &mut Tx, pubky: &[u8; 32], cached: &CachedDirectory) -> Result<(), AppError> {
    let key = dir_key(pubky);
    let size = super::state::encode(cached)?
        .len()
        .saturating_add(key.len());
    if u64::try_from(size).unwrap_or(u64::MAX) <= crate::store::MAX_VALUE_BYTES {
        tx.put(&key, cached)
    } else {
        tx.put(&key, &cached.stub())
    }
}

/// The apps `409 stale_key` says were added since: each with its record and its receive key.
fn added_apps(current: &Value) -> impl Iterator<Item = ([u8; 16], SignedDoc, SignedDoc)> {
    array(current, "added_apps").filter_map(|entry| {
        Some((
            app_id_of(entry, "app_id")?,
            doc_of(entry, "app_record")?,
            doc_of(entry, "record")?,
        ))
    })
}

/// Whether `409 stale_key` with `current` names an added app that `doc` doesn't list, so
/// `pubky`'s `identity.json` is to be read again before its records are taken
/// ([`App::take_stale_key`]).
pub(super) fn names_unlisted_app(pubky: &[u8; 32], doc: &IdentityDoc, current: &Value) -> bool {
    stale_key_reads(current)
        && !names_an_app_twice(current)
        && added_apps(current).any(|(app_id, record, _)| {
            AppRecord::verify(&record, pubky).map_or(true, |record| {
                !doc.current_now(&app_id, &record.cert().hash())
            })
        })
}

fn array<'a>(value: &'a Value, name: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn app_id_of(value: &Value, name: &str) -> Option<[u8; 16]> {
    pubky_dispatch_core::enc::app_id_decode(value.get(name)?.as_str()?).ok()
}

fn doc_of(value: &Value, name: &str) -> Option<SignedDoc> {
    SignedDoc::from_strict_value(value.get(name)?).ok()
}

/// Whether a `409 stale_key`'s `current` holds every member Dispatch wire 7.6 lists, none
/// marked optional there: the four lists, present and arrays, and `apps_version`.
fn stale_key_reads(current: &Value) -> bool {
    let Ok(current) = Obj::of(current, "Dispatch wire 7.6: a stale_key's current") else {
        return false;
    };
    ["receive_keys", "not_current", "unknown_kids", "added_apps"]
        .iter()
        .all(|name| current.required_list(name).is_ok())
        && current.u64("apps_version").is_ok()
}

/// Whether a `409 stale_key`'s `current` names an App ID more than once across its
/// `receive_keys`, `not_current` and `added_apps` (Dispatch wire 7.6).
fn names_an_app_twice(current: &Value) -> bool {
    let not_current = array(current, "not_current")
        .filter_map(Value::as_str)
        .filter_map(|text| pubky_dispatch_core::enc::app_id_decode(text).ok());
    let mut seen = HashSet::new();
    array(current, "receive_keys")
        .chain(array(current, "added_apps"))
        .filter_map(|entry| app_id_of(entry, "app_id"))
        .chain(not_current)
        .any(|app_id| !seen.insert(app_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A counterparty's lookups at the service, stored under the current format's keys.
    #[test]
    fn test_directory_lookup_keys_spell_the_current_names() {
        let id = "y".repeat(52);
        assert_eq!(
            dispatch_read_key(&[0; 32]),
            format!("ident/{id}/dispatch_read")
        );
        assert_eq!(
            dispatch_lookups_key(&[0; 32]),
            format!("ident/{id}/dispatch_lookups")
        );
    }

    #[test]
    fn test_directory_stale_key_members_read_leniently() {
        let current = json!({ "receive_keys": [ { "app_id": "x", "record": 1 } ],
                              "not_current": ["not-an-id"], "apps_version": 5 });
        assert_eq!(array(&current, "receive_keys").count(), 1);
        let entry = array(&current, "receive_keys").next().unwrap();
        assert!(app_id_of(entry, "app_id").is_none());
        assert!(doc_of(entry, "record").is_none());
        assert_eq!(array(&current, "added_apps").count(), 0);
    }

    fn directory_of(apps: usize, record_bytes: usize) -> CachedDirectory {
        CachedDirectory {
            origin: "https://bob-dispatch.example".into(),
            service_key: [3; 32],
            generation: 4,
            identity_version: 7,
            directory_version: 9,
            apps_version: 2,
            apps: (0..apps)
                .map(|n| CachedApp {
                    app_id: [u8::try_from(n).unwrap(); 16],
                    record: SignedDoc {
                        body: "A".repeat(record_bytes),
                        sig: "A".repeat(86),
                    },
                    receive_key: None,
                })
                .collect(),
            stale: false,
            read_ms: 11,
        }
    }

    /// The value `tx` puts at `pubky`'s directory key.
    fn kept(tx: &Tx, pubky: &[u8; 32]) -> CachedDirectory {
        let key = dir_key(pubky);
        let value = tx
            .pending_writes()
            .iter()
            .find_map(|write| match write {
                crate::store::Write::Put { key: k, value, .. } if k == key.as_bytes() => {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        super::super::state::decode(&value).unwrap()
    }

    #[test]
    fn test_directory_over_the_value_size_is_kept_as_its_stub() {
        // 38 apps of 450 KB each: over the 16 MiB value size, as a directory at an app limit
        // of 255 may be (Dispatch wire 9).
        let big = directory_of(38, 450_000);
        let mut tx = Tx::new("ns");
        keep_directory(&mut tx, &[1; 32], &big).unwrap();
        let stub = kept(&tx, &[1; 32]);
        assert!(stub.apps.is_empty() && stub.stale);
        assert_eq!(
            (stub.origin.as_str(), stub.generation, stub.read_ms),
            (big.origin.as_str(), big.generation, big.read_ms)
        );
        assert_eq!(
            (
                stub.identity_version,
                stub.directory_version,
                stub.apps_version
            ),
            (7, 9, 2)
        );
        // One that fits is kept whole.
        let small = directory_of(2, 1_000);
        let mut tx = Tx::new("ns");
        keep_directory(&mut tx, &[1; 32], &small).unwrap();
        assert_eq!(kept(&tx, &[1; 32]), small);
    }

    #[test]
    fn test_directory_keys_sort_by_identity_and_app() {
        let a = highest_n_key(&[1; 32], &[2; 16]);
        assert!(a.starts_with("rkn/"));
        assert!(dir_key(&[1; 32]).starts_with(DIR_PREFIX));
        assert!(peer_key(&[1; 32]).starts_with(PEER_PREFIX));
    }
}
