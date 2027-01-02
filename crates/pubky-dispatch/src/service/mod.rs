//! The Dispatch service: the processing order of every request (Dispatch wire 7.3) and the
//! endpoints, as the [`Handler`] behind the HTTP transport.
//!
//! Each request to an account runs in one transaction on it ([`crate::store`]): its time is
//! stamped, its caller authenticated, the staged gate applied, then the endpoint. The
//! account and its mark are judged together first, before the lock and again under it
//! (Dispatch wire 7.3 steps 2 and 10, `marking`). Every answer is signed with the service key,
//! the one key the service signs with, by the key the verdict gives (Dispatch wire 7.1, 7.3
//! Table 2). An answer that carries a `seq`, a proof or a head is signed under the account's
//! lock and goes out only once the commit is durable and the account's mark has moved to its
//! head (Dispatch wire 7.3 step 10).
//!
//! Every endpoint in the HTTP routing table ([`crate::http::route::route`]) is dispatched
//! here, except freeze, unfreeze, export and import, which currently answer `503 unavailable`.
//! Notifying entries and eligible connect requests queue webhooks in their own transaction.
//! [`Service::deliver_pushes_until`] sends them to the relays.
//!
//! An account a restored database brought back after its erasure is erased again at its
//! judgement, before anything is served or signed for it (Dispatch wire 7.3, Table 1;
//! `erase`).

mod account;
mod admission;
mod allow;
mod app_keys;
mod apps;
pub mod batch;
mod claims;
mod connect;
mod directory;
mod enroll;
mod erase;
#[cfg(any(test, feature = "test-util"))]
mod erasure_testing;
#[cfg(any(test, feature = "test-util"))]
pub use erasure_testing::{ErasureFaults, ErasureOutcome};
mod feed;
mod handover;
mod identity;
mod inbox;
mod marking;
mod peers;
mod purge;
mod push;
mod records;
mod recovery;
mod retention;
pub mod rules;
mod signed;
mod sweeps;
mod upload;
pub(crate) mod verdict;
mod webhooks;

#[cfg(any(test, feature = "test-util"))]
pub use marking::RequestPause;
pub use push::Resolver;
pub use recovery::AdmissionEnd;
pub use webhooks::PushRound;
#[cfg(any(test, feature = "test-util"))]
pub use webhooks::RelayRoute;

use std::sync::Arc;

use pubky_dispatch_core::{
    chain::SignedHead,
    http::{self as wire_http, RequestTarget, header},
    records::{AppCert, IdentityDoc},
};

use crate::{
    changes::ChangeHub,
    http::{
        DispatchRequest, DispatchResponse, Handler, HandlerFuture, Refusal,
        error::{ApiError, ErrorCode, is_failed_authentication},
        route::Call,
        source::NetworkSource,
    },
    keys::{KeyStore, ServiceSigner},
    limits::Limits,
    marks::MarkStore,
    ratelimit::{FailedAuthentications, KeyedWindows, MinuteWindows},
    store::{AccountTxn, MarkCoverage, ServiceRun, ServiceStore, Store, StoreError},
    time::TrustedTime,
};

use self::rules::{Caller, Claimed, decode_claim, names_this_service, staged_gate};
use self::signed::{AnswerTime, Asked, Received, sign_answer};
use self::verdict::{RequestClass, Route};
use pubky_dispatch_core::http::Uncompared;

/// How many claims whose time has passed one request deletes at most (Dispatch wire 7.3
/// step 4); the rest go with the next requests.
const DUE_CLAIMS_PER_REQUEST: u64 = 64;

/// The service's rate-limit maps, grouped so per-account forgetting and counting stay in
/// one place (Dispatch wire 7.4.16, 9.4).
struct RateLimiters {
    failed_auth: FailedAuthentications,
    /// New accounts per network source (Dispatch wire 9.4).
    new_accounts: MinuteWindows<NetworkSource>,
    reads_per_source: MinuteWindows<(String, NetworkSource)>,
    reads_per_account: MinuteWindows<String>,
    operation_rate: KeyedWindows<(String, [u8; 16])>,
    /// By app, and `None` for the signer's `identity.json` versions (Dispatch wire 7.4.2, 9.4).
    control_rate: KeyedWindows<(String, Option<[u8; 16]>)>,
    invite_rate: KeyedWindows<(String, [u8; 32])>,
    stranger_rate: KeyedWindows<String>,
    /// Connect requests per sender identity, per account (Dispatch wire 9.4).
    connect_rate: KeyedWindows<(String, [u8; 32])>,
    sender_rate: KeyedWindows<(String, [u8; 32])>,
    sender_app_rate: KeyedWindows<(String, [u8; 16])>,
    notify_rate: KeyedWindows<(String, [u8; 32])>,
    /// Recovery uploads per app per hour (Dispatch wire 7.4.14).
    upload_rate: KeyedWindows<(String, [u8; 16])>,
}

impl RateLimiters {
    fn new(limits: &Limits) -> Self {
        Self {
            failed_auth: FailedAuthentications::new(limits.auth_failures_per_source_per_min),
            new_accounts: MinuteWindows::default(),
            reads_per_source: MinuteWindows::default(),
            reads_per_account: MinuteWindows::default(),
            operation_rate: KeyedWindows::default(),
            control_rate: KeyedWindows::default(),
            invite_rate: KeyedWindows::default(),
            stranger_rate: KeyedWindows::default(),
            connect_rate: KeyedWindows::default(),
            sender_rate: KeyedWindows::default(),
            sender_app_rate: KeyedWindows::default(),
            notify_rate: KeyedWindows::default(),
            upload_rate: KeyedWindows::hours(),
        }
    }

    /// Forget every per-account rate-limit count for `account` (Dispatch wire 7.4.16, 9.4).
    fn forget_account(&self, account: &str) {
        self.failed_auth.forget_account(account);
        self.reads_per_source.forget(|(at, _)| at == account);
        self.reads_per_account.forget(|at| at == account);
        self.operation_rate.forget(|(at, _)| at == account);
        self.control_rate.forget(|(at, _)| at == account);
        self.invite_rate.forget(|(at, _)| at == account);
        self.stranger_rate.forget(|at| at == account);
        self.connect_rate.forget(|(at, _)| at == account);
        self.sender_rate.forget(|(at, _)| at == account);
        self.sender_app_rate.forget(|(at, _)| at == account);
        self.upload_rate.forget(|(at, _)| at == account);
        self.notify_rate.forget(|(at, _)| at == account);
    }

    /// Count every per-account rate-limit entry kept for `account`, for tests of erasure
    /// cleanup (Dispatch wire 7.4.16, 9.4).
    #[cfg(any(test, feature = "test-util"))]
    fn counted_at(&self, account: &str) -> usize {
        self.failed_auth.counted_at(account)
            + self.reads_per_source.counted(|(at, _)| at == account)
            + self.reads_per_account.counted(|at| at == account)
            + self.operation_rate.counted(|(at, _)| at == account)
            + self.control_rate.counted(|(at, _)| at == account)
            + self.invite_rate.counted(|(at, _)| at == account)
            + self.stranger_rate.counted(|at| at == account)
            + self.connect_rate.counted(|(at, _)| at == account)
            + self.sender_rate.counted(|(at, _)| at == account)
            + self.sender_app_rate.counted(|(at, _)| at == account)
            + self.notify_rate.counted(|(at, _)| at == account)
            + self.upload_rate.counted(|(at, _)| at == account)
    }
}

/// Test-only request pause points and erasure fault hooks on [`Service`].
#[cfg(any(test, feature = "test-util"))]
#[derive(Default)]
struct TestHooks {
    /// A pause before the next mark move, for tests of what lands between a commit and
    /// its move.
    mark_move_pause: parking_lot::Mutex<Option<RequestPause>>,
    /// A pause after a request's commit and mark move, before its answer is released.
    release_pause: parking_lot::Mutex<Option<RequestPause>>,
    /// A pause after a feed's mark move and before its final signing turn.
    feed_sign_pause: parking_lot::Mutex<Option<RequestPause>>,
    /// A pause after a feed's final checks, with its account lock still held.
    feed_locked_pause: parking_lot::Mutex<Option<RequestPause>>,
    /// A pause after retention's reads and before its checkpoint signature.
    checkpoint_sign_pause: parking_lot::Mutex<Option<RequestPause>>,
    /// A pause before withdrawing an erasure whose deletion failed.
    erase_failure_pause: parking_lot::Mutex<Option<RequestPause>>,
    /// A pause after recording an erasure attempt, before its deletion.
    erase_attempt_pause: parking_lot::Mutex<Option<RequestPause>>,
    erasure_faults: ErasureFaults,
}

#[cfg(any(test, feature = "test-util"))]
impl TestHooks {
    fn arm(slot: &parking_lot::Mutex<Option<RequestPause>>) -> RequestPause {
        let pause = RequestPause::default();
        *slot.lock() = Some(pause.clone());
        pause
    }

    async fn wait_pause(slot: &parking_lot::Mutex<Option<RequestPause>>) {
        let pause = slot.lock().take();
        Self::wait_taken(pause).await;
    }

    async fn wait_taken(pause: Option<RequestPause>) {
        if let Some(pause) = pause {
            pause.wait().await;
        }
    }
}

/// The service.
pub struct Service {
    origin: String,
    store: Store,
    /// The task keeping the database's instance lock, which this service alone owns: it
    /// stops when [`Service::shutdown`] ends, or when the service is dropped.
    keeper: Option<crate::store::LockKeeper>,
    keys: Arc<dyn KeyStore>,
    /// The per-account marks, the retirements and the store's identity (Dispatch wire 7.3).
    marks: MarkStore,
    /// This run of the service, which the states it stamps record (Dispatch wire 7.3,
    /// "Trusted time").
    run: ServiceRun,
    time: Arc<TrustedTime>,
    limits: Limits,
    rates: RateLimiters,
    /// The `(account, app)` whose recovery upload's items are being judged before the lock:
    /// one at a time for each.
    upload_judging: parking_lot::Mutex<std::collections::HashSet<(String, [u8; 16])>>,
    /// Recovery uploads whose items were judged before the account's lock, and under it.
    judged_before_lock: std::sync::atomic::AtomicU64,
    judged_under_lock: std::sync::atomic::AtomicU64,
    /// Requests answered with the recovery notice (Dispatch wire 7.3, 7.6), and the accounts
    /// whose notice was logged.
    mark_refusals: std::sync::atomic::AtomicU64,
    mark_refused_accounts: parking_lot::Mutex<std::collections::HashSet<String>>,
    /// Whether a notice found the logged accounts full and said so, once.
    mark_refusals_overflowed: std::sync::atomic::AtomicBool,
    /// Per-identity deduplication of locked erasure-settlement runs (Dispatch spec 6.1,
    /// Dispatch wire 7.3).
    erasure_settlement: marking::ErasureSettlement,
    /// Requests refused because trusted time is missing (Dispatch spec 10.1).
    time_refusals: std::sync::atomic::AtomicU64,
    changes: Arc<ChangeHub>,
    /// Where entry IDs come from: random, opaque to senders (Dispatch wire 1.7).
    entry_ids: EntryIds,
    /// Whether the service takes push registrations (Dispatch wire 8.1); off, every one is
    /// `400`, as a service that sends no pushes answers.
    push_enabled: bool,
    /// Resolves relay hosts for the address check (Dispatch wire 8.1, 8.2).
    resolver: Resolver,
    /// Shared production webhook client cache with per-attempt DNS resolution and SSRF checking
    /// (Dispatch wire 8.2), lazily retrying initialization if construction initially failed.
    webhook_client: webhooks::WebhookClientCache,
    /// How many webhooks delivery sends at once (`push.concurrency`).
    push_concurrency: usize,
    /// How long the mark store keeps an erasure's record: the age of the oldest database backup
    /// kept (`keys.backup_retention_days`); `None` keeps it for good (Dispatch spec 6.5).
    backup_retention_ms: Option<u64>,
    /// Turns to hold a registration while its webhook is signed, each on a connection of the
    /// request pool: a quarter of the pool, at least one, so requests keep the rest.
    push_holds: tokio::sync::Semaphore,
    /// Where webhooks connect in tests.
    #[cfg(any(test, feature = "test-util"))]
    relay_route: Option<webhooks::RelayRoute>,
    /// Whether test relays require an explicit route to a loopback listener.
    #[cfg(any(test, feature = "test-util"))]
    isolated_relays: bool,
    /// Test-only pauses and erasure fault hooks.
    #[cfg(any(test, feature = "test-util"))]
    test_hooks: TestHooks,
}

/// A source of entry IDs.
type EntryIds = Arc<dyn Fn() -> [u8; 16] + Send + Sync>;

/// A random entry ID; all zeros only if the system has no randomness, which the service's
/// own keys would have failed on first.
fn random_entry_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    let _ = getrandom::fill(&mut id);
    id
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// An answer before it is signed.
#[derive(Debug)]
struct Answer {
    status: u16,
    body: Vec<u8>,
    head: Option<SignedHead>,
    retry_after: Option<u64>,
    cacheable: bool,
    /// Never cached: `Cache-Control: no-store`.
    no_store: bool,
    /// The key the account is answered with once the request commits, where the request
    /// changes it: a delivery that starts a generation names its own (Dispatch wire 7.3 under
    /// Table 2).
    key: Option<[u8; 32]>,
    /// The request starts a generation (Dispatch wire 3.3): where the mark is lost, it is
    /// written anew at the new generation's first head (Table 3).
    starts_generation: bool,
}

/// How a request completes once its endpoint has run under the account lock (Dispatch wire 7.3).
enum AccountOutcome {
    Commit(AfterCommit),
    Erase(erase::Erasure),
}

/// What to answer once the account commit and mark move have finished.
enum AfterCommit {
    Ready(Answer),
    Page {
        read: Box<PageRead>,
        head: SignedHead,
    },
    Feed(Box<feed::FeedRead>),
}

impl AccountOutcome {
    fn ready(answer: Answer) -> Self {
        Self::Commit(AfterCommit::Ready(answer))
    }

    fn page(read: PageRead, head: SignedHead) -> Self {
        Self::Commit(AfterCommit::Page {
            read: Box::new(read),
            head,
        })
    }
}

/// A page read after commit, returned with the head signed under the account lock.
enum PageRead {
    /// A `GET /claims` answer's entries.
    Claim(claims::ClaimRead),
    /// `GET /allow`'s lists, from the snapshot of the state under the lock.
    Allow(allow::AllowRead),
    /// A `GET /records` or `GET /claims` page, from the snapshot of the state under the lock.
    List(records::ListRead),
}

impl Answer {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            body,
            head: None,
            retry_after: None,
            cacheable: false,
            no_store: false,
            key: None,
            starts_generation: false,
        }
    }

    fn error(error: &ApiError) -> Self {
        Self {
            status: error.status(),
            body: error.body(),
            head: None,
            retry_after: error.retry_after,
            cacheable: false,
            no_store: false,
            key: None,
            starts_generation: false,
        }
    }

    fn with_head(mut self, head: Option<SignedHead>) -> Self {
        self.head = head;
        self
    }
}

/// A refusal under the account's lock: the error, and whether the answer may carry the
/// current head.
#[derive(Debug)]
struct Refused {
    error: ApiError,
    head: bool,
}

impl Refused {
    fn with_head(error: ApiError) -> Self {
        Self { error, head: true }
    }

    fn from_stop(stop: batch::Stop) -> Self {
        match stop {
            batch::Stop::Refused(error) => Self::with_head(error),
            // Not authenticated: no head.
            batch::Stop::Unauthenticated(error) => Self { error, head: false },
        }
    }
}

/// Pre-lock judgment, classification and timing computed at step 2 of Dispatch wire 7.3.
struct PreLockVerdict {
    judged: marking::Judged,
    routed: verdict::Answer,
    class: RequestClass,
    base_ms: u64,
    mark_floor_ms: Option<u64>,
    committed_ms: Option<u64>,
}

impl PreLockVerdict {
    /// The identity's service time (step 3) for pre-lock time checks: the time base, or the
    /// last committed time where the time base is earlier.
    fn service_ms(&self) -> u64 {
        self.committed_ms
            .map_or(self.base_ms, |committed| self.base_ms.max(committed))
    }
}

/// Account state verified, stamped and swept under the account lock (Dispatch wire 7.3
/// steps 2-4).
struct LockedAccount {
    txn: AccountTxn,
    identity: String,
    held: Option<IdentityDoc>,
    judged: marking::Judged,
    routed: verdict::Answer,
    signer: ServiceSigner,
    store_id: Option<[u8; 16]>,
    committed_ms: u64,
    time_ms: u64,
    carries_head: bool,
    healthy: bool,
}

impl LockedAccount {
    /// Drop the uncommitted transaction and sign a `503 unavailable` at the last committed time.
    fn fail_unavailable(self, asked: Asked<'_>) -> DispatchResponse {
        drop(self.txn);
        Service::signed_error(
            &self.signer,
            asked,
            AnswerTime::Account(self.committed_ms),
            &ApiError::unavailable("7.6: a temporary failure"),
        )
    }
}

/// Durable commit outcome ready for post-commit page/feed rendering and response signing.
struct CommittedReply {
    identity: String,
    answer_signer: ServiceSigner,
    time_ms: u64,
    fallback_head: Option<SignedHead>,
    reply: AfterCommit,
}

/// Authenticated caller resolved under the account lock (Dispatch wire 7.3 step 5).
enum LockedCaller<'a> {
    Signer,
    Own(Box<batch::OwnAppWriter>),
    Other(&'a AppCert),
}

impl<'a> LockedCaller<'a> {
    fn app(&self) -> Option<CallingApp<'_>> {
        match self {
            Self::Signer => None,
            Self::Own(own) => Some(CallingApp::Own(own.cert())),
            Self::Other(cert) => Some(CallingApp::Other(cert)),
        }
    }

    fn writer(&self) -> Option<&AppCert> {
        match self {
            Self::Own(own) => Some(own.cert()),
            Self::Signer | Self::Other(_) => None,
        }
    }

    fn own_writer(&self) -> Option<&batch::OwnAppWriter> {
        match self {
            Self::Own(own) => Some(own),
            Self::Signer | Self::Other(_) => None,
        }
    }

    fn require_app(&self, why: &'static str) -> Result<CallingApp<'_>, Refused> {
        self.app()
            .ok_or_else(|| Refused::with_head(ApiError::new(ErrorCode::PermissionMissing, why)))
    }

    fn require_writer(&self, error: ApiError) -> Result<&AppCert, Refused> {
        self.writer().ok_or_else(|| Refused::with_head(error))
    }

    fn require_other_app(&self, why: &'static str) -> Result<&'a AppCert, Refused> {
        match self {
            Self::Other(cert) => Ok(cert),
            Self::Signer | Self::Own(_) => Err(Refused::with_head(ApiError::new(
                ErrorCode::PermissionMissing,
                why,
            ))),
        }
    }
}

fn decoded_query(
    request: &DispatchRequest,
) -> Result<&std::collections::BTreeMap<String, String>, Refused> {
    request
        .route
        .query
        .as_ref()
        .map_err(|_| Refused::with_head(ApiError::bad_request("7.1: the query doesn't decode")))
}

/// What a request's caller proved before the account's lock (Dispatch wire 7.2 Order).
enum PreLock {
    PublicRead,
    Signer,
    OwnApp(batch::VerifiedApp),
    OtherApp(Box<AppCert>),
}

impl PreLock {
    fn own_app(&self) -> Option<&batch::VerifiedApp> {
        match self {
            Self::OwnApp(app) => Some(app),
            Self::PublicRead | Self::Signer | Self::OtherApp(_) => None,
        }
    }
}

/// A calling app after the checks under the account lock (Dispatch wire 7.2).
#[derive(Clone, Copy)]
enum CallingApp<'a> {
    /// The account's app, with the certificate checked under the lock.
    Own(&'a AppCert),
    /// Another identity's app, with the certificate it sent.
    Other(&'a AppCert),
}

/// Delivery, upload or push work prepared before taking the account lock (Dispatch wire 7.2).
enum Prepared {
    /// A delivered `identity.json`, read and verified (Dispatch wire 7.4.5).
    Delivery(Box<Result<peers::Delivered, ApiError>>),
    /// A recovery upload's rate slot and its items, judged against the account as it stood
    /// before the lock (Dispatch wire 7.4.14).
    Upload(Box<upload::PreparedUpload>),
    /// A push registration's body, checked, and the key minted for a start (Dispatch wire 8.1).
    Push(Box<push::PreparedPush>),
}

fn store_error(error: &StoreError) -> ApiError {
    tracing::warn!(%error, "storage");
    ApiError::unavailable("7.6: a temporary failure")
}

impl Service {
    /// Start a service at `origin` with the default settings and run its start-up work.
    ///
    /// Takes the database's instance lock itself, as [`Service::new`] describes, then checks
    /// that the database has this build's schema ([`Store::check_schema`]). To migrate
    /// first, call [`Store::lock_for_service`], [`Store::migrate`], which checks the same,
    /// then use [`Service::new`]. For file
    /// keys, call [`crate::keys::FileKeyStore::lock_dir`] before opening the directory and
    /// hold that lock while serving. If this future is dropped before it returns, the lock
    /// is let go once the start-up work already spawned has ended.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InUse`] if another session holds the lock through the startup
    /// wait of 25 seconds, even your own keeper's session. Other lock errors also prevent startup,
    /// as does a database without this build's schema ([`Store::check_schema`]); the lock is
    /// let go then.
    pub async fn start(
        origin: String,
        store: Store,
        keys: Arc<dyn KeyStore>,
        marks: MarkStore,
        time: Arc<TrustedTime>,
        limits: Limits,
    ) -> Result<Self, StoreError> {
        let instance = store.lock_for_service().await?;
        if let Err(error) = store.check_schema().await {
            instance.shutdown().await;
            return Err(error);
        }
        Ok(Self::new(origin, instance, keys, marks, time, limits)
            .started()
            .await)
    }

    /// Refuse new requests, let accepted ones and the work they started end with the lock
    /// still confirmed, close the service's own connections, then stop the lock keeper and
    /// wait for it. Await this before closing the database; drop or finish request futures you hold first, since an accepted request
    /// left unpolled holds it up. Concurrent and repeated calls wait for the same shutdown.
    ///
    /// A service dropped without it, or a [`Service::start`] dropped before it returns,
    /// refuses new work and keeps the lock until the work already accepted has ended; a
    /// lock check that fails meanwhile stops the keeper, not the process.
    pub async fn shutdown(&self) {
        self.store.shutdown_service(self.keeper.as_ref()).await;
    }

    /// The database's readiness check on the pools this service's requests use, so a
    /// readiness probe sees them exhausted as the requests do.
    pub fn readiness(&self) -> crate::store::StoreReadiness {
        crate::store::StoreReadiness(self.store.clone())
    }

    /// The passes a service runs once, before it takes requests, after its settings: the
    /// push keys left owed go (Dispatch wire 8.1), then the accounts a restored database
    /// brought back after their erasure, and the erasures' leftover marks (Dispatch wire 7.3,
    /// Table 1; the check at each request covers a failure here), then the erasures' records
    /// past `keys.backup_retention_days`.
    pub async fn started(self) -> Self {
        let Some(_work) = self.store.begin_work() else {
            return self;
        };
        self.store.set_up_marks(&self.marks).await;
        let _ = self.sweep_erased_keys().await;
        self.reconcile_erasure_outcomes().await;
        let _ = self.erase_restored_accounts().await;
        self.delete_leftover_marks().await;
        self.forget_aged_erasures().await;
        self
    }

    /// Set the lock freshness on a test service built without an instance lock.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_lock_freshness(mut self, freshness: crate::store::LockFreshness) -> Self {
        if self.store.lock_freshness.is_none() {
            self.marks = self.marks.gated(freshness.clone());
            self.store.lock_freshness = Some(freshness);
        }
        self
    }

    /// Keep the erasures' records for `days` after their erasure, the age of the
    /// oldest database backup the operator keeps (`keys.backup_retention_days`, Dispatch spec
    /// 6.5); `None` keeps them for good.
    #[must_use]
    pub fn with_backup_retention_days(mut self, days: Option<u64>) -> Self {
        self.backup_retention_ms = days.map(|days| days.saturating_mul(24 * 60 * 60 * 1000));
        self
    }

    /// A service at `origin`, the Dispatch origin `identity.json` names.
    ///
    /// Take `instance` with [`Store::lock_for_service`] before migrating or serving; the
    /// service then owns its lock keeper. Commits that give out a `seq`, sign a head or move
    /// a mark need the lock confirmed within the last two checks (Dispatch spec 6.5). If the
    /// keeper can't confirm it while the service runs, it ends the whole process with exit
    /// status 1 at once, without running destructors, so nothing commits again: run the
    /// service in a process that can be restarted. Await [`Service::shutdown`] before
    /// closing the database. Writes made through another [`Store`] on the same database
    /// are outside the guard. Share one `Arc<Service>` and keep the Tokio runtime running.
    ///
    /// Push is on, as `push.enabled` defaults: a service that takes registrations must also
    /// run [`Service::deliver_pushes_until`], as the binary does, to send queued webhooks and
    /// drop those past their minute. [`Service::with_push`] turns it
    /// off.
    pub fn new(
        origin: String,
        instance: ServiceStore,
        keys: Arc<dyn KeyStore>,
        marks: MarkStore,
        time: Arc<TrustedTime>,
        limits: Limits,
    ) -> Self {
        // The refusal counters start at 0, each label there from the start, so a rule on
        // their increase sees the first refusal too.
        for reason in ["behind", "fork", "mark_lost"] {
            metrics::counter!("pubky_dispatch_mark_refusals_total", "reason" => reason)
                .increment(0);
        }
        metrics::counter!("pubky_dispatch_time_refusals_total").increment(0);
        let ServiceStore { store, keeper } = instance;
        let marks = match &store.lock_freshness {
            Some(freshness) => marks.gated(freshness.clone()),
            None => marks,
        };
        let rates = RateLimiters::new(&limits);
        let push_holds = tokio::sync::Semaphore::new(
            usize::try_from(store.max_connections() / 4)
                .unwrap_or(1)
                .max(1),
        );
        let resolver = push::system_resolver();
        let webhook_client = webhooks::WebhookClientCache::new(resolver.clone());
        Self {
            origin,
            store,
            keeper,
            keys,
            marks,
            run: ServiceRun::start(),
            time,
            limits,
            rates,
            upload_judging: parking_lot::Mutex::default(),
            judged_before_lock: std::sync::atomic::AtomicU64::new(0),
            judged_under_lock: std::sync::atomic::AtomicU64::new(0),
            mark_refusals: std::sync::atomic::AtomicU64::new(0),
            mark_refused_accounts: parking_lot::Mutex::default(),
            mark_refusals_overflowed: std::sync::atomic::AtomicBool::new(false),
            erasure_settlement: marking::ErasureSettlement::default(),
            time_refusals: std::sync::atomic::AtomicU64::new(0),
            changes: ChangeHub::new(),
            entry_ids: Arc::new(random_entry_id),
            push_enabled: crate::config::PushConfig::default().enabled,
            resolver,
            webhook_client,
            push_concurrency: crate::config::PushConfig::default().concurrency,
            backup_retention_ms: None,
            push_holds,
            #[cfg(any(test, feature = "test-util"))]
            relay_route: None,
            #[cfg(any(test, feature = "test-util"))]
            isolated_relays: false,
            #[cfg(any(test, feature = "test-util"))]
            test_hooks: TestHooks::default(),
        }
    }

    /// The service with push registrations on or off (`push.enabled`, Dispatch wire 8.1): off,
    /// `PUT /push` is `400`, as at a service that sends no pushes, and no entry queues a
    /// webhook.
    #[must_use]
    pub fn with_push(mut self, enabled: bool) -> Self {
        self.push_enabled = enabled;
        self
    }

    /// The service sending at most `concurrency` webhooks at once (`push.concurrency`).
    #[must_use]
    pub fn with_push_concurrency(mut self, concurrency: usize) -> Self {
        self.push_concurrency = concurrency.max(1);
        self
    }

    /// The service connecting webhooks, over plain HTTP, to the listener `route` maps each
    /// checked address to, for tests whose relays run in process.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_relay_route(mut self, route: webhooks::RelayRoute) -> Self {
        self.relay_route = Some(route);
        self
    }

    /// The service registering test relays without DNS and delivering only through an
    /// explicit [`Self::with_relay_route`] to loopback listeners. Without a route,
    /// delivery is refused. Later resolver or route changes retain this restriction.
    ///
    /// Relay names resolve to a documentation address, accepted only in this mode;
    /// production relay validation is unchanged (Dispatch wire 8.1, 8.2).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_isolated_relays(mut self) -> Self {
        self.isolated_relays = true;
        let resolver: Resolver =
            Arc::new(|_host| Box::pin(async { Ok(vec![push::ISOLATED_RELAY_ADDRESS]) }));
        self.webhook_client = webhooks::WebhookClientCache::new(resolver.clone());
        self.resolver = resolver;
        self
    }

    /// The service resolving relay hosts with `resolver`, for tests whose relays have no
    /// DNS names.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_resolver(mut self, resolver: Resolver) -> Self {
        self.webhook_client = webhooks::WebhookClientCache::new(resolver.clone());
        self.resolver = resolver;
        self
    }

    /// Pause the next mark move, after its commit, until [`RequestPause::release`], for
    /// tests of what lands between a commit and its move (Dispatch wire 7.3, "Moving it").
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_mark_move(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.mark_move_pause)
    }

    /// Pause the next answer of a request under an account's lock once its commit and mark
    /// move are done, before it is released, until [`RequestPause::release`]: for tests of
    /// a crash in between (Dispatch wire 7.3, "Moving it").
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_release(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.release_pause)
    }

    /// Pause the next feed answer after its mark move and before its final account lock,
    /// for tests of erasure and generation changes before signing (Dispatch wire 7.3).
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_feed_sign(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.feed_sign_pause)
    }

    /// Pause the next feed after its final lifecycle checks, while it holds the account
    /// lock, for tests that transitions cannot overtake its signatures (Dispatch wire 7.3).
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_feed_sign_locked(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.feed_locked_pause)
    }

    /// Pause the next checkpoint after retention's reads, for tests of an instance lock
    /// that expires while a request waits for storage (Dispatch spec 6.5).
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_checkpoint_sign(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.checkpoint_sign_pause)
    }

    /// Pause after an erasure's deletion fails and before its record is withdrawn, for
    /// tests of requests waiting on that identity (Dispatch wire 7.3, Table 3).
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_erase_failure(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.erase_failure_pause)
    }

    /// Pause after an erasure's attempt is recorded and before its deletion, for tests of a
    /// request cut between the two (Dispatch wire 7.3, Table 3).
    #[cfg(any(test, feature = "test-util"))]
    pub fn pause_next_erase_attempt(&self) -> RequestPause {
        TestHooks::arm(&self.test_hooks.erase_attempt_pause)
    }

    /// How many admitted operations, the webhook worker's round under way included, haven't
    /// ended yet: each holds up [`Service::shutdown`]. For tests.
    #[cfg(any(test, feature = "test-util"))]
    pub fn admitted_work(&self) -> usize {
        self.store.admitted_work()
    }

    /// The service with entry IDs from `ids`, for tests that replay the vectors' fixed ones.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_entry_ids(mut self, ids: impl Fn() -> [u8; 16] + Send + Sync + 'static) -> Self {
        self.entry_ids = Arc::new(ids);
        self
    }

    /// This run of the service, for tests that make accounts it stamped (Dispatch wire 7.3,
    /// "Trusted time").
    #[cfg(any(test, feature = "test-util"))]
    pub fn run(&self) -> ServiceRun {
        self.run
    }

    /// How many recovery uploads had their items judged before the account's lock, and how
    /// many under it, for tests of what a refused upload costs (Dispatch wire 7.4.14).
    #[cfg(any(test, feature = "test-util"))]
    pub fn upload_judgments(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.judged_before_lock.load(Relaxed),
            self.judged_under_lock.load(Relaxed),
        )
    }

    /// How many requests were answered with the recovery notice
    /// (`pubky_dispatch_mark_refusals_total`).
    pub fn mark_refusals(&self) -> u64 {
        self.mark_refusals
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many requests were refused for lack of trusted time
    /// (`pubky_dispatch_time_refusals_total`).
    pub fn time_refusals(&self) -> u64 {
        self.time_refusals
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The refusal of a request while trusted time is missing (Dispatch spec 10.1), counted
    /// apart from every other `503`.
    fn refused_without_trusted_time(&self) -> ApiError {
        metrics::counter!("pubky_dispatch_time_refusals_total").increment(1);
        self.time_refusals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ApiError::unavailable("7.3: the service has no trusted time")
    }

    /// How many counts of its rate limits and of failed authentications the service keeps
    /// for `account`, for tests of what an erasure forgets (Dispatch wire 7.4.16, 9.4).
    #[cfg(any(test, feature = "test-util"))]
    pub fn counted_at(&self, account: &str) -> usize {
        self.rates.counted_at(account)
    }

    /// The hub that wakes waiting feed reads. Run a [`crate::changes::ChangeListener`]
    /// into it, so every committed change wakes them.
    pub fn changes(&self) -> Arc<ChangeHub> {
        self.changes.clone()
    }

    /// The failed-authentication counts, for monitoring.
    pub fn failed_authentications(&self) -> &FailedAuthentications {
        &self.rates.failed_auth
    }

    /// How many locked erasure-settlement runs started in this service process, for tests
    /// (Dispatch spec 6.1, Dispatch wire 7.3).
    #[cfg(any(test, feature = "test-util"))]
    pub fn erasure_settlement_runs(&self) -> u64 {
        self.erasure_settlement.runs()
    }

    /// Set the retry cooldown after a failed `EraseAgain`/`LeftoverMark` settlement, for
    /// tests (Dispatch spec 6.1, Dispatch wire 7.3).
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_erasure_retry_cooldown(&self, cooldown: std::time::Duration) {
        self.erasure_settlement.set_retry_cooldown(cooldown);
    }

    /// Make the next `erase_again` attempt fail once with `503 unavailable`, for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub fn fail_next_erase_again(&self) {
        self.erasure_settlement.fail_next_erase_again();
    }

    async fn serve(&self, request: DispatchRequest) -> DispatchResponse {
        // One reading gives both the time base and whether it is trusted, so no request runs
        // on a base read without trusted time.
        let reading = self.time.read();
        let base_ms = reading.base_ms;
        // The request as received, which every answer to it signs (Dispatch wire 7.1).
        let received = Received::read(&request, &self.origin);
        let asked = received.asked();
        let Some(_work) = self.store.begin_work() else {
            return self.service_error(
                asked,
                AnswerTime::TimeBase(base_ms, Uncompared::Unavailable),
                &ApiError::unavailable("the service is shutting down"),
            );
        };
        // Without trusted time every request ends here (Dispatch spec 10.1, Dispatch wire
        // 7.3): a time stamped or reserved from the wall clock alone could run ahead of true
        // time without bound, and stamped time never goes back.
        if !reading.trusted {
            return self.service_error(
                asked,
                AnswerTime::TimeBase(base_ms, Uncompared::Unavailable),
                &self.refused_without_trusted_time(),
            );
        }
        // A signed request header sent more than once, or present with a value empty or not
        // printable ASCII, is refused before the account is looked up and before any
        // signature work: the service never chooses between two signed values, nor reads one
        // otherwise than its answer binds it. The public read uses none of them (Dispatch wire
        // 7.1 "Each header once, as text").
        if let Some(reason) = received.broken_header_rule()
            && request.route.call != Call::GetIdentity
        {
            // Enrollment and erasure exclude every answer from time comparison, even
            // when the request breaks the header rule (Dispatch wire 7.1 Timestamp).
            let at = match request.route.call {
                Call::Enroll => AnswerTime::TimeBase(base_ms, Uncompared::Enrollment),
                Call::GetAccount => AnswerTime::TimeBase(base_ms, Uncompared::AccountDiscovery),
                Call::Erase => AnswerTime::TimeBase(base_ms, Uncompared::Erasure),
                _ => AnswerTime::Unbound(base_ms),
            };
            return self.service_error(asked, at, &ApiError::bad_request(reason));
        }
        if request.route.call == Call::Enroll {
            return self.enroll(&request, base_ms, asked).await;
        }
        if request.route.call == Call::GetAccount {
            return self.get_account(&request, base_ms, asked).await;
        }
        // Step 1: an unknown route, signed with the service key like every answer.
        let Some(account) = request.route.account.clone() else {
            let error = ApiError::not_found("no such route");
            return self.service_error(asked, AnswerTime::Unbound(base_ms), &error);
        };
        let call = &request.route.call;
        // Apply the per-source pre-authentication limit before any locked erasure settlement
        // so rate-limited unauthenticated traffic cannot hold the identity lock (Dispatch
        // spec 6.1 "cheap before costly"; Dispatch wire 7.3, 9.4).
        let source_limited = self.source_limited_before_auth(&account, &request, base_ms);
        let settle = source_limited.is_none();
        if *call == Call::Erase && settle {
            match self.reconcile_erasure(&account).await {
                Ok(false) => return self.retry_erasure(&account, &request, base_ms, asked).await,
                Ok(true) => {}
                Err(error) => {
                    return self.service_error(
                        asked,
                        AnswerTime::TimeBase(base_ms, Uncompared::Erasure),
                        &error,
                    );
                }
            }
        }
        // Step 2: the account and its mark, judged together, before the lock (Dispatch wire
        // 7.3, Table 1). A failure here is a `503 unavailable`, which counts in no comparison
        // (Dispatch wire 7.1 Timestamp).
        let (found, judged) = match self.judge_at_step_two_with(&account, settle).await {
            Ok(judged) => judged,
            Err(error) => {
                let at = AnswerTime::TimeBase(base_ms, Uncompared::Unavailable);
                return self.service_error(asked, at, &error);
            }
        };
        let class = marking::class_of(&request);
        let routed = verdict::answer(&judged.judgement, &class, self.current_key());
        // The last time the service committed for the identity: the time an answer that
        // commits nothing carries, so none shows a time later than the next commit stamps,
        // even after the time base went back. An identity without an account has none: every
        // answer to it counts in no comparison and carries the time base (Dispatch wire 7.1
        // Timestamp, spec 10.1). A state another run of the service stamped, as a restored
        // one, takes its mark's time floor where that is later, so no answer's time goes back
        // across a restore; the mark was read before the account (Dispatch wire 7.3, "Trusted
        // time").
        let mark_floor_ms = judged.time_floor_ms();
        // A restored account that predates an erasure record is treated as gone (Dispatch
        // wire 7.3 Table 1 row 1 -> row "None"): never sign a response with its committed
        // time, even when pre-authentication rate limiting skips locked erasure settlement.
        let committed_ms = if judged.judgement.decision.erase_account_again {
            None
        } else {
            found
                .as_ref()
                .map(|found| found.committed_ms(self.run, mark_floor_ms))
        };
        let pre = PreLockVerdict {
            judged,
            routed,
            class,
            base_ms,
            mark_floor_ms,
            committed_ms,
        };
        if let Some(limited) = source_limited
            && let Some(response) = self.source_limited_reply(call, &pre, asked, &limited)
        {
            return response;
        }
        if let Some(response) = self
            .notice_rate_limit_gate(&account, &request, &pre, asked)
            .await
        {
            return response;
        }
        if let Some(answer) =
            self.verdict_answer(&account, &pre.routed, asked, pre.base_ms, pre.committed_ms)
        {
            return answer;
        }
        let Some(committed_ms) = pre.committed_ms else {
            // An identity without an account that the verdict lets through: the erasure at
            // a lost identity (Dispatch wire 7.4.16, 7.3 Table 2).
            return self
                .erase_without_account(&account, &request, &pre.routed, pre.base_ms, asked)
                .await;
        };
        // An answer before the account's lock commits nothing: signed with the verdict's key,
        // at the last time the service committed for the identity (Dispatch wire 7.1
        // Timestamp).
        let refused_early = |error: ApiError| {
            self.keyed_error(
                &pre.routed.key,
                asked,
                AnswerTime::Account(committed_ms),
                &error,
            )
        };
        let service_ms = pre.service_ms();
        // Everything that needs no account state comes before the lock: the limits that
        // apply before authentication, the headers and the signature (Dispatch wire 7.2).
        let caller = match self
            .pre_lock(&account, &request, pre.base_ms, service_ms)
            .await
        {
            Ok(pre) => pre,
            Err(error) => return refused_early(error),
        };
        let prepared = self
            .prepare_call(&account, &request, &caller, service_ms)
            .await;
        let response = async {
            // The reads that run after the lock on its snapshot take their account's turn and
            // their reader first, so the lock is never held waiting for one. Only an own app's
            // request whose signature verified takes them, a few places per app: the signer's is
            // refused under the lock without a read, and an app of another identity's was
            // refused above. Whether the app is current and may read is judged under the lock.
            let reading_app = caller
                .own_app()
                .filter(|_| matches!(call, Call::GetAllow | Call::ListRecords | Call::ListClaims))
                .map(batch::VerifiedApp::app_id);
            let begun = if let Some(app) = reading_app {
                self.store.begin_reading(&account, app).await
            } else {
                self.store.begin(&account).await
            };
            let txn = match begun {
                Ok(Some(txn)) => txn,
                Ok(None) => {
                    return self
                        .answer_after_account_change(
                            &account,
                            &pre.class,
                            asked,
                            pre.base_ms,
                            None,
                            matches!(caller, PreLock::Signer).then_some(&request),
                        )
                        .await;
                }
                Err(error) => return refused_early(store_error(&error)),
            };
            self.at_account(txn, &request, asked, &pre, &caller, prepared.as_ref())
                .await
        }
        .await;
        // A key minted for a start goes once the request is over, unless its commit took it
        // (Dispatch wire 8.1, `store::push`); a request dropped before this deletes it as
        // `prepared` drops.
        if let Some(Prepared::Push(push)) = prepared {
            push.done().await;
        }
        response
    }

    /// Answer `429 rate_limited` when per-source pre-authentication limits skipped locked
    /// erasure settlement and `429` is valid under the timestamp rules (hosted accounts,
    /// `Call::Erase`, and `Call::GetIdentity`); at an unhosted account for other calls,
    /// `verdict_answer` answers `404`/`503`/notice directly without locked settlement
    /// (Dispatch spec 6.1; Dispatch wire 7.1 Timestamp, 7.3).
    fn source_limited_reply(
        &self,
        call: &Call,
        pre: &PreLockVerdict,
        asked: Asked<'_>,
        limited: &ApiError,
    ) -> Option<DispatchResponse> {
        let skipped = pre.judged.judgement.decision.erase_account_again
            || matches!(
                pre.judged.judgement.decision.verdict,
                verdict::Verdict::NotHosted { delete_mark: true }
            )
            || matches!(pre.routed.route, Route::Unavailable)
            || *call == Call::Erase;
        if !skipped {
            return None;
        }
        let at = match (pre.committed_ms, call) {
            (Some(committed_ms), _) => Some(AnswerTime::Account(committed_ms)),
            (None, Call::Erase) => Some(AnswerTime::TimeBase(pre.base_ms, Uncompared::Erasure)),
            (None, Call::GetIdentity) => {
                Some(AnswerTime::TimeBase(pre.base_ms, Uncompared::PublicRead))
            }
            (None, _) => None,
        }?;
        Some(self.keyed_error(&pre.routed.key, asked, at, limited))
    }

    /// Pre-authentication rate-limit and signer-notice gate for recovery notices and
    /// surviving zero-mark not-hosted accounts (Dispatch wire 7.1 Timestamp, 7.3 under
    /// Table 2, 9.4; Dispatch account binding 1).
    async fn notice_rate_limit_gate(
        &self,
        account: &str,
        request: &DispatchRequest,
        pre: &PreLockVerdict,
        asked: Asked<'_>,
    ) -> Option<DispatchResponse> {
        let gated = matches!(pre.routed.route, Route::Notice(_))
            || (matches!(pre.routed.route, Route::NotHosted)
                && pre.judged.mark().is_some()
                && matches!(
                    pre.judged.judgement.decision.verdict,
                    verdict::Verdict::NotHosted { delete_mark: false }
                ));
        if !gated {
            return None;
        }
        // A surviving zero mark also supplies a creation for the authenticated comparison
        // before its not-hosted answer (Dispatch account binding 1). The notice replaces
        // every later answer, a `401` and a `403` before authentication included, but a `429`
        // answered before it at an account the service holds, which commits nothing and
        // carries the last committed time; a request that would have been a `401` still counts
        // against its source. At an identity without an account, which has no committed time,
        // the notice answers in place of that `429` too, with no signature work (Dispatch wire
        // 7.1 Timestamp, 7.3 under Table 2, 9.4).
        let limited = self.limited_before_authentication(account, request, pre.base_ms);
        match (limited, pre.committed_ms) {
            (Some(limited), Some(committed_ms)) => {
                let at = AnswerTime::Account(committed_ms);
                Some(self.keyed_error(&pre.routed.key, asked, at, &limited))
            }
            (None, _) if request.route.call != Call::GetIdentity => {
                if let Ok(PreLock::Signer) = self
                    .pre_lock(account, request, pre.base_ms, pre.service_ms())
                    .await
                {
                    return Some(
                        self.signer_notice_under_lock(
                            account,
                            request,
                            &pre.class,
                            asked,
                            pre.base_ms,
                        )
                        .await,
                    );
                }
                None
            }
            (Some(_), None) | (None, _) => None,
        }
    }

    /// Prepare work that needs no account lock: verifying a delivered peer `identity.json`,
    /// pre-judging an own app's recovery upload, or validating and minting a push key
    /// (Dispatch wire 7.2 Order, 7.4.14, 8.1).
    async fn prepare_call(
        &self,
        account: &str,
        request: &DispatchRequest,
        caller: &PreLock,
        service_ms: u64,
    ) -> Option<Prepared> {
        let verified = caller.own_app();
        match &request.route.call {
            Call::PutPeers => {
                let other = match caller {
                    PreLock::OtherApp(cert) => Some(cert.identity()),
                    PreLock::PublicRead | PreLock::Signer | PreLock::OwnApp(_) => None,
                };
                let account_key = pubky_dispatch_core::enc::pubky_key(account).unwrap_or([0; 32]);
                Some(Prepared::Delivery(Box::new(peers::verify_delivery(
                    &request.body,
                    &account_key,
                    other.as_ref(),
                ))))
            }
            Call::RecoveryUpload => match verified {
                Some(app) => Some(Prepared::Upload(Box::new(
                    self.prepare_upload(account, app, &request.body, service_ms)
                        .await,
                ))),
                None => None,
            },
            Call::PutPush => match verified {
                Some(app) => Some(Prepared::Push(Box::new(
                    self.prepare_push(account, &app.app_id(), &request.body, service_ms)
                        .await,
                ))),
                None => None,
            },
            _ => None,
        }
    }

    /// The service's current key.
    fn current_key(&self) -> [u8; 32] {
        self.keys.current().public_key_bytes()
    }

    /// Read-only check of the per-source pre-authentication limit, used before erasure
    /// settlement so rate-limited sources do not acquire the identity lock (Dispatch spec
    /// 6.1, Dispatch wire 9.4). Does not consume a public-read quota slot.
    fn source_limited_before_auth(
        &self,
        account: &str,
        request: &DispatchRequest,
        base_ms: u64,
    ) -> Option<ApiError> {
        if request.route.call == Call::GetIdentity {
            let source = request.source?;
            return self
                .rates
                .reads_per_source
                .check(
                    &(account.to_string(), source),
                    self.limits.identity_reads_per_source_per_min,
                    base_ms,
                )
                .err()
                .map(|retry_after| {
                    ApiError::rate_limited(
                        "9.4: public identity.json reads from this network source",
                        retry_after,
                    )
                });
        }
        self.check_failed_auth_limit(request.source, base_ms).err()
    }

    /// The `429` a request gets before it is authenticated, if any: the public read's limits,
    /// or the network source's failed authentications (Dispatch wire 9.4).
    fn limited_before_authentication(
        &self,
        account: &str,
        request: &DispatchRequest,
        base_ms: u64,
    ) -> Option<ApiError> {
        if request.route.call == Call::GetIdentity {
            return self
                .public_read_limits(account, request.source, base_ms)
                .err();
        }
        self.check_failed_auth_limit(request.source, base_ms).err()
    }

    fn check_failed_auth_limit(
        &self,
        source: Option<NetworkSource>,
        base_ms: u64,
    ) -> Result<(), ApiError> {
        self.rates
            .failed_auth
            .check(source, base_ms)
            .map_err(|retry_after| {
                ApiError::rate_limited(
                    "9.4: too many failed authentications from this network source",
                    retry_after,
                )
            })
    }

    /// Apply the public read's limits or authenticate the caller of a signed request
    /// before the account's lock (Dispatch wire 7.2 Order).
    async fn pre_lock(
        &self,
        account: &str,
        request: &DispatchRequest,
        base_ms: u64,
        service_time_ms: u64,
    ) -> Result<PreLock, ApiError> {
        match &request.route.call {
            Call::GetIdentity => {
                self.public_read_limits(account, request.source, base_ms)?;
                Ok(PreLock::PublicRead)
            }
            Call::PutIdentity
            | Call::Revoke(_)
            | Call::GetApps
            | Call::PutHandover
            | Call::GetHandover
            | Call::RecoveryAdmission
            | Call::Erase
            | Call::Ops
            | Call::GetClaim(_)
            | Call::ListClaims
            | Call::Feed
            | Call::PutPeers
            | Call::Append
            | Call::Directory
            | Call::GetKeys(_)
            | Call::RequestKeys(_)
            | Call::Leave(_)
            | Call::RecoveryUpload
            | Call::GetRecord(_)
            | Call::ListRecords
            | Call::GetAllow
            | Call::PostConnect
            | Call::GetConnect
            | Call::DeleteConnect(_)
            | Call::PutPush => {
                self.authenticate_caller(account, request, base_ms, service_time_ms)
                    .await
            }
            // Enrollment and account discovery are handled in serve before pre_lock.
            Call::Enroll
            | Call::GetAccount
            | Call::Freeze
            | Call::Unfreeze
            | Call::Export
            | Call::ExportChunk(_)
            | Call::Import
            | Call::ImportChunk(_)
            | Call::ImportActivate => Err(ApiError::unavailable("7.4: this call isn't served yet")),
        }
    }

    /// Check the source limit, headers, timestamp and signature before taking the account
    /// lock (Dispatch wire 7.2). Even at a signer-only endpoint, a verified own app's
    /// standing and permission are judged under the lock so its refusal carries the head
    /// (Dispatch wire 7.1).
    async fn authenticate_caller(
        &self,
        account: &str,
        request: &DispatchRequest,
        base_ms: u64,
        service_time_ms: u64,
    ) -> Result<PreLock, ApiError> {
        self.check_failed_auth_limit(request.source, base_ms)?;
        let identity_key = pubky_dispatch_core::enc::pubky_key(account)
            .map_err(|_| ApiError::not_found("no such account"))?;
        let record_failure = |error: &ApiError| {
            if is_failed_authentication(error.code) {
                self.record_failure(request, account.to_string());
            }
        };
        let claimed = self
            .authenticate(&identity_key, request, base_ms)
            .inspect_err(record_failure)?;
        match &claimed.caller {
            Caller::Signer => Ok(PreLock::Signer),
            Caller::OwnApp(app) => {
                let verified = self
                    .verify_own_app(account, request, &claimed, app, base_ms)
                    .await
                    .inspect_err(record_failure)?;
                Ok(PreLock::OwnApp(verified))
            }
            Caller::OtherApp { app, .. } => {
                let cert = self
                    .verify_other_app(request, &claimed, app)
                    .inspect_err(record_failure)?;
                // Expiry comes before an endpoint refusal (Dispatch wire 3.8). A certificate
                // already expired at the identity's service time goes on to the lock too,
                // where the refusal is judged and signed at the time it commits.
                let call = &request.route.call;
                if !rules::takes_other_apps(call) && !cert.expired_at(service_time_ms) {
                    return Err(rules::other_app_refusal(call));
                }
                Ok(PreLock::OtherApp(Box::new(cert)))
            }
        }
    }

    /// Verify an app of another identity by the certificate it sends (Dispatch wire 7.2):
    /// `Dispatch-Cert` present (`400`), verifying for `Dispatch-Identity` and naming
    /// `Dispatch-App` (`401 bad_signature`), and the request signed with its key (`401`).
    fn verify_other_app(
        &self,
        request: &DispatchRequest,
        claimed: &Claimed,
        app: &str,
    ) -> Result<AppCert, ApiError> {
        let bad = |why: &'static str| ApiError::new(ErrorCode::BadSignature, why);
        let text = claimed.headers.cert.as_deref().ok_or_else(|| {
            ApiError::bad_request("7.2: an app of another identity sends Dispatch-Cert")
        })?;
        let signed = pubky_dispatch_core::sig::SignedDoc::from_compact(text)
            .map_err(|_| bad("7.2: Dispatch-Cert isn't a signed certificate"))?;
        let cert = AppCert::verify(&signed, &claimed.identity_key)
            .map_err(|_| bad("7.2: Dispatch-Cert doesn't verify for Dispatch-Identity"))?;
        let named = pubky_dispatch_core::enc::app_id_decode(app)
            .map_err(|_| bad("7.2: Dispatch-Cert doesn't name Dispatch-App"))?;
        if cert.app_id() != named {
            return Err(bad("7.2: Dispatch-Cert doesn't name Dispatch-App"));
        }
        let target = RequestTarget {
            method: &request.method,
            path_and_query: &request.path_and_query,
            body: &request.body,
            origin: &self.origin,
        };
        wire_http::verify_request(
            &cert.signing_key(),
            &target,
            &claimed.headers,
            &claimed.signature,
        )
        .map_err(|_| bad("7.1: the request signature doesn't verify"))?;
        Ok(cert)
    }

    /// The public read's limits (Dispatch wire 9.4), before the account's lock: per network
    /// source per account, then the account's backstop, which a source's refused reads
    /// don't count against.
    fn public_read_limits(
        &self,
        account: &str,
        source: Option<NetworkSource>,
        base_ms: u64,
    ) -> Result<(), ApiError> {
        if let Some(source) = source
            && let Err(retry_after) = self.rates.reads_per_source.take(
                (account.to_string(), source),
                self.limits.identity_reads_per_source_per_min,
                base_ms,
            )
        {
            return Err(ApiError::rate_limited(
                "9.4: public identity.json reads from this network source",
                retry_after,
            ));
        }
        if let Err(retry_after) = self.rates.reads_per_account.take(
            account.to_string(),
            self.limits.identity_reads_per_min,
            base_ms,
        ) {
            return Err(ApiError::rate_limited(
                "9.4: public identity.json reads of this account",
                retry_after,
            ));
        }
        Ok(())
    }

    /// The processing order under the account's lock (Dispatch wire 7.3 steps 3 to 10), for a
    /// request authenticated as far as needs no account state, or the public read: judged
    /// again first, since the state may have changed while the request waited.
    async fn at_account(
        &self,
        txn: AccountTxn,
        request: &DispatchRequest,
        asked: Asked<'_>,
        pre: &PreLockVerdict,
        caller: &PreLock,
        prepared: Option<&Prepared>,
    ) -> DispatchResponse {
        let mut locked = match self
            .enter_locked_account(txn, request, asked, pre, caller)
            .await
        {
            Ok(locked) => locked,
            Err(response) => return response,
        };
        // What the endpoint writes is undone if it is refused, whatever step refuses it: a
        // refusal commits the stamped time and nothing else, so no later request can build
        // on a write it was never answered for (step 10).
        let savepoint = match locked.txn.savepoint().await {
            Ok(savepoint) => savepoint,
            Err(error) => {
                let _ = store_error(&error);
                return locked.fail_unavailable(asked);
            }
        };
        let reply = match self
            .run_at_account(&mut locked, request, caller, prepared, pre.base_ms)
            .await
        {
            Ok(AccountOutcome::Commit(reply)) => reply,
            Ok(AccountOutcome::Erase(erasure)) => {
                return self
                    .finish_erasure(
                        locked.txn,
                        &locked.signer,
                        asked,
                        locked.committed_ms,
                        locked.time_ms,
                        erasure,
                    )
                    .await;
            }
            Err(Refused { error, head }) => {
                if let Err(failure) = locked.txn.rollback_to(savepoint).await {
                    // Dropped uncommitted: nothing of the request stays, the stamp included.
                    tracing::error!(%failure, "rolling back a refused request");
                    return locked.fail_unavailable(asked);
                }
                // Every 401 counts against the network source, whatever the step: a request
                // signature, an operation's, a first call's record (Dispatch wire 7.2, 9.4).
                if is_failed_authentication(error.code) {
                    self.record_failure(request, locked.identity.clone());
                }
                // An error to the authenticated signer or own app carries the current head
                // (Dispatch wire 7.1), where the verdict lets the answer carry one. Not to an
                // app of another identity, which no answer shows the head. No answer to an
                // erasure carries one, an error included (7.4.16).
                let own = matches!(caller, PreLock::Signer | PreLock::OwnApp(_));
                let head =
                    if own && head && locked.carries_head && request.route.call != Call::Erase {
                        self.head(&locked.txn, &locked.signer).await
                    } else {
                        None
                    };
                AfterCommit::Ready(Answer::error(&error).with_head(head))
            }
        };
        let committed = match self.commit_and_advance_mark(locked, reply, asked).await {
            Ok(committed) => committed,
            Err(response) => return response,
        };
        self.finalize_committed_reply(committed, request, asked)
            .await
    }

    /// Lock entry under the account's transaction (Dispatch wire 7.3 steps 2-4): verify the
    /// held `identity.json`, re-judge account and mark, stamp service time, run step-4
    /// maintenance and chain retention, and prepare the snapshot for post-commit reads.
    async fn enter_locked_account(
        &self,
        mut txn: AccountTxn,
        request: &DispatchRequest,
        asked: Asked<'_>,
        pre: &PreLockVerdict,
        caller: &PreLock,
    ) -> Result<LockedAccount, DispatchResponse> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        let identity = txn.head().id.clone();
        let identity_key = txn.head().identity_key;
        // The time the account last committed: what an answer that commits nothing carries
        // (Dispatch wire 7.1 Timestamp), under the time floor of the mark read before the lock
        // (Dispatch wire 7.3, "Trusted time").
        let committed_ms = txn.head().committed_ms(self.run, pre.mark_floor_ms);
        let bound_signer = matches!(caller, PreLock::Signer);
        let pre_inputs = if bound_signer {
            let inputs = self.mark_inputs(&identity).await;
            if inputs.store_id().is_none() {
                return Err(self.service_error(
                    asked,
                    AnswerTime::Account(committed_ms),
                    &unavailable(),
                ));
            }
            Some(inputs)
        } else {
            None
        };
        let held = match txn.held_identity().await {
            Ok(Some(held)) => match IdentityDoc::verify(&held.doc, &identity_key) {
                Ok(doc) => Some(doc),
                Err(_) => {
                    tracing::error!("a held identity.json doesn't verify");
                    return Err(self.service_error(
                        asked,
                        AnswerTime::Account(committed_ms),
                        &unavailable(),
                    ));
                }
            },
            Ok(None) => None,
            Err(error) => {
                return Err(self.service_error(
                    asked,
                    AnswerTime::Account(committed_ms),
                    &store_error(&error),
                ));
            }
        };
        // The verdict again, under the lock (Dispatch wire 7.3 step 2).
        let head = txn.head().clone();
        let account = self.account_input(
            head.generation,
            head.chain,
            head.count(),
            head.created_at_ms,
            held.as_ref().map(IdentityDoc::body),
            head.activation,
        );
        let judged = match pre_inputs {
            Some(inputs) => {
                self.judge_with(txn.conn(), &identity, Some(account), inputs)
                    .await
            }
            None => self.judge(&mut txn, &identity, Some(account)).await,
        };
        txn.retain_from_mark(judged.mark());
        // The mark read under the lock may hold a later floor than the one read before it.
        let committed_ms =
            committed_ms.max(txn.head().committed_ms(self.run, judged.time_floor_ms()));
        let store_id = if bound_signer {
            match judged.store_id {
                Some(id) => Some(id),
                None => {
                    return Err(self.service_error(
                        asked,
                        AnswerTime::Account(committed_ms),
                        &unavailable(),
                    ));
                }
            }
        } else {
            None
        };
        if judged.judgement.decision.erase_account_again {
            drop(txn);
            return Err(self
                .answer_after_account_change(
                    &identity,
                    &pre.class,
                    asked,
                    pre.base_ms,
                    Some(committed_ms),
                    bound_signer.then_some(request),
                )
                .await);
        }
        let routed = verdict::answer(&judged.judgement, &pre.class, self.current_key());
        if bound_signer
            && !matches!(routed.route, Route::Unavailable)
            && let Err(error) = account::check_creation(request, &judged)
        {
            return Err(self.keyed_error(
                &routed.key,
                asked,
                AnswerTime::TimeBase(pre.base_ms, Uncompared::CreationConflict),
                &error,
            ));
        }
        if let Some(answer) =
            self.verdict_answer(&identity, &routed, asked, pre.base_ms, Some(committed_ms))
        {
            return Err(answer);
        }
        let Some(signer) = self.signer_of(&routed.key) else {
            return Err(self.service_error(
                asked,
                AnswerTime::Account(committed_ms),
                &unavailable(),
            ));
        };
        // Only an answer the verdict lets carry a head carries one (Dispatch wire 7.3 under
        // Table 2): the start of a generation carries its own.
        let carries_head = matches!(routed.route, Route::Proceed { head: true });
        let healthy = matches!(judged.judgement.decision.verdict, verdict::Verdict::Healthy);
        // Step 3: the identity's service time, which never goes back, also across a restore
        // of the state; the mark's time floor rises first where it passes it (Dispatch wire
        // 7.3, "Trusted time"). An erasure's stamp too: a refused one commits it.
        let time_ms = match self
            .stamp_under_lock(&mut txn, pre.base_ms, judged.mark())
            .await
        {
            Ok(time_ms) => time_ms,
            Err(error) => {
                drop(txn);
                return Err(Self::signed_error(
                    &signer,
                    asked,
                    AnswerTime::Account(committed_ms),
                    &error,
                ));
            }
        };
        // A failure under the lock: the transaction is dropped, nothing of it stays, and the
        // answer is signed at the time last committed.
        let failed = |txn: AccountTxn| {
            drop(txn);
            Self::signed_error(
                &signer,
                asked,
                AnswerTime::Account(committed_ms),
                &unavailable(),
            )
        };
        // Step 4, for a caller that has verified: a bounded batch of the claims whose time has
        // passed goes, by the time base (Dispatch wire 7.3), and the sweeps of 9.1 run
        // (`sweeps.rs`). It comes before the endpoint, so a refusal doesn't undo it; an
        // unauthenticated request, or the public read, pays for none of it. A claim a request
        // reads or writes goes when it is due, whatever the batch reached. Chain stub
        // retention comes last (`retention.rs`). What they delete counts toward the
        // account's count like any other write (Dispatch wire 7.3, "The state").
        // A failing or bounded account cannot cover maintenance in the state it is
        // recovering from. Its authorized recovery or erasure makes its own changes.
        if !matches!(caller, PreLock::PublicRead)
            && !matches!(
                judged.judgement.decision.verdict,
                verdict::Verdict::Failing { .. } | verdict::Verdict::Bounded { .. }
            )
        {
            let swept = match self.step_four(&mut txn, held.as_ref(), pre.base_ms).await {
                Ok(()) => {
                    self.retain_chain(&mut txn, &signer, held.as_ref(), healthy, pre.base_ms)
                        .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = swept {
                let _ = store_error(&error);
                return Err(failed(txn));
            }
        }
        // A read after the lock takes this transaction's snapshot now, outside the endpoint's
        // savepoint, which can't export one.
        if let Err(failure) = txn.prepare_snapshot().await {
            tracing::error!(%failure, "a snapshot for a read after the lock");
            return Err(failed(txn));
        }
        Ok(LockedAccount {
            txn,
            identity,
            held,
            judged,
            routed,
            signer,
            store_id,
            committed_ms,
            time_ms,
            carries_head,
            healthy,
        })
    }

    /// Commit the locked account transaction durably, advance the account's mark, and delete
    /// any owed push keys covered by the new mark (Dispatch wire 7.3 step 10, 8.1).
    async fn commit_and_advance_mark(
        &self,
        locked: LockedAccount,
        reply: AfterCommit,
        asked: Asked<'_>,
    ) -> Result<CommittedReply, DispatchResponse> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        // Reads that fail after commit answer with this request's head (Dispatch wire 7.1).
        let fallback_head = if locked.carries_head && !matches!(reply, AfterCommit::Ready(_)) {
            self.head(&locked.txn, &locked.signer).await
        } else {
            None
        };
        // A delivery that starts a generation uses its own service key (Dispatch wire 7.3).
        let (answer_key, starts_generation, has_head) = match &reply {
            AfterCommit::Ready(answer) => (
                answer.key.unwrap_or(locked.routed.key),
                answer.starts_generation,
                answer.head.is_some(),
            ),
            AfterCommit::Page { .. } => (locked.routed.key, false, true),
            AfterCommit::Feed(_) => (locked.routed.key, false, false),
        };
        let answer_signer = if answer_key == locked.routed.key {
            locked.signer.clone()
        } else {
            match self.signer_of(&answer_key) {
                Some(signer) => signer,
                None => return Err(locked.fail_unavailable(asked)),
            }
        };
        // A serving account before its first chain item has a position to move the mark to
        // too (Dispatch wire 7.3, "The mark").
        let has_position = locked.txn.head().head_tip().is_some() || locked.healthy;
        // A commit that gives out a `seq`, signs a head or may move a mark waits for no stale
        // instance lock: another process may hold the database by now (Dispatch spec 6.5).
        let gives = locked.txn.head().last_seq != locked.txn.loaded().last_seq
            || locked.txn.head().chain != locked.txn.loaded().chain
            || has_head
            || fallback_head.is_some()
            || ((locked.healthy || locked.carries_head || starts_generation) && has_position);
        if gives && !self.lock_is_fresh() {
            tracing::error!("the instance lock isn't confirmed: a commit refused");
            return Err(locked.fail_unavailable(asked));
        }
        let created_at_ms = locked.txn.head().created_at_ms;
        // The push keys the request let go (Dispatch wire 8.1), deleted once the mark covers
        // its commit: a restore to the state the mark covers may still name one.
        let owed = locked.txn.owed_keys().to_vec();
        // Durable, then answered (step 10). An answer is sent even when the request only
        // stamped the time, which must be durable before it is shown. The commit runs to its
        // end in a task of its own, also when the request is dropped meanwhile (a client that
        // hangs up).
        let coverage = if locked.healthy {
            MarkCoverage::ServingPosition
        } else if locked.carries_head || starts_generation {
            MarkCoverage::ChainHead
        } else {
            MarkCoverage::None
        };
        let marks = self.marks.clone();
        let prior = locked
            .judged
            .mark()
            .filter(|_| {
                locked.healthy
                    || (matches!(
                        locked.judged.judgement.decision.verdict,
                        verdict::Verdict::Staged
                    ) && !matches!(coverage, MarkCoverage::None))
            })
            .copied();
        let LockedAccount {
            txn,
            identity,
            judged,
            routed,
            signer,
            store_id,
            committed_ms,
            time_ms,
            ..
        } = locked;
        let commit = async move {
            Self::commit_marked(&marks, txn, coverage, prior, false)
                .await
                .map_err(|failure| {
                    tracing::error!(?failure, "commit");
                })
        };
        let Some(Ok((committed, update))) = erase::to_the_end(&self.store, commit).await else {
            // Nothing committed, the stamp included: the mark doesn't move.
            return Err(Self::signed_error(
                &signer,
                asked,
                AnswerTime::Account(committed_ms),
                &unavailable(),
            ));
        };
        // The mark moves to the committed position, its head or the position before the
        // first, with its count and tag, durably, before the answer is released: after a
        // commit at a healthy account, one whose answer carries a head, or a generation
        // start. This includes a refused erasure that committed the sweep before its
        // savepoint (Dispatch wire 7.3). No answer carries a head where the verdict is behind
        // or a fork, so no mark moves there but by a start. A commit that held whose mark
        // didn't move answers `503`, and its retry is answered as a retry (Dispatch wire 7.3,
        // "Moving it").
        let target = committed.mark_target;
        if let Some(target) = target {
            let moved = if starts_generation
                && matches!(routed.route, Route::StartAfresh)
                && let Some(old) = judged
                    .mark()
                    .filter(|old| old.created_at_ms < created_at_ms)
            {
                match store_id {
                    Some(store_id) => {
                        self.recover_older_mark(
                            &identity,
                            target,
                            answer_key,
                            created_at_ms,
                            *old,
                            store_id,
                        )
                        .await
                    }
                    None => marking::MarkMove::Failed,
                }
            } else {
                self.move_mark_with_source(
                    &identity,
                    target,
                    answer_key,
                    created_at_ms,
                    starts_generation,
                    update,
                )
                .await
            };
            if moved != marking::MarkMove::Done {
                // The keys stay owed, for the deletion at the next start. Only a success is
                // signed with a generation start's own key: the signer checks every other
                // status with the key it has pinned, the one the account was answered with
                // (Dispatch wire 7.4.2 "Which key signs the answer").
                return Err(Self::signed_error(
                    &signer,
                    asked,
                    AnswerTime::Account(time_ms),
                    &unavailable(),
                ));
            }
        }
        if target.is_some() && !owed.is_empty() {
            // In a task of its own, so a request dropped meanwhile leaves no key to the next
            // start's deletion.
            let (store, keys) = (self.store.clone(), self.keys.clone());
            let _ = erase::to_the_end(&self.store, erase::delete_owed(store, keys, owed)).await;
        }
        #[cfg(any(test, feature = "test-util"))]
        TestHooks::wait_pause(&self.test_hooks.release_pause).await;
        Ok(CommittedReply {
            identity,
            answer_signer,
            time_ms,
            fallback_head,
            reply,
        })
    }

    /// Render any post-commit snapshot read or feed page and sign the final HTTP response
    /// (Dispatch wire 7.1, 7.3 step 10).
    async fn finalize_committed_reply(
        &self,
        committed: CommittedReply,
        request: &DispatchRequest,
        asked: Asked<'_>,
    ) -> DispatchResponse {
        let answer = match committed.reply {
            AfterCommit::Ready(answer) => answer,
            AfterCommit::Page { read, head } => {
                let body = match *read {
                    PageRead::Claim(read) => self.claim_body(&read).await,
                    PageRead::Allow(read) => Self::allow_body(read).await,
                    PageRead::List(read) => Self::list_body(read).await,
                };
                match body {
                    Ok(body) => Answer::ok(body).with_head(Some(head)),
                    Err(error) => Answer::error(&error).with_head(committed.fallback_head),
                }
            }
            AfterCommit::Feed(read) => {
                let result = self.feed_page(&read).await;
                if let Err(feed::FeedStop::Refused(refusal)) = &result
                    && is_failed_authentication(refusal.error.code)
                {
                    self.record_failure(request, committed.identity);
                }
                return self
                    .feed_answer(&read, result, committed.fallback_head, asked)
                    .await;
            }
        };
        // The response signature is made last, over the whole body (Dispatch wire 7.1).
        sign_answer(
            &committed.answer_signer,
            asked,
            AnswerTime::Account(committed.time_ms),
            answer,
        )
    }

    /// Authenticate the caller under the lock (step 5), enforce signer-only restrictions,
    /// and apply the staged gate (step 7) before dispatching `call` (Dispatch wire 7.3).
    async fn resolve_locked_caller<'a>(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        caller: &'a PreLock,
        call: &Call,
        serving: bool,
        time_ms: u64,
    ) -> Result<LockedCaller<'a>, Refused> {
        let locked_caller = match caller {
            PreLock::Signer => LockedCaller::Signer,
            PreLock::OwnApp(verified) => {
                let own = self
                    .own_app_writer(txn, held, verified, time_ms)
                    .await
                    .map_err(Refused::from_stop)?;
                LockedCaller::Own(Box::new(own))
            }
            PreLock::OtherApp(cert) => {
                // Expiry at the committed time precedes an endpoint refusal (Dispatch wire
                // 3.8, 7.2). The refusal is signed at that time.
                if cert.expired_at(time_ms) {
                    return Err(Refused::with_head(ApiError::new(
                        ErrorCode::CertExpired,
                        "3.8: the certificate has expired",
                    )));
                }
                if !rules::takes_other_apps(call) {
                    return Err(Refused::with_head(rules::other_app_refusal(call)));
                }
                LockedCaller::Other(cert)
            }
            PreLock::PublicRead => {
                return Err(Refused::with_head(ApiError::unavailable(
                    "7.6: a temporary failure",
                )));
            }
        };
        // A call only the signer makes, from an own app that verified: refused with the head
        // (Dispatch wire 7.4, 7.1).
        if locked_caller.writer().is_some()
            && matches!(
                call,
                Call::PutIdentity
                    | Call::Revoke(_)
                    | Call::GetApps
                    | Call::PutHandover
                    | Call::RecoveryAdmission
                    | Call::Erase
            )
        {
            return Err(Refused::with_head(ApiError::new(
                ErrorCode::PermissionMissing,
                "7.4: a call only the signer may make",
            )));
        }
        // Step 7: the staged gate.
        staged_gate(call, !serving).map_err(Refused::with_head)?;
        Ok(locked_caller)
    }

    /// Steps 5 to 9 under the lock, under the verdict `locked.judged` and its answer
    /// `locked.routed`.
    async fn run_at_account(
        &self,
        locked: &mut LockedAccount,
        request: &DispatchRequest,
        caller: &PreLock,
        prepared: Option<&Prepared>,
        base_ms: u64,
    ) -> Result<AccountOutcome, Refused> {
        let LockedAccount {
            txn,
            signer,
            held,
            judged,
            routed,
            time_ms,
            ..
        } = locked;
        let (signer, held, judged, routed, time_ms) =
            (&*signer, held.as_ref(), &*judged, &*routed, *time_ms);
        let call = &request.route.call;
        let serving = names_this_service(held, &self.origin, &signer.public_key_bytes());

        if matches!(caller, PreLock::PublicRead) {
            return self
                .public_identity(held, serving)
                .map(AccountOutcome::ready)
                .map_err(Refused::with_head);
        }
        // Steps 5 and 7: authenticate the caller under the lock and apply the staged gate.
        let locked_caller = self
            .resolve_locked_caller(txn, held, caller, call, serving, time_ms)
            .await?;
        let writer = locked_caller.writer();
        // Step 9: dispatch the endpoint.
        let answer = match call {
            Call::Ops => {
                return self
                    .post_ops(
                        txn,
                        signer,
                        request,
                        held,
                        caller.own_app(),
                        locked_caller.own_writer(),
                        base_ms,
                        time_ms,
                    )
                    .await
                    .map(AccountOutcome::ready)
                    .map_err(Refused::from_stop);
            }
            Call::GetAllow => {
                return self
                    .get_allow(txn, signer, writer, time_ms)
                    .await
                    .map_err(Refused::with_head);
            }
            Call::GetRecord(key) => self.get_record(txn, signer, writer, key).await,
            Call::ListRecords => {
                let query = decoded_query(request)?;
                return self
                    .list_records(txn, signer, writer, query)
                    .await
                    .map_err(Refused::with_head);
            }
            Call::ListClaims => {
                let query = decoded_query(request)?;
                return self
                    .list_claims(txn, signer, held, writer, query, base_ms, time_ms)
                    .await
                    .map_err(Refused::with_head);
            }
            Call::GetClaim(claim_key) => {
                return self
                    .get_claim(txn, signer, held, writer, claim_key, base_ms, time_ms)
                    .await
                    .map_err(Refused::with_head);
            }
            Call::Append => {
                let appender =
                    locked_caller.require_app("7.4.3: apps append; the signer doesn't")?;
                let query = decoded_query(request)?;
                let headers = request.signed_headers();
                let invite_code = headers.text(header::INVITE_CODE);
                self.append(
                    txn,
                    signer,
                    held,
                    appender,
                    &request.body,
                    query,
                    invite_code,
                    time_ms,
                )
                .await
            }
            Call::PostConnect => {
                // Apps of another identity ask to connect; the account's own don't.
                let cert = locked_caller
                    .require_other_app("7.4.7: apps of another identity ask to connect")?;
                self.post_connect(txn, held, cert, time_ms).await
            }
            Call::GetConnect => self.get_connect(txn, signer, held, writer).await,
            Call::DeleteConnect(pubky) => self.delete_connect(txn, signer, writer, pubky).await,
            Call::Directory => {
                let reader = locked_caller
                    .require_app("7.4.10: apps read the directory; the signer doesn't")?;
                let headers = request.signed_headers();
                let invite_code = headers.text(header::INVITE_CODE);
                self.directory(txn, signer, held, reader, invite_code, time_ms)
                    .await
            }
            Call::PutPeers => {
                let deliverer =
                    locked_caller.require_app("7.4.5: apps deliver peers' documents")?;
                let delivered = match prepared {
                    Some(Prepared::Delivery(delivered)) => Some(&**delivered),
                    _ => None,
                };
                let delivered = delivered
                    .ok_or_else(|| {
                        Refused::with_head(ApiError::unavailable("7.6: a temporary failure"))
                    })?
                    .as_ref()
                    .map_err(|error| Refused::with_head(error.clone()))?;
                let headers = request.signed_headers();
                let invite_code = headers.text(header::INVITE_CODE);
                self.put_peers(
                    txn,
                    signer,
                    held,
                    deliverer,
                    delivered,
                    invite_code,
                    time_ms,
                )
                .await
            }
            Call::GetApps => self.get_apps(txn, signer, held, time_ms).await,
            Call::Feed => {
                let read = self
                    .feed(
                        txn.head(),
                        judged.time_floor_ms(),
                        signer.public_key_bytes(),
                        writer,
                        &request.route.query,
                        time_ms,
                    )
                    .map_err(Refused::with_head)?;
                // The reader's feed read ends its lagging mark, unless it reads no entry
                // (`limit=0`, Dispatch wire 7.4.4).
                if read.reads_items()
                    && let Some(reader) = writer
                {
                    txn.set_lagging(&[reader.app_id()], false)
                        .await
                        .map_err(|error| Refused::with_head(store_error(&error)))?;
                }
                return Ok(AccountOutcome::Commit(AfterCommit::Feed(read)));
            }
            Call::Leave(app_id) => {
                // Only the app itself leaves (Dispatch wire 7.4.12).
                let caller = locked_caller.require_writer(ApiError::new(
                    ErrorCode::PermissionMissing,
                    "7.4.12: only the app itself leaves",
                ))?;
                self.leave(txn, signer, held, caller, app_id, &request.body, time_ms)
                    .await
            }
            Call::RecoveryUpload => {
                // An own app uploads (Dispatch wire 7.4.14); a staged service's uploads, in a
                // cooperative move, aren't served yet.
                let caller = locked_caller.require_writer(ApiError::new(
                    ErrorCode::PermissionMissing,
                    "7.4.14: an own app uploads",
                ))?;
                if !serving {
                    return Err(Refused::with_head(ApiError::unavailable(
                        "7.4.14: this stage isn't served yet",
                    )));
                }
                let prepared = match prepared {
                    Some(Prepared::Upload(prepared)) => &**prepared,
                    Some(Prepared::Delivery(_) | Prepared::Push(_)) | None => {
                        return Err(Refused::with_head(ApiError::unavailable(
                            "7.6: a temporary failure",
                        )));
                    }
                };
                self.recovery_upload(txn, signer, held, caller, prepared, time_ms)
                    .await
            }
            Call::GetKeys(app_id) | Call::RequestKeys(app_id) => {
                // Only the app itself; the signer stores the parts with `key_bundle.put`
                // (Dispatch wire 7.4.11).
                let caller = locked_caller.require_writer(app_keys::only_that_app())?;
                let keys_call = if matches!(call, Call::GetKeys(_)) {
                    app_keys::KeysCall::Read
                } else {
                    app_keys::KeysCall::Request
                };
                self.app_keys(
                    txn,
                    signer,
                    caller,
                    app_id,
                    &request.body,
                    keys_call,
                    time_ms,
                )
                .await
            }
            Call::Erase => {
                return erase::erasure_binding(request, held, judged)
                    .map(AccountOutcome::Erase)
                    .map_err(|error| Refused { error, head: false });
            }
            Call::PutHandover => {
                self.put_handover(txn, signer, held, &request.body, time_ms)
                    .await
            }
            Call::GetHandover => {
                // The signer, or the own app it is for (Dispatch wire 7.4.17). An app of another
                // identity was refused above; refused here too, so the read fails closed.
                let reader = match &locked_caller {
                    LockedCaller::Own(own) => handover::Reader::OwnApp(own.cert()),
                    LockedCaller::Signer => handover::Reader::Signer,
                    LockedCaller::Other(_) => {
                        return Err(Refused::with_head(rules::other_app_refusal(call)));
                    }
                };
                self.get_handover(txn, signer, reader).await
            }
            Call::PutPush => {
                // An app can change only its own push registration (Dispatch wire 8.1).
                let caller = locked_caller.require_writer(rules::other_app_refusal(call))?;
                let prepared = match prepared {
                    Some(Prepared::Push(prepared)) => Some(&**prepared),
                    _ => None,
                };
                self.put_push(txn, signer, caller.app_id(), prepared, time_ms)
                    .await
            }
            Call::RecoveryAdmission => {
                self.recovery_admission(txn, signer, &request.body, time_ms)
                    .await
            }
            Call::Revoke(app_id) => {
                self.revoke(txn, signer, held, app_id, &request.body, time_ms)
                    .await
            }
            Call::PutIdentity => {
                let afresh = matches!(routed.route, verdict::Route::StartAfresh);
                return self
                    .put_identity(txn, signer, request, held, judged, afresh, time_ms)
                    .await
                    .map(AccountOutcome::ready)
                    .map_err(|error| Refused {
                        // Only its own `200` carries a head where the account fails stop or is bounded
                        // (Dispatch wire 7.1, 7.3 under Table 2).
                        head: !afresh,
                        error,
                    });
            }
            // Enrollment and discovery run in serve, and the public identity read runs
            // before app checks above. The move endpoints are refused in pre_lock.
            Call::Enroll
            | Call::GetAccount
            | Call::GetIdentity
            | Call::Freeze
            | Call::Unfreeze
            | Call::Export
            | Call::ExportChunk(_)
            | Call::Import
            | Call::ImportChunk(_)
            | Call::ImportActivate => {
                Err(ApiError::unavailable("7.4: this call isn't served here"))
            }
        }
        .map_err(Refused::with_head)?;
        Ok(AccountOutcome::ready(answer))
    }

    /// Decode the caller and verify signer requests with the identity key (Dispatch wire 7.2).
    /// Own-app requests use the signing key in the stored or first-call app record.
    /// Requests from another identity's app use the key in its supplied certificate.
    fn authenticate(
        &self,
        account: &[u8; 32],
        request: &DispatchRequest,
        base_ms: u64,
    ) -> Result<Claimed, ApiError> {
        let claimed = decode_claim(account, &request.signed_headers(), base_ms)?;
        if claimed.caller != Caller::Signer && claimed.headers.created.is_some() {
            return Err(ApiError::bad_request(
                "account binding: an app carries no creation header",
            ));
        }
        if claimed.caller == Caller::Signer {
            let text = claimed.headers.created.as_deref().ok_or_else(|| {
                ApiError::bad_request("account binding: Dispatch-Created is missing")
            })?;
            let created = wire_http::parse_created(text)
                .map_err(|_| ApiError::bad_request("account binding: invalid creation"))?;
            if request.route.call == Call::Erase {
                let named = wire_http::parse_erase_body(&request.body)
                    .map_err(|error| ApiError::bad_request(error.to_string()))?;
                if named.created != Some(created) {
                    return Err(ApiError::bad_request(
                        "account binding: erasure body and header differ",
                    ));
                }
            }
            let target = RequestTarget {
                method: &request.method,
                path_and_query: &request.path_and_query,
                body: &request.body,
                origin: &self.origin,
            };
            wire_http::verify_request(
                &claimed.identity_key,
                &target,
                &claimed.headers,
                &claimed.signature,
            )
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::BadSignature,
                    "7.1: the request signature doesn't verify",
                )
            })?;
        }
        Ok(claimed)
    }

    fn record_failure(&self, request: &DispatchRequest, account: String) {
        let headers = request.signed_headers();
        let claimed_identity = headers
            .text(header::IDENTITY)
            .unwrap_or_default()
            .to_string();
        let claimed_app = headers.text(header::APP).map(str::to_string);
        let base_ms = self.time.peek().base_ms;
        self.rates.failed_auth.record(
            request.source,
            (account, claimed_identity, claimed_app),
            base_ms,
        );
    }
}

impl Handler for Service {
    fn handle(&self, request: DispatchRequest) -> HandlerFuture<'_> {
        Box::pin(self.serve(request))
    }

    fn refuse(&self, refusal: Refusal) -> HandlerFuture<'_> {
        Box::pin(async move {
            let base_ms = self.time.read().base_ms;
            let error = match &refusal {
                Refusal::UnknownRoute { .. } => ApiError::not_found("no such route"),
                Refusal::TooLarge { cap, .. } => ApiError::body_too_large(*cap),
            };
            let received = Received::refused(&refusal, &self.origin);
            // An unknown route binds a request no client sends; a body over its cap is
            // answered before the body is read (Dispatch wire 7.1 Timestamp).
            let at = match refusal {
                Refusal::UnknownRoute { .. } => AnswerTime::Unbound(base_ms),
                Refusal::TooLarge { .. } => AnswerTime::TimeBase(base_ms, Uncompared::BodyUnread),
            };
            self.service_error(received.asked(), at, &error)
        })
    }
}

/// The service key's public key, as the core's signer reports it.
trait PublicKeyBytes {
    fn public_key_bytes(&self) -> [u8; 32];
}

impl PublicKeyBytes for ServiceSigner {
    fn public_key_bytes(&self) -> [u8; 32] {
        pubky_dispatch_core::signing::Signs::public_key(self)
    }
}
