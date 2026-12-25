//! A world to run a flow in: a clock, the Homeservers, and Dispatches by origin, either the
//! service or the scripted Dispatch.
//!
//! The two kinds of world have one surface, so a flow is written once. A flow reaches a
//! Dispatch only as its parties do, through the [`Transport`] the world gives the real
//! [`Signer`](pubky_dispatch_signer::Signer) and the real
//! [`App`](pubky_dispatch_client::app::App); it never calls a Dispatch's test calls.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pubky_dispatch::limits::Limits;
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::app::{AppEnv, HomeserverReader, HomeserverWriter};
use pubky_dispatch_client::clock::{Clock, TestClock};
use pubky_dispatch_client::store::{StateStore, StoreHandle};
use pubky_dispatch_client::testing::{
    Router, START_MS, ScriptedDispatch, Seeds, TestHomeserver, TestIdentity,
};
use pubky_dispatch_client::transport::{BoxFuture, FirstSend, Request, Response, Transport};
use pubky_dispatch_core::enc::zbase32_encode;
use pubky_dispatch_core::http::header;
use pubky_dispatch_core::keys::{AppKeys, HandoverKey, IdentityKey};
use pubky_dispatch_signer::{
    AddOutcome, HandoverKeyVault, Homeserver, IdentityKeyring, IdentitySecret, Protocols,
    SecretVault, SignerEnv, VaultError,
};
use serde_json::Value;

use crate::HarnessError;
use crate::check::Checker;
use crate::service::{RealDispatch, database_configured};
use crate::trace::{Fault, Names, Recorder, Trace};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What answers a world's requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// The service of this workspace, in process, on PostgreSQL.
    Service,
    /// The client's scripted Dispatch.
    Scripted,
}

#[cfg(test)]
pub(crate) enum AccountSnapshot {
    Database(Box<pubky_dispatch::store::testing::TestDatabase>),
    Scripted(u64),
}

/// One run's world.
pub struct World {
    backend: Backend,
    seeds: Seeds,
    clock: Arc<TestClock>,
    files: Arc<TestHomeserver>,
    router: Arc<Router>,
    recorder: Arc<Recorder>,
    checker: Arc<Checker>,
    names: Arc<Names>,
    services: Mutex<Vec<RealDispatch>>,
    /// The scripted Dispatches, each with the origin it answers at.
    scripted: Mutex<Vec<(String, Arc<ScriptedDispatch>)>>,
    /// The Homeserver writes and deletions to fail, each once.
    homeserver_faults: Arc<Mutex<Vec<HomeserverFault>>>,
}

/// A write or a deletion at a signer's own Homeserver that fails once, as when the
/// Homeserver can't be reached: nothing is written or deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HomeserverFault {
    /// The identity whose Homeserver it is.
    identity: [u8; 32],
    /// Whether it is a deletion that fails; a write otherwise.
    deletion: bool,
    /// The path of the file.
    path: String,
}

impl std::fmt::Debug for World {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "World({:?}, {:?})", self.backend, self.router)
    }
}

impl World {
    /// A world answered by `backend`, with no Dispatch yet and its clock at
    /// [`START_MS`]; `None` for the service when no test database is configured and the
    /// run is to be skipped.
    ///
    /// # Errors
    ///
    /// When a test database is required and not configured.
    pub fn start(backend: Backend) -> Result<Option<Self>, HarnessError> {
        if backend == Backend::Service && !database_configured()? {
            return Ok(None);
        }
        let names = Arc::new(Names::default());
        let router = Arc::new(Router::new());
        let checker = Arc::new(Checker::default());
        let recorder = Arc::new(Recorder::new(
            router.clone() as Arc<dyn Transport>,
            names.clone(),
            checker.clone(),
        ));
        Ok(Some(Self {
            backend,
            seeds: Seeds::default(),
            clock: Arc::new(TestClock::new(START_MS)),
            files: Arc::new(TestHomeserver::new()),
            router,
            recorder,
            checker,
            names,
            services: Mutex::new(Vec::new()),
            scripted: Mutex::new(Vec::new()),
            homeserver_faults: Arc::new(Mutex::new(Vec::new())),
        }))
    }

    /// What answers this world's requests.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// The identity `name`, with the keys its name gives it in every world, and its Pubky
    /// ID shown as `{name}` in the trace.
    ///
    /// # Errors
    ///
    /// When the name already stands for another ID.
    pub fn identity(&self, name: &str) -> Result<TestIdentity, HarnessError> {
        let identity = TestIdentity::new(&self.seeds, name);
        self.names.add(&identity.key().id(), name)?;
        Ok(identity)
    }

    /// The keys of `identity`'s app `app`, the same in every world, with its App ID shown
    /// as `{identity/app}` in the trace, so two identities' apps of one name read apart.
    ///
    /// # Errors
    ///
    /// When the name already stands for another ID.
    pub fn app_keys(&self, identity: &TestIdentity, app: &str) -> Result<AppKeys, HarnessError> {
        let keys = identity.app_keys(app);
        self.names.add(
            &zbase32_encode(&keys.app_id_bytes()),
            &format!("{}/{app}", identity.name()),
        )?;
        Ok(keys)
    }

    /// Put a Dispatch at `origin` where none of `identities` has an account yet; their signers
    /// enroll there. One Dispatch hosts them all, each with its own account, which takes the
    /// service key of its identity's seed when the identities enroll in the order given.
    ///
    /// # Errors
    ///
    /// When the service can't be started.
    pub async fn add_dispatch(
        &self,
        origin: &str,
        identities: &[&TestIdentity],
    ) -> Result<(), HarnessError> {
        self.add_dispatch_with(origin, identities, Limits::default())
            .await
    }

    /// As [`World::add_dispatch`], the service running with `limits` (Dispatch wire 9.2) in
    /// place of its defaults. The scripted backend applies the limits it models.
    ///
    /// # Errors
    ///
    /// When the service can't be started.
    pub async fn add_dispatch_with(
        &self,
        origin: &str,
        identities: &[&TestIdentity],
        limits: Limits,
    ) -> Result<(), HarnessError> {
        // One service key for every account the Dispatch hosts and every answer it can't tie
        // to an account (Dispatch wire 7.1), its seed the origin's (an Ed25519 key, as an
        // identity key is); a key an account takes later the checker learns from the
        // enrollment that answers it.
        let secret = self.seeds.seed(&format!("service/{origin}"));
        let public = IdentityKey::from_secret(secret).public();
        self.checker.dispatch_key(public);
        for identity in identities {
            self.checker
                .account(&identity.key().id(), identity.public(), public);
        }
        match self.backend {
            Backend::Service => {
                let dispatch = RealDispatch::start(origin, self.clock.clone(), secret, limits)
                    .await?
                    .ok_or_else(|| HarnessError::Setup("no test database".into()))?;
                self.router.add(origin, dispatch.transport());
                lock(&self.services).push(dispatch);
            }
            Backend::Scripted => {
                // A scripted Dispatch holds one account: one per identity, behind one origin.
                let mut accounts = Vec::with_capacity(identities.len());
                let store_id = pubky_dispatch_core::enc::random_bytes()
                    .map_err(|error| HarnessError::Setup(error.to_string()))?;
                for identity in identities {
                    let dispatch = ScriptedDispatch::unenrolled_at_in_store(
                        identity.key(),
                        secret,
                        self.clock.clone(),
                        origin,
                        store_id,
                    );
                    // The limits an enrollment announces that the scripted Dispatch has a
                    // setting for: both quotas and the app limit.
                    dispatch.set_enroll_limits(pubky_dispatch_core::records::Limits {
                        app_limit: u64::from(limits.app_limit),
                        quota_bytes: limits.quota_bytes,
                        record_quota_bytes: limits.record_quota_bytes,
                        ..pubky_dispatch_core::records::Limits::default()
                    });
                    // Chain stub retention by the service's settings (Dispatch wire 9.2).
                    dispatch.set_retention(limits.chain_retention.then(|| {
                        pubky_dispatch_client::testing::Retention {
                            checkpoint_behind: limits.checkpoint_behind,
                            cursor_hold_ms: limits.cursor_hold_ms,
                            at_head: limits.checkpoint_at_head,
                            per_request: usize::try_from(limits.retention_per_request)
                                .unwrap_or(usize::MAX),
                        }
                    }));
                    dispatch.set_uploads_per_app_per_hour(limits.uploads_per_app_per_hour);
                    // The quota and per-kind limits of a batch (Dispatch wire 9.3).
                    dispatch.set_ops_limits(limits.ops_limits());
                    accounts.push((identity.key().id(), dispatch.holding_transport()));
                    lock(&self.scripted).push((origin.to_owned(), dispatch));
                }
                self.router.add(origin, Arc::new(Accounts { accounts }));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn push_service(
        &self,
        origin: &str,
        relay: std::net::SocketAddr,
    ) -> Result<pubky_dispatch::service::Service, HarnessError> {
        lock(&self.services)
            .iter()
            .find(|service| service.origin() == origin)
            .ok_or_else(|| HarnessError::Setup(format!("no service at {origin}")))?
            .push_service(relay)
    }

    /// The store of the service at `origin`, to look at what its requests left there.
    #[cfg(test)]
    pub(crate) fn service_store(&self, origin: &str) -> Option<pubky_dispatch::store::Store> {
        lock(&self.services)
            .iter()
            .find(|service| service.origin() == origin)
            .and_then(RealDispatch::store)
    }

    /// The Dispatch at `origin` is lost: every request to it fails to connect from now on, as
    /// to a provider that is gone (Dispatch spec 12.6).
    pub fn lose_dispatch(&self, origin: &str) {
        self.router.remove(origin);
    }

    /// Close the connections of the service at `origin` to its database, as a server that
    /// takes no more: every later request to it fails in the service's storage. Nothing
    /// happens at a scripted Dispatch. For a test of how such a run ends.
    pub async fn close_database_connections(&self, origin: &str) {
        let stores: Vec<_> = lock(&self.services)
            .iter()
            .filter(|dispatch| dispatch.origin() == origin)
            .filter_map(RealDispatch::store)
            .collect();
        for store in stores {
            store.close().await;
        }
    }

    /// The service at `origin`, out of the world's list while a change is made to it, and
    /// put back after `change`, whatever it returned.
    async fn change_service<T>(
        &self,
        origin: &str,
        change: impl AsyncFnOnce(&mut RealDispatch) -> Result<T, HarnessError>,
    ) -> Result<T, HarnessError> {
        let mut dispatch = {
            let mut services = lock(&self.services);
            let at = services
                .iter()
                .position(|dispatch| dispatch.origin() == origin)
                .ok_or_else(|| HarnessError::Setup(format!("no service at {origin}")))?;
            services.remove(at)
        };
        let changed = change(&mut dispatch).await;
        lock(&self.services).push(dispatch);
        changed
    }

    /// The scripted Dispatch at `origin` that holds `identity`'s account.
    fn scripted_dispatch(
        &self,
        origin: &str,
        identity: &TestIdentity,
    ) -> Result<Arc<ScriptedDispatch>, HarnessError> {
        lock(&self.scripted)
            .iter()
            .find(|(at, dispatch)| at == origin && dispatch.identity() == identity.public())
            .map(|(_, dispatch)| dispatch.clone())
            .ok_or_else(|| {
                HarnessError::Setup(format!("no scripted account of the identity at {origin}"))
            })
    }

    /// The operator of the service at `origin` changes its key (Dispatch spec 12.5): returns
    /// the new one. For the service alone: the scripted Dispatch changes an account's key
    /// with the account.
    #[cfg(test)]
    pub(crate) async fn change_service_key(&self, origin: &str) -> Result<[u8; 32], HarnessError> {
        let key = self
            .change_service(origin, RealDispatch::change_service_key)
            .await?;
        self.checker.dispatch_key(key);
        Ok(key)
    }

    #[cfg(test)]
    pub(crate) async fn snapshot_account(
        &self,
        origin: &str,
        identity: &TestIdentity,
    ) -> Result<AccountSnapshot, HarnessError> {
        match self.backend {
            Backend::Service => self
                .change_service(origin, RealDispatch::snapshot_database)
                .await
                .map(|db| AccountSnapshot::Database(Box::new(db))),
            Backend::Scripted => self
                .scripted_dispatch(origin, identity)?
                .mark()
                .map(|(_, seq, _)| AccountSnapshot::Scripted(seq))
                .ok_or_else(|| HarnessError::Setup("no mark for the account snapshot".into())),
        }
    }

    #[cfg(test)]
    pub(crate) async fn restore_account(
        &self,
        origin: &str,
        identity: &TestIdentity,
        snapshot: AccountSnapshot,
    ) -> Result<(), HarnessError> {
        match snapshot {
            AccountSnapshot::Database(db) => {
                self.change_service(origin, async |dispatch| {
                    dispatch.restore_database(*db).await
                })
                .await
            }
            AccountSnapshot::Scripted(seq) => {
                self.scripted_dispatch(origin, identity)?.restore_to(seq);
                Ok(())
            }
        }
    }

    /// A restore of `identity`'s account at `origin` to a state one write behind its mark
    /// (Dispatch wire 7.3, Table 3, "A restore of the state"): Table 1 judges the account
    /// failing, `behind`. The scripted Dispatch takes its state back one `seq`; the service,
    /// stopped, finds its mark moved one `seq` past its state, and starts again.
    ///
    /// # Errors
    ///
    /// When the account has no mark that records a head, or the service can't be started
    /// again.
    pub async fn restore_behind_mark(
        &self,
        origin: &str,
        identity: &TestIdentity,
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| {
                    dispatch.restore_behind_mark(&id).await
                })
                .await
            }
            Backend::Scripted => {
                let dispatch = self.scripted_dispatch(origin, identity)?;
                let (_, seq, _) = dispatch
                    .mark()
                    .filter(|(_, seq, _)| *seq > 0)
                    .ok_or_else(|| HarnessError::Setup("no mark that records a head".into()))?;
                dispatch.restore_to(seq - 1);
                Ok(())
            }
        }
    }

    /// `identity`'s mark at `origin` records another chain hash at the state's pair (Dispatch
    /// wire 7.3, Table 1): the account fails stop, `fork`. The service is stopped for it
    /// and started again.
    ///
    /// # Errors
    ///
    /// When the account has no mark, or the service can't be started again.
    pub async fn fork_mark(
        &self,
        origin: &str,
        identity: &TestIdentity,
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| dispatch.fork_mark(&id).await)
                    .await
            }
            Backend::Scripted => {
                self.scripted_dispatch(origin, identity)?.fork_mark();
                Ok(())
            }
        }
    }

    /// `identity`'s mark at `origin` is lost from a mark store that reads (Dispatch wire 7.3,
    /// Table 1): the account fails stop, `mark_lost`. The service is stopped for it and
    /// started again.
    ///
    /// # Errors
    ///
    /// When the mark can't be deleted, or the service can't be started again.
    pub async fn lose_mark(
        &self,
        origin: &str,
        identity: &TestIdentity,
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| dispatch.lose_mark(&id).await)
                    .await
            }
            Backend::Scripted => {
                self.scripted_dispatch(origin, identity)?.lose_mark();
                Ok(())
            }
        }
    }

    /// `identity`'s account at `origin` is lost, its mark staying, as after a restore to
    /// before the enrollment or a lost database (Dispatch wire 7.3, Table 1, row "None"):
    /// every call gets the notice, `behind` at the mark's generation, but the enrollment,
    /// which takes the mark over, and the erasure. The service is stopped for it and
    /// started again.
    ///
    /// # Errors
    ///
    /// When there is no such account, or the service can't be started again.
    pub async fn lose_account(
        &self,
        origin: &str,
        identity: &TestIdentity,
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| dispatch.lose_account(&id).await)
                    .await
            }
            Backend::Scripted => {
                self.scripted_dispatch(origin, identity)?.lose_account();
                Ok(())
            }
        }
    }

    /// Temporarily withhold an enrolled account or reattach it on the same generation.
    /// The independent mark stays in place. The client sees a signed temporary `behind`
    /// notice while the account is missing (Dispatch wire 7.3).
    /// Use a dedicated test origin. The real service uses a disposable copy of that
    /// origin's database until the original database is reattached.
    ///
    /// # Errors
    ///
    /// When the account is absent at the start or the test service cannot be restarted.
    pub async fn set_account_missing(
        &self,
        origin: &str,
        identity: &TestIdentity,
        missing: bool,
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| {
                    dispatch.set_account_missing(&id, missing).await
                })
                .await
            }
            Backend::Scripted => self
                .scripted_dispatch(origin, identity)?
                .set_account_missing(missing)
                .map_err(|error| HarnessError::Setup(error.to_string())),
        }
    }

    /// The Dispatch at `origin` loses `identity`'s record at `key`, as a faulty Dispatch would:
    /// its reads answer `404` and its listings leave the key out (Dispatch spec 10.3.1
    /// "Absence"). The service is stopped for the change and started again.
    ///
    /// # Errors
    ///
    /// When there is no such record, or the service can't be started again.
    pub async fn drop_record(
        &self,
        origin: &str,
        identity: &TestIdentity,
        key: &[u8; 32],
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| {
                    dispatch.drop_record(&id, key).await
                })
                .await
            }
            Backend::Scripted => self
                .scripted_dispatch(origin, identity)?
                .drop_record(key)
                .map_err(|error| HarnessError::Setup(error.to_string())),
        }
    }

    /// The operator of `origin` retires `generation` for `identity` (Dispatch spec 6.5): the
    /// notice says `permanent: true` from then on. The service is stopped for the
    /// operator's step, which refuses unless the account fails stop or is lost, and
    /// started again.
    ///
    /// # Errors
    ///
    /// When the service's step refuses or fails, or the service can't be started again.
    pub async fn retire(
        &self,
        origin: &str,
        identity: &TestIdentity,
        generation: u64,
    ) -> Result<(), HarnessError> {
        match self.backend {
            Backend::Service => {
                let id = identity.key().id();
                self.change_service(origin, async |dispatch| {
                    dispatch.retire(&id, generation).await
                })
                .await
            }
            Backend::Scripted => {
                self.scripted_dispatch(origin, identity)?.retire(generation);
                Ok(())
            }
        }
    }

    /// Retain one authenticated erasure at a controlled outcome boundary in either backend.
    ///
    /// # Errors
    ///
    /// When the identity or service is not present in this world.
    pub async fn fail_next_erasure(
        &self,
        origin: &str,
        identity: &TestIdentity,
        outcome: pubky_dispatch_client::testing::ErasureOutcome,
    ) -> Result<(), HarnessError> {
        use pubky_dispatch::service::ErasureOutcome as Real;
        use pubky_dispatch_client::testing::ErasureOutcome as Scripted;
        match self.backend {
            Backend::Scripted => {
                self.scripted_dispatch(origin, identity)?
                    .fail_next_erasure(outcome);
                Ok(())
            }
            Backend::Service => {
                self.change_service(origin, async |dispatch| {
                    dispatch.fail_next_erasure(match outcome {
                        Scripted::Unresolved => Real::Unresolved,
                        Scripted::UnresolvedAbsent => Real::UnresolvedAbsent,
                        Scripted::Committed => Real::Committed,
                        Scripted::Rejected => Real::Rejected,
                    });
                    Ok(())
                })
                .await
            }
        }
    }

    /// The transport every party of this world sends through: to the Dispatch of the
    /// request's origin, recorded.
    pub fn transport(&self) -> Arc<dyn Transport> {
        self.recorder.clone()
    }

    /// The clock every party and every Dispatch of this world reads.
    pub fn clock(&self) -> &Arc<TestClock> {
        &self.clock
    }

    /// The time now, in Unix milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Let `ms` milliseconds pass for everyone.
    pub fn advance_ms(&self, ms: u64) {
        self.clock.advance_ms(ms);
        for dispatch in lock(&self.services).iter() {
            dispatch.sample_time();
        }
        // A read the scripted Dispatch holds looks at the clock when told to.
        for (_, dispatch) in lock(&self.scripted).iter() {
            dispatch.release_held_reads();
        }
    }

    /// The environment of `identity`'s signer on `store`: this world's transport and clock,
    /// the identity's own Homeserver, and the [`crate::parties::Notes`] protocol beside the
    /// two [`crate::parties::Sample`] ones.
    ///
    /// # Errors
    ///
    /// When the protocols don't register.
    pub fn signer_env(
        &self,
        identity: &TestIdentity,
        store: Arc<dyn StateStore>,
    ) -> Result<SignerEnv, HarnessError> {
        let protocols = Protocols::new(vec![
            Arc::new(crate::parties::Notes),
            Arc::new(crate::parties::Sample(crate::parties::TASKS)),
            Arc::new(crate::parties::Sample(crate::parties::CHAT)),
        ])
        .map_err(|error| HarnessError::Setup(error.to_string()))?;
        Ok(SignerEnv {
            store: StoreHandle::inline(store),
            clock: self.clock.clone() as Arc<dyn Clock>,
            transport: self.transport(),
            homeserver: Arc::new(OwnFiles {
                identity: identity.public(),
                files: self.files.clone(),
                faults: self.homeserver_faults.clone(),
            }),
            protocols,
        })
    }

    /// The next write of the file at `path` by `identity`'s signer to its own Homeserver
    /// fails, once: nothing is written, and the signer sees a connection failure. The
    /// Homeserver is no Dispatch, so this is the same in both runs.
    pub fn fail_homeserver_write(&self, identity: &TestIdentity, path: &str) {
        lock(&self.homeserver_faults).push(HomeserverFault {
            identity: identity.public(),
            deletion: false,
            path: path.to_owned(),
        });
    }

    /// The next deletion of the file at `path` by `identity`'s signer at its own Homeserver
    /// fails, once: the file stays.
    pub fn fail_homeserver_deletion(&self, identity: &TestIdentity, path: &str) {
        lock(&self.homeserver_faults).push(HomeserverFault {
            identity: identity.public(),
            deletion: true,
            path: path.to_owned(),
        });
    }

    /// The Homeserver faults asked for that no write or deletion has met yet.
    pub fn homeserver_faults_left(&self) -> usize {
        lock(&self.homeserver_faults).len()
    }

    /// A keyring holding `identity`'s key, as after the host stored it in its vault.
    ///
    /// # Errors
    ///
    /// When the keyring doesn't open.
    pub fn keyring(&self, identity: &TestIdentity) -> Result<IdentityKeyring, HarnessError> {
        IdentityKeyring::open(self.identity_vault(identity))
            .map_err(|error| HarnessError::Setup(error.to_string()))
    }

    /// A populated identity vault that a restarted signer can reopen.
    pub(crate) fn identity_vault(&self, identity: &TestIdentity) -> Arc<dyn SecretVault> {
        Arc::new(MemoryVault(Mutex::new(Some(identity.key().secret_bytes()))))
    }

    /// An empty vault, as on an install that doesn't hold the identity's key yet: a signer
    /// taking the identity over puts the secret there once its take-over has won.
    pub fn empty_vault(&self) -> Arc<dyn SecretVault> {
        Arc::new(MemoryVault(Mutex::new(None)))
    }

    /// An empty vault of a one-time key, as on an install about to ask for a hand-over.
    pub fn empty_handover_vault(&self) -> Arc<dyn HandoverKeyVault> {
        Arc::new(MemoryHandoverVault(Mutex::new(None)))
    }

    /// The environment of an app on `store`: this world's transport, clock and Homeservers,
    /// which it reads, and writes its record to when it publishes one.
    pub fn app_env(&self, store: Arc<dyn StateStore>) -> AppEnv {
        AppEnv {
            store: StoreHandle::inline(store),
            transport: self.transport(),
            clock: self.clock.clone() as Arc<dyn Clock>,
            homeserver: self.files.clone() as Arc<dyn HomeserverReader>,
            homeserver_writer: Some(self.files.clone() as Arc<dyn HomeserverWriter>),
        }
    }

    /// The Homeservers of this world: every identity's public files.
    pub fn files(&self) -> &Arc<TestHomeserver> {
        &self.files
    }

    /// Note an outcome in the trace: what a party returned or raised at this point.
    pub fn outcome(&self, name: &str, value: &Value) {
        self.recorder.outcome(name, value);
    }

    /// Keep each answer in the trace as `distort` changes it, as if the Dispatch had answered
    /// so; the caller gets the answer unchanged. For the harness's own tests, which check
    /// that a Dispatch answering differently is noticed where the client itself accepts it.
    pub fn distort(&self, distort: impl Fn(&Request, &mut Response) + Send + Sync + 'static) {
        self.recorder.distort(distort);
    }

    /// Lose the answer to the next `method` request whose path contains `path`: the Dispatch
    /// takes the request and answers, and the caller sees a timeout.
    pub fn lose_answer(&self, method: &str, path: &str) {
        self.recorder.fail_next(Fault::LoseAnswer {
            method: method.to_owned(),
            path: path.to_owned(),
        });
    }

    /// Make the Dispatch unreachable for the next `method` request whose path contains
    /// `path`: nothing is applied, and the caller fails to connect.
    pub fn unreachable(&self, method: &str, path: &str) {
        self.unreachable_after(method, path, 0);
    }

    /// As [`World::unreachable`], once `after` matching requests went through.
    pub fn unreachable_after(&self, method: &str, path: &str, after: usize) {
        self.recorder.fail_next(Fault::Unreachable {
            method: method.to_owned(),
            path: path.to_owned(),
            after,
        });
    }

    /// Answer the next `method` request whose path contains `path` in the Dispatch's place,
    /// with `status` and `code` and no signature, as an intermediary can: the request
    /// doesn't reach the Dispatch, and the caller can't take the answer for the Dispatch's word.
    pub fn refuse(&self, method: &str, path: &str, status: u16, code: &str) {
        self.recorder.fail_next(Fault::Refuse {
            method: method.to_owned(),
            path: path.to_owned(),
            status,
            code: code.to_owned(),
        });
    }

    /// Hold back every request of `method` whose path contains `path` until
    /// [`World::let_go`]: it waits on its way while other calls go on. For a flow in which
    /// one party's step must not overtake another's answer, at either Dispatch.
    pub fn hold_back(&self, method: &str, path: &str) {
        self.recorder.hold_back(method, path);
    }

    /// As [`World::hold_back`], from the next request of `first`'s method and path text on:
    /// those of the held kind sent before it go through.
    pub fn hold_back_after(&self, first: (&str, &str), method: &str, path: &str) {
        self.recorder.hold_back_after(first, method, path);
    }

    /// As [`World::hold_back`], for the next such request only: those after it go through
    /// while it waits. For two parties' requests of one kind that race, where the flow
    /// decides which arrives first.
    pub fn hold_back_next(&self, method: &str, path: &str) {
        self.recorder.hold_back_next(method, path);
    }

    /// How many requests are held back now.
    pub fn held_back_now(&self) -> usize {
        self.recorder.held_back_now()
    }

    /// Let the requests [`World::hold_back`] holds go.
    pub fn let_go(&self) {
        self.recorder.let_go();
    }

    /// Send the `nth` enrollment of the run again (from 0), byte for byte, as a retry that
    /// was still on its way: to see what the Dispatch answers it now.
    ///
    /// # Errors
    ///
    /// When the run sent no such enrollment, or it doesn't reach a Dispatch.
    pub async fn enroll_again(&self, nth: usize) -> Result<Response, HarnessError> {
        let request = self
            .recorder
            .enrollment(nth)
            .ok_or_else(|| HarnessError::Setup(format!("the run sent no enrollment {nth}")))?;
        self.transport()
            .send(request)
            .await
            .map_err(|error| HarnessError::Setup(error.to_string()))
    }

    /// What the run's last request labelled `label` was answered, as the trace keeps it: the
    /// facts `status`, `body.code` and `answer signed with`, each empty when the line has
    /// none. For a flow that holds a step to what it must be at either Dispatch.
    pub fn last_answer(&self, label: &str) -> Option<[String; 3]> {
        let trace = self.recorder.trace();
        let line = trace.lines.iter().rev().find(|line| line.label == label)?;
        let fact = |name: &str| line.facts.get(name).cloned().unwrap_or_default();
        Some([
            fact("status"),
            fact("body.code"),
            fact("answer signed with"),
        ])
    }

    /// One fact of the run's last request labelled `label`, as the trace keeps it.
    pub fn last_fact(&self, label: &str, fact: &str) -> Option<String> {
        let trace = self.recorder.trace();
        let line = trace.lines.iter().rev().find(|line| line.label == label)?;
        line.facts.get(fact).cloned()
    }

    /// How many requests the run has sent so far.
    pub fn requests_sent(&self) -> usize {
        let trace = self.recorder.trace();
        trace
            .lines
            .iter()
            .filter(|line| !line.label.starts_with("outcome "))
            .count()
    }

    /// How many different enrollments the run has sent so far: one sent again counts once.
    pub fn enrollments_sent(&self) -> usize {
        self.recorder.enrollments_sent()
    }

    /// The faults asked for that no request has met yet.
    pub fn faults_left(&self) -> usize {
        self.recorder.faults_left()
    }

    /// How many feed reads a Dispatch holds now, waiting for a change (Dispatch wire 7.4.4
    /// `wait`): at the service, the accounts with one.
    pub fn held_reads(&self) -> usize {
        let service: usize = lock(&self.services)
            .iter()
            .map(RealDispatch::held_reads)
            .sum();
        let scripted: usize = lock(&self.scripted)
            .iter()
            .map(|(_, dispatch)| dispatch.held_reads())
            .sum();
        service.saturating_add(scripted)
    }

    /// A request no key signs, as any reader of the network sends it: `method path` at
    /// `origin`, with no body.
    ///
    /// # Errors
    ///
    /// When the request doesn't reach a Dispatch.
    pub async fn request(
        &self,
        method: &str,
        origin: &str,
        path: &str,
    ) -> Result<Response, TransportError> {
        self.transport()
            .send(Request {
                method: method.to_owned(),
                origin: origin.to_owned(),
                path_and_query: path.to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
                timeout: pubky_dispatch_client::transport::TimeoutClass::Bulk,
            })
            .await
    }

    /// What this run showed so far.
    pub fn trace(&self) -> Trace {
        self.recorder.trace()
    }

    /// End the world: drop the services' test databases.
    ///
    /// # Errors
    ///
    /// When a database can't be dropped.
    pub async fn close(self) -> Result<(), HarnessError> {
        let services = std::mem::take(&mut *lock(&self.services));
        // The routes hold the services' transports.
        drop(self.recorder);
        drop(self.router);
        for dispatch in services {
            dispatch.close().await?;
        }
        Ok(())
    }
}

/// The scripted Dispatches of one origin, one per account: a request goes to the Dispatch of the
/// account its path names, and an enrollment to the Dispatch of the identity it is signed for.
struct Accounts {
    accounts: Vec<(String, Arc<dyn Transport>)>,
}

impl Accounts {
    async fn carry(
        &self,
        request: Request,
        first: Option<&FirstSend>,
    ) -> Result<Response, TransportError> {
        let named = match request.path_and_query.strip_prefix("/v1/") {
            Some("enroll") => request.header(header::IDENTITY),
            Some(rest) => rest.split(['/', '?']).next(),
            None => None,
        };
        let account = self
            .accounts
            .iter()
            .find(|(id, _)| Some(id.as_str()) == named)
            .map(|(_, transport)| transport.clone());
        match account {
            Some(transport) => match first {
                Some(first) => transport.send_before(request, first).await,
                None => transport.send(request).await,
            },
            None => Err(TransportError::Connect("no scripted account".into())),
        }
    }
}

impl Transport for Accounts {
    fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        Box::pin(self.carry(request, None))
    }

    fn send_before<'a>(
        &'a self,
        request: Request,
        first: &'a FirstSend,
    ) -> BoxFuture<'a, Result<Response, TransportError>> {
        Box::pin(self.carry(request, Some(first)))
    }
}

/// One identity's own Homeserver, as its signer reads and writes it: its files among the
/// world's.
struct OwnFiles {
    identity: [u8; 32],
    files: Arc<TestHomeserver>,
    faults: Arc<Mutex<Vec<HomeserverFault>>>,
}

impl OwnFiles {
    /// Whether a write or a deletion at `path` meets a fault, which is then used up.
    fn fails(&self, deletion: bool, path: &str) -> bool {
        let mut faults = lock(&self.faults);
        let met = faults.iter().position(|fault| {
            fault.identity == self.identity && fault.deletion == deletion && fault.path == path
        });
        met.map(|at| faults.remove(at)).is_some()
    }
}

impl Homeserver for OwnFiles {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        self.files.get(self.identity, path.to_owned(), None)
    }

    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        if self.fails(false, path) {
            return Box::pin(async { Err(TransportError::Connect("the Homeserver".into())) });
        }
        self.files.put(self.identity, path, bytes);
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        if self.fails(true, path) {
            return Box::pin(async { Err(TransportError::Connect("the Homeserver".into())) });
        }
        self.files.remove(self.identity, path);
        Box::pin(async { Ok(()) })
    }
}

/// A vault in memory.
struct MemoryVault(Mutex<Option<[u8; 32]>>);

impl SecretVault for MemoryVault {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        Ok(lock(&self.0).map(IdentitySecret::from_bytes))
    }

    fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        let mut held = lock(&self.0);
        if held.is_some() {
            return Ok(AddOutcome::Occupied);
        }
        *held = Some(*secret.as_bytes());
        Ok(AddOutcome::Stored)
    }

    fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError> {
        let mut held = lock(&self.0);
        if held.as_ref() == Some(expected.as_bytes()) {
            *held = None;
        }
        Ok(())
    }
}

/// A vault of a one-time hand-over key in memory.
struct MemoryHandoverVault(Mutex<Option<HandoverKey>>);

impl HandoverKeyVault for MemoryHandoverVault {
    fn load(&self) -> Result<Option<HandoverKey>, VaultError> {
        Ok(lock(&self.0).clone())
    }

    fn replace(&self, key: &HandoverKey) -> Result<(), VaultError> {
        *lock(&self.0) = Some(key.clone());
        Ok(())
    }

    fn delete(&self, expected: &HandoverKey) -> Result<(), VaultError> {
        let mut held = lock(&self.0);
        if held.as_ref().map(HandoverKey::secret) == Some(expected.secret()) {
            *held = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_client::store::MemoryStore;
    use pubky_dispatch_signer::Signer;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Waker};

    const ORIGIN: &str = crate::flows::ORIGIN;

    /// Starts the first enrollment, polls it once, and then gives up on it: drops it, or
    /// keeps it without polling it again. Its caller sees the request fail. While
    /// `refuse_later` is set, every later enrollment fails without being sent, so only the
    /// given-up one can enroll.
    struct GiveUp {
        inner: Arc<dyn Transport>,
        park: bool,
        given_up: AtomicBool,
        refuse_later: AtomicBool,
        parked: Mutex<Vec<BoxFuture<'static, Result<Response, TransportError>>>>,
    }

    impl Transport for GiveUp {
        fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
            self.inner.sleep(ms)
        }

        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            if !request.path_and_query.starts_with("/v1/enroll") {
                return self.inner.send(request);
            }
            if self.given_up.swap(true, Ordering::SeqCst) {
                if !self.refuse_later.load(Ordering::SeqCst) {
                    return self.inner.send(request);
                }
                return Box::pin(async { Err(TransportError::Connect("not sent".into())) });
            }
            let inner = self.inner.clone();
            let mut started: BoxFuture<'static, _> =
                Box::pin(async move { inner.send(request).await });
            let _ = started
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            if self.park {
                lock(&self.parked).push(started);
            }
            Box::pin(async { Err(TransportError::Other("the caller gave up".into())) })
        }

        fn send_before<'a>(
            &'a self,
            request: Request,
            first: &'a FirstSend,
        ) -> BoxFuture<'a, Result<Response, TransportError>> {
            self.inner.send_before(request, first)
        }
    }

    /// An enrollment its caller gave up on, run as a deployed service runs it: a parked one
    /// runs to its end on its own task, and a dropped one ends where it stands. Either way
    /// the identity's lock is free afterwards, and the next requests go through.
    async fn given_up_enrollment(park: bool) -> Result<(), Box<dyn std::error::Error>> {
        let Some(world) = World::start(Backend::Service)? else {
            return Ok(());
        };
        let alice = world.identity("alice")?;
        let bob = world.identity("bob")?;
        world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
        let give_up = Arc::new(GiveUp {
            inner: world.transport(),
            park,
            given_up: AtomicBool::new(false),
            refuse_later: AtomicBool::new(true),
            parked: Mutex::new(Vec::new()),
        });
        let mut env = world.signer_env(&alice, Arc::new(MemoryStore::new()))?;
        env.transport = give_up.clone();
        let mut signer = Box::pin(Signer::create(env, world.keyring(&alice)?, ORIGIN)).await?;
        assert!(Box::pin(signer.resume()).await.is_err());
        assert!(give_up.given_up.load(Ordering::SeqCst));

        let store = world.service_store(ORIGIN).ok_or("no service store")?;
        let id = alice.key().id();
        if !park {
            // Long enough for a request that went on without its caller to have enrolled.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        let mut enrolled = false;
        for _ in 0..100 {
            let mut identity =
                tokio::time::timeout(std::time::Duration::from_secs(5), store.lock_identity(&id))
                    .await??;
            enrolled = identity.has_account().await?;
            drop(identity);
            // A dropped request ended where it stood: there is nothing more to wait for.
            if enrolled || !park {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            enrolled, park,
            "a parked request finishes; a dropped one doesn't"
        );

        // The next requests go through, for this identity and another.
        give_up.refuse_later.store(false, Ordering::SeqCst);
        Box::pin(signer.resume()).await?;
        let env = world.signer_env(&bob, Arc::new(MemoryStore::new()))?;
        let mut other = Box::pin(Signer::create(env, world.keyring(&bob)?, ORIGIN)).await?;
        Box::pin(other.resume()).await?;
        drop((signer, other, give_up));
        world.close().await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_service_request_dropped_by_its_caller_ends_where_it_stands()
    -> Result<(), Box<dyn std::error::Error>> {
        Box::pin(given_up_enrollment(false)).await
    }

    #[tokio::test]
    async fn test_service_request_parked_by_its_caller_still_finishes()
    -> Result<(), Box<dyn std::error::Error>> {
        Box::pin(given_up_enrollment(true)).await
    }

    #[tokio::test]
    async fn test_homeserver_fault_fails_one_write_or_deletion_of_its_path() {
        let files = Arc::new(TestHomeserver::new());
        let faults = Arc::new(Mutex::new(vec![
            HomeserverFault {
                identity: [1; 32],
                deletion: false,
                path: "/pub/a".into(),
            },
            HomeserverFault {
                identity: [1; 32],
                deletion: true,
                path: "/pub/a".into(),
            },
        ]));
        let own = OwnFiles {
            identity: [1; 32],
            files: files.clone(),
            faults: faults.clone(),
        };
        // Another identity's Homeserver isn't touched, nor another path, nor a read.
        let others = OwnFiles {
            identity: [2; 32],
            files: files.clone(),
            faults: faults.clone(),
        };
        assert!(others.put("/pub/a", b"theirs".to_vec()).await.is_ok());
        assert!(others.delete("/pub/a").await.is_ok());
        assert!(own.put("/pub/b", b"b".to_vec()).await.is_ok());
        assert_eq!(own.get("/pub/a").await.ok(), Some(None));
        // The write fails once, and writes nothing.
        assert!(own.put("/pub/a", b"first".to_vec()).await.is_err());
        assert_eq!(files.file([1; 32], "/pub/a"), None);
        assert!(own.put("/pub/a", b"second".to_vec()).await.is_ok());
        assert_eq!(files.file([1; 32], "/pub/a"), Some(b"second".to_vec()));
        // The deletion fails once, and the file stays.
        assert!(own.delete("/pub/a").await.is_err());
        assert!(files.file([1; 32], "/pub/a").is_some());
        assert!(own.delete("/pub/a").await.is_ok());
        assert_eq!(files.file([1; 32], "/pub/a"), None);
        assert!(lock(&faults).is_empty());
    }
}
