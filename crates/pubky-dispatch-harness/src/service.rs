//! The service, in process, behind the client's [`Transport`].
//!
//! [`ServiceTransport`] hands each request to the service's own router
//! ([`pubky_dispatch::http::router`]), so a request takes the path a network request takes:
//! routing, the body caps, the refusals before the handler, and the handler's processing
//! order (Dispatch wire 7.1 to 7.4). No socket is opened.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request as HttpRequest, header};
use futures_util::future::{BoxFuture as DrainFuture, FutureExt, Shared, join_all};
use pubky_dispatch::changes::{ChangeHub, ChangeListener};
use pubky_dispatch::http::source::ProxyConfig;
use pubky_dispatch::keys::FileKeyStore;
use pubky_dispatch::limits::Limits;
use pubky_dispatch::marks::{AccountMark, Advance, MarkRead, MarkStore, MarkTarget};
use pubky_dispatch::retire::{self, RetireOptions};
use pubky_dispatch::service::{RequestPause, Service};
use pubky_dispatch::store::Store;
use pubky_dispatch::store::testing::{
    REQUIRE_DB_ENV, TEST_DATABASE_URL_ENV, TestDatabase, test_database, while_busy,
};
use pubky_dispatch::time::{Clock as ServiceClock, TimeSample, TrustedTime, TrustedTimeConfig};
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::clock::{Clock, TestClock};
use pubky_dispatch_client::transport::{
    BoxFuture, FirstSend, Header, Request, Response, Transport,
};
use pubky_dispatch_core::chain::ChainTip;
use tower::ServiceExt;

use crate::HarnessError;

/// The largest answer the adapter reads: above every page and directory the service builds.
const MAX_ANSWER_BYTES: usize = 256 * 1024 * 1024;

/// The address requests seem to come from: the service's source-based limits count them as
/// one network source (Dispatch wire 9.4).
const PEER: ([u8; 4], u16) = ([127, 0, 0, 1], 4000);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The service's clock, read from the test clock the client and the signer use, so one clock
/// moves every party.
struct SharedClock {
    clock: Arc<TestClock>,
    start_ms: u64,
}

impl ServiceClock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn monotonic_ms(&self) -> u64 {
        self.clock.now_ms().saturating_sub(self.start_ms)
    }
}

/// Whether a test database is configured: `false` when the service's half of a test is to be
/// skipped, as the service's own tests are (see [`pubky_dispatch::store::testing`]).
///
/// # Errors
///
/// When a test database is required and not configured.
pub fn database_configured() -> Result<bool, HarnessError> {
    if std::env::var(TEST_DATABASE_URL_ENV).is_ok_and(|url| !url.is_empty()) {
        return Ok(true);
    }
    if std::env::var_os(REQUIRE_DB_ENV).is_some() {
        return Err(HarnessError::Setup(format!(
            "{REQUIRE_DB_ENV} is set, but {TEST_DATABASE_URL_ENV} is not"
        )));
    }
    Ok(false)
}

/// A deterministic pause in a service transport's lifecycle.
#[derive(Clone, Debug, Default)]
pub struct AdmissionPause {
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl AdmissionPause {
    async fn wait(&self) {
        self.reached.notify_one();
        self.release.notified().await;
    }

    /// Wait until the next request has taken its router.
    pub async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Let the paused request start its task.
    pub fn release(&self) {
        self.release.notify_one();
    }
}

#[derive(Default)]
struct Lifecycle {
    router: Option<axum::Router>,
    service: Option<Arc<Service>>,
    running: Vec<RunningRequest>,
    drain: Option<Shared<DrainFuture<'static, Option<Arc<Service>>>>>,
}

struct RunningRequest {
    abort: tokio::task::AbortHandle,
    done: tokio::sync::oneshot::Receiver<()>,
}

struct RequestCompletion(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for RequestCompletion {
    fn drop(&mut self) {
        if let Some(done) = self.0.take() {
            let _ = done.send(());
        }
    }
}

/// A [`Transport`] to a service in this process; while the service is stopped, every
/// request to it fails to connect.
pub struct ServiceTransport {
    origin: String,
    accepting: AtomicBool,
    lifecycle: tokio::sync::Mutex<Lifecycle>,
    admission_pause: Mutex<Option<AdmissionPause>>,
    request_pause: Mutex<Option<AdmissionPause>>,
    stopped_pause: Mutex<Option<AdmissionPause>>,
    cleanup_pause: Mutex<Option<AdmissionPause>>,
    listener_pause: Mutex<Option<AdmissionPause>>,
    stop_pending: tokio::sync::watch::Sender<bool>,
    draining: tokio::sync::watch::Sender<bool>,
    drained: tokio::sync::watch::Sender<bool>,
    closed: tokio::sync::watch::Sender<bool>,
}

/// A request the service runs on its own task, ended where it stands when its caller drops
/// it, as a deployed service drops the work of a client that hangs up.
struct Running(tokio::task::JoinHandle<Result<Response, TransportError>>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl std::fmt::Debug for ServiceTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServiceTransport({})", self.origin)
    }
}

impl ServiceTransport {
    /// A transport to `service`, which serves `origin`.
    pub fn new(origin: &str, service: Service) -> Self {
        let service = Arc::new(service);
        Self {
            origin: origin.to_owned(),
            accepting: AtomicBool::new(true),
            lifecycle: tokio::sync::Mutex::new(Lifecycle {
                router: Some(Self::router_of(service.clone())),
                service: Some(service),
                running: Vec::new(),
                drain: None,
            }),
            admission_pause: Mutex::default(),
            request_pause: Mutex::default(),
            stopped_pause: Mutex::default(),
            cleanup_pause: Mutex::default(),
            listener_pause: Mutex::default(),
            stop_pending: tokio::sync::watch::channel(false).0,
            draining: tokio::sync::watch::channel(false).0,
            drained: tokio::sync::watch::channel(false).0,
            closed: tokio::sync::watch::channel(false).0,
        }
    }

    fn router_of(service: Arc<Service>) -> axum::Router {
        pubky_dispatch::http::router(service, ProxyConfig::default())
            .layer(MockConnectInfo(SocketAddr::from(PEER)))
    }

    /// Pause the next request after it takes its router and before its task starts.
    pub fn pause_next_admission(&self) -> AdmissionPause {
        let pause = AdmissionPause::default();
        *lock(&self.admission_pause) = Some(pause.clone());
        pause
    }

    /// Pause the next request task before it enters the service router.
    pub fn pause_next_request(&self) -> AdmissionPause {
        let pause = AdmissionPause::default();
        *lock(&self.request_pause) = Some(pause.clone());
        pause
    }

    /// Pause the next restart after it takes ownership of its databases.
    pub fn pause_next_stopped(&self) -> AdmissionPause {
        let pause = AdmissionPause::default();
        *lock(&self.stopped_pause) = Some(pause.clone());
        pause
    }

    /// Pause the next cleanup after its drain and before its listener or resources are dropped.
    pub fn pause_next_cleanup(&self) -> AdmissionPause {
        let pause = AdmissionPause::default();
        *lock(&self.cleanup_pause) = Some(pause.clone());
        pause
    }

    /// Pause the next listener shutdown after abort and before awaiting its task.
    pub fn pause_next_listener(&self) -> AdmissionPause {
        let pause = AdmissionPause::default();
        *lock(&self.listener_pause) = Some(pause.clone());
        pause
    }

    /// Pause the next erasure after its attempt is recorded and before its deletion.
    pub async fn pause_next_erase_attempt(&self) -> Result<RequestPause, HarnessError> {
        let lifecycle = self.lifecycle.lock().await;
        let service = lifecycle
            .service
            .as_ref()
            .ok_or_else(|| setup("the service is stopped"))?;
        Ok(service.pause_next_erase_attempt())
    }

    /// A weak reference to the current service, for checking its release after stopping.
    pub async fn service_weak(&self) -> Option<std::sync::Weak<Service>> {
        self.lifecycle
            .lock()
            .await
            .service
            .as_ref()
            .map(Arc::downgrade)
    }

    /// The old service's admitted work once its request drain has completed.
    pub async fn admitted_work(&self) -> Option<usize> {
        let drain = self.lifecycle.lock().await.drain.clone();
        let service = drain?.now_or_never()?;
        service.map(|service| service.admitted_work())
    }

    async fn wait(signal: &tokio::sync::watch::Sender<bool>) {
        let mut signaled = signal.subscribe();
        while !*signaled.borrow_and_update() {
            let _ = signaled.changed().await;
        }
    }

    /// Wait until a stop is about to acquire the lifecycle lock.
    pub async fn stop_pending(&self) {
        Self::wait(&self.stop_pending).await;
    }

    /// Wait until stopping has ended every request task and starts waiting for detached work.
    pub async fn draining(&self) {
        Self::wait(&self.draining).await;
    }

    /// Wait until the old generation's detached work has ended too.
    pub async fn drained(&self) {
        Self::wait(&self.drained).await;
    }

    /// Whether the old generation's detached work has ended.
    pub fn has_drained(&self) -> bool {
        *self.drained.borrow()
    }

    /// Wait until a closed or dropped dispatch has dropped its databases and key directory.
    pub async fn closed(&self) {
        Self::wait(&self.closed).await;
    }

    /// The service stops: its requests end where they stand, detached work ends, and then the
    /// transport drops it, with its key store and mark store, as a process that ends.
    async fn stop(&self) {
        if self.accepting.swap(false, Ordering::AcqRel) {
            self.drained.send_replace(false);
        }
        self.stop_pending.send_replace(true);
        let mut lifecycle = self.lifecycle.lock().await;
        let drain = match &lifecycle.drain {
            Some(drain) => drain.clone(),
            None => {
                lifecycle.router = None;
                self.draining.send_replace(false);
                let service = lifecycle.service.take();
                let running = std::mem::take(&mut lifecycle.running);
                for request in &running {
                    request.abort.abort();
                }
                let completions = join_all(running.into_iter().map(|request| request.done));
                let draining = self.draining.clone();
                let drain = async move {
                    let _ = completions.await;
                    draining.send_replace(true);
                    service
                }
                .boxed()
                .shared();
                lifecycle.drain = Some(drain.clone());
                drain
            }
        };
        drop(lifecycle);
        let service = drain.await;
        if let Some(service) = service {
            while service.admitted_work() != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
        let mut lifecycle = self.lifecycle.lock().await;
        lifecycle.drain = None;
        drop(lifecycle);
        self.drained.send_replace(true);
    }

    /// `service` serves from now on, in place of the one stopped.
    async fn serve(&self, service: Service) {
        self.stop().await;
        let service = Arc::new(service);
        let mut lifecycle = self.lifecycle.lock().await;
        lifecycle.router = Some(Self::router_of(service.clone()));
        lifecycle.service = Some(service);
        lifecycle.drain = None;
        self.stop_pending.send_replace(false);
        self.draining.send_replace(false);
        self.accepting.store(true, Ordering::Release);
    }

    async fn carry(
        &self,
        request: Request,
        first: Option<&FirstSend>,
    ) -> Result<Response, TransportError> {
        if request.origin != self.origin {
            return Err(TransportError::Connect(format!(
                "no service at {}",
                request.origin
            )));
        }
        let invalid = |error: axum::http::Error| TransportError::InvalidRequest(error.to_string());
        let mut builder = HttpRequest::builder()
            .method(request.method.as_str())
            .uri(request.path_and_query.as_str())
            .header(header::CONTENT_LENGTH, request.body.len());
        for Header { name, value } in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let request = builder.body(Body::from(request.body)).map_err(invalid)?;
        if !self.accepting.load(Ordering::Acquire) {
            return Err(TransportError::Connect(format!(
                "the service at {} is stopped",
                self.origin
            )));
        }
        let mut lifecycle = self.lifecycle.lock().await;
        if !self.accepting.load(Ordering::Acquire) {
            return Err(TransportError::Connect(format!(
                "the service at {} is stopped",
                self.origin
            )));
        }
        let router = lifecycle.router.clone().ok_or_else(|| {
            TransportError::Connect(format!("the service at {} is stopped", self.origin))
        })?;
        if let Some(first) = first {
            first.check()?;
        }
        let pause = lock(&self.admission_pause).take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        // The service runs each request on its own task, as a deployed service does: a
        // caller that stops polling doesn't hold the service's work up part-way, holding an
        // identity's lock or a database transaction. A caller that drops its request ends
        // that work at its next wait, as a client that hangs up does.
        let request_pause = lock(&self.request_pause).take();
        let (complete, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _complete = RequestCompletion(Some(complete));
            if let Some(pause) = request_pause {
                pause.wait().await;
            }
            let answer = match router.oneshot(request).await {
                Ok(answer) => answer,
                Err(never) => match never {},
            };
            let status = answer.status().as_u16();
            let mut headers = Vec::with_capacity(answer.headers().len());
            for (name, value) in answer.headers() {
                let value = value.to_str().map_err(|_| {
                    TransportError::Other("an answer header that isn't text".into())
                })?;
                headers.push(Header::new(name.as_str(), value));
            }
            let body = axum::body::to_bytes(answer.into_body(), MAX_ANSWER_BYTES)
                .await
                .map_err(|error| TransportError::Other(error.to_string()))?;
            Ok(Response {
                status,
                headers,
                body: body.to_vec(),
            })
        });
        lifecycle
            .running
            .retain(|request| !request.abort.is_finished());
        lifecycle.running.push(RunningRequest {
            abort: task.abort_handle(),
            done,
        });
        drop(lifecycle);
        let mut running = Running(task);
        match (&mut running.0).await {
            Ok(answer) => answer,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(_) => Err(TransportError::Other(format!(
                "the service at {} stopped during the request",
                self.origin
            ))),
        }
    }
}

impl Transport for ServiceTransport {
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

type OriginalDatabase = (String, TestDatabase);

/// A service at one origin, on its own test database, with the keys and the clock a test
/// gives it.
pub struct RealDispatch {
    origin: String,
    /// The test database, until it is dropped.
    database: Option<TestDatabase>,
    /// The original database while a disposable copy serves without one account.
    original_database: Option<OriginalDatabase>,
    time: Arc<TrustedTime>,
    clock: Arc<SharedClock>,
    transport: Arc<ServiceTransport>,
    /// The task that forwards the database's change notifications to the service, which
    /// wake its waiting feed reads (Dispatch wire 7.4.4), as the service's own `main` runs it.
    listening: Option<tokio::task::JoinHandle<()>>,
    /// The service's hub of waiting feed reads.
    changes: Arc<ChangeHub>,
    erasure_faults: pubky_dispatch::service::ErasureFaults,
    /// The seed of the service key, for a key store opened again on the key directory.
    service_secret: [u8; 32],
    limits: Limits,
    key_dir: Option<tempfile::TempDir>,
    fail_serve: AtomicBool,
}

impl std::fmt::Debug for RealDispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RealDispatch({}, {})", self.origin, self.database_name())
    }
}

struct Stopped<'a> {
    dispatch: &'a mut RealDispatch,
    database: Option<TestDatabase>,
    original: Option<OriginalDatabase>,
}

impl<'a> Stopped<'a> {
    fn new(dispatch: &'a mut RealDispatch) -> Result<Self, HarnessError> {
        let database = dispatch
            .database
            .take()
            .ok_or_else(|| setup("the service's database is dropped"))?;
        let original = dispatch.original_database.take();
        Ok(Self {
            dispatch,
            database: Some(database),
            original,
        })
    }

    fn parts(
        &mut self,
    ) -> Result<(&mut TestDatabase, &mut Option<OriginalDatabase>), HarnessError> {
        let original = &mut self.original;
        let database = self
            .database
            .as_mut()
            .ok_or_else(|| setup("the service's database is dropped"))?;
        Ok((database, original))
    }

    async fn serve_again(self) -> Result<(), HarnessError> {
        let database = self
            .database
            .as_ref()
            .ok_or_else(|| setup("the service's database is dropped"))?;
        self.dispatch.serve_again(database).await
    }
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        self.dispatch.database = self.database.take();
        self.dispatch.original_database = self.original.take();
    }
}

/// A service on the test database with its keys and marks in `key_dir`.
fn open_service(
    origin: &str,
    database: &TestDatabase,
    key_dir: &Path,
    service_secret: [u8; 32],
    time: Arc<TrustedTime>,
    limits: Limits,
) -> Result<Service, HarnessError> {
    let keys = Arc::new(
        FileKeyStore::open_with_service_seed(key_dir, service_secret)
            .map_err(|error| HarnessError::Setup(error.to_string()))?,
    );
    let marks = MarkStore::open(key_dir).map_err(|error| HarnessError::Setup(error.to_string()))?;
    let store = database.service_store();
    Ok(Service::new(origin.to_owned(), store, keys, marks, time, limits).with_isolated_relays())
}

/// Forward the database's change notifications to `service`'s hub, as the service's own
/// `main` does.
async fn listen(
    store: &Store,
    service: &Service,
) -> Result<(tokio::task::JoinHandle<()>, Arc<ChangeHub>), HarnessError> {
    let listener = while_busy(|| ChangeListener::connect(store))
        .await
        .map_err(setup)?;
    let changes = service.changes();
    let listening = tokio::spawn(listener.run(changes.clone(), std::future::pending()));
    Ok((listening, changes))
}

async fn end_listener(
    transport: &ServiceTransport,
    listening: &mut Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(listener) = listening.as_mut() {
        listener.abort();
        let pause = lock(&transport.listener_pause).take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        // Its end, aborted or not, is all this waits for.
        let _ = listener.await;
    }
    listening.take();
}

fn setup(error: impl std::fmt::Display) -> HarnessError {
    HarnessError::Setup(error.to_string())
}

impl RealDispatch {
    /// A service at `origin` on a fresh test database, or `None` when no test database is
    /// configured and the test is to be skipped (see [`pubky_dispatch::store::testing`]).
    ///
    /// It signs with the service key `service_secret` makes, for every account it hosts and
    /// every answer it can't tie to an account (Dispatch wire 7.1), and keeps its marks beside
    /// that key (Dispatch wire 7.3). It requires trusted time, as in production, and holds a
    /// sample taken from `clock`.
    ///
    /// # Errors
    ///
    /// When the key store or the mark store can't be made, or the change listener can't
    /// connect.
    pub async fn start(
        origin: &str,
        clock: Arc<TestClock>,
        service_secret: [u8; 32],
        limits: Limits,
    ) -> Result<Option<Self>, HarnessError> {
        let Some(database) = test_database().await else {
            return Ok(None);
        };
        let key_dir = tempfile::tempdir().map_err(setup)?;
        let start_ms = clock.now_ms();
        let clock = Arc::new(SharedClock { clock, start_ms });
        let time = Arc::new(TrustedTime::new(
            TrustedTimeConfig::default(),
            clock.clone(),
        ));
        let service = open_service(
            origin,
            &database,
            key_dir.path(),
            service_secret,
            time.clone(),
            limits.clone(),
        )?;
        let (listening, changes) = listen(database.store(), &service).await?;
        let dispatch = Self {
            origin: origin.to_owned(),
            database: Some(database),
            original_database: None,
            time,
            clock,
            erasure_faults: service.erasure_faults(),
            transport: Arc::new(ServiceTransport::new(origin, service)),
            listening: Some(listening),
            changes,
            service_secret,
            limits,
            key_dir: Some(key_dir),
            fail_serve: AtomicBool::new(false),
        };
        dispatch.sample_time();
        Ok(Some(dispatch))
    }

    /// Stop the service, make `change` to what it leaves, its database and its key
    /// directory, and start it again on both, as an operator does with the service's own
    /// tools: the service drops what it held in memory, its marks and retirements among
    /// them, and reads them anew. Every request meanwhile fails to connect.
    async fn while_stopped<T>(
        &mut self,
        change: impl AsyncFnOnce(
            &mut TestDatabase,
            &mut Option<OriginalDatabase>,
            &Path,
        ) -> Result<T, HarnessError>,
    ) -> Result<T, HarnessError> {
        self.transport.stop().await;
        let mut stopped = Stopped::new(self)?;
        let pause = lock(&stopped.dispatch.transport.stopped_pause).take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        end_listener(&stopped.dispatch.transport, &mut stopped.dispatch.listening).await;
        let key_dir = stopped.dispatch.key_path()?.to_path_buf();
        let (database, original) = stopped.parts()?;
        let changed = change(database, original, &key_dir).await;
        stopped.serve_again().await?;
        changed
    }

    /// Stop and start the service without changing its stored state.
    ///
    /// # Errors
    ///
    /// When the service can't be started again.
    pub async fn restart(&mut self) -> Result<(), HarnessError> {
        self.while_stopped(async |_, _, _| Ok(())).await
    }

    /// Fail the next restart before it opens a replacement service.
    pub fn fail_next_restart(&self) {
        self.fail_serve.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) async fn snapshot_database(&mut self) -> Result<TestDatabase, HarnessError> {
        self.while_stopped(async |db, _, _| {
            db.snapshot(&pubky_dispatch::store::testing::test_config())
                .await
                .map_err(setup)
        })
        .await
    }

    /// The operator changes the service key with the service's own step, the service stopped
    /// for it (Dispatch spec 12.5). Returns the new key. An account keeps the key it has until
    /// it follows.
    #[cfg(test)]
    pub(crate) async fn change_service_key(&mut self) -> Result<[u8; 32], HarnessError> {
        self.while_stopped(async |_, _, key_dir| {
            let lock = FileKeyStore::lock_dir(key_dir).map_err(setup)?;
            FileKeyStore::change_key(key_dir, &lock).map_err(setup)
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn restore_database(
        &mut self,
        backup: TestDatabase,
    ) -> Result<(), HarnessError> {
        self.while_stopped(async |db, _, _| {
            let later = std::mem::replace(db, backup);
            later.drop_database().await.map_err(setup)
        })
        .await
    }

    async fn serve_again(&mut self, database: &TestDatabase) -> Result<(), HarnessError> {
        if self.fail_serve.swap(false, Ordering::AcqRel) {
            return Err(setup("the injected restart failure"));
        }
        let service = open_service(
            &self.origin,
            database,
            self.key_path()?,
            self.service_secret,
            self.time.clone(),
            self.limits.clone(),
        )?;
        let (listening, changes) = listen(database.store(), &service).await?;
        self.listening = Some(listening);
        self.changes = changes;
        self.erasure_faults = service.erasure_faults();
        self.transport.serve(service).await;
        Ok(())
    }

    /// Retain a controlled durable erasure outcome after its normal checks.
    pub fn fail_next_erasure(&self, outcome: pubky_dispatch::service::ErasureOutcome) {
        self.erasure_faults.next(outcome);
    }

    /// Pause the next erasure after its attempt is recorded and before its deletion.
    ///
    /// # Errors
    ///
    /// When the service is stopped.
    pub async fn pause_next_erase_attempt(&self) -> Result<RequestPause, HarnessError> {
        self.transport.pause_next_erase_attempt().await
    }

    /// The mark `identity` has, which the change needs.
    async fn mark_of(marks: &MarkStore, identity: &str) -> Result<AccountMark, HarnessError> {
        match marks.read(identity).await.map_err(setup)? {
            MarkRead::Mark(mark) => Ok(mark),
            other => Err(setup(format!(
                "{identity} has no mark to change: {other:?}"
            ))),
        }
    }

    /// A restore of `identity`'s state to one write before its mark (Dispatch wire 7.3,
    /// Table 3, "A restore of the state"), while the service is stopped: its mark moves one
    /// `seq` past the state, with a chain hash no head has, which is what a state restored a
    /// write back shows against its mark. Table 1 judges the account `behind`.
    ///
    /// # Errors
    ///
    /// When the identity has no mark, or the service can't be started again.
    pub async fn restore_behind_mark(&mut self, identity: &str) -> Result<(), HarnessError> {
        self.while_stopped(async |_, _, key_dir| {
            let marks = MarkStore::open(key_dir).map_err(setup)?;
            let mark = Self::mark_of(&marks, identity).await?;
            let past = MarkTarget {
                head: ChainTip {
                    generation: mark.generation,
                    seq: mark.seq + 1,
                    chain_hash: [0x5a; 32],
                },
                state_version: mark.state_version + 1,
                state_tag: mark.state_tag,
                stamped_ms: mark.time_floor_ms,
            };
            match marks
                .advance(identity, past, mark.key, mark.created_at_ms)
                .await
                .map_err(setup)?
            {
                Advance::Moved(_) => Ok(()),
                other => Err(setup(format!("the mark didn't move: {other:?}"))),
            }
        })
        .await
    }

    /// `identity`'s mark records another chain hash at its pair, as after a restore that
    /// took other writes up to the mark's `seq` (Dispatch wire 7.3, Table 1: `fork`), while
    /// the service is stopped. Its key and creation time stay.
    ///
    /// # Errors
    ///
    /// When the identity has no mark, or the service can't be started again.
    pub async fn fork_mark(&mut self, identity: &str) -> Result<(), HarnessError> {
        self.while_stopped(async |_, _, key_dir| {
            let marks = MarkStore::open(key_dir).map_err(setup)?;
            let mark = Self::mark_of(&marks, identity).await?;
            let mut other = MarkTarget {
                head: mark.head(),
                state_version: mark.state_version,
                state_tag: mark.state_tag,
                stamped_ms: mark.time_floor_ms,
            };
            other.head.chain_hash[0] ^= 0xff;
            marks.delete(identity).await.map_err(setup)?;
            marks
                .write_anew(identity, other, mark.key, mark.created_at_ms)
                .await
                .map_err(setup)?;
            Ok(())
        })
        .await
    }

    /// `identity`'s mark is lost from a store that reads (Dispatch wire 7.3, Table 1:
    /// `mark_lost`), while the service is stopped.
    ///
    /// # Errors
    ///
    /// When the mark can't be deleted, or the service can't be started again.
    pub async fn lose_mark(&mut self, identity: &str) -> Result<(), HarnessError> {
        self.while_stopped(async |_, _, key_dir| {
            let marks = MarkStore::open(key_dir).map_err(setup)?;
            marks.delete(identity).await.map_err(setup)
        })
        .await
    }

    /// `identity`'s account is lost from the database, its mark staying, as after a restore
    /// to before the enrollment or a lost database (Dispatch wire 7.3, Table 1, row "None"),
    /// while the service is stopped: the store deletes the account's row and, by its
    /// cascade, every row of its state. Nothing goes to the mark store, so no erasure's
    /// record names the identity.
    ///
    /// # Errors
    ///
    /// When the database has no such account, or the service can't be started again.
    pub async fn lose_account(&mut self, identity: &str) -> Result<(), HarnessError> {
        let now_ms = self.clock.now_ms();
        self.while_stopped(async |database, _, _| {
            Self::remove_stored_account(database, identity, now_ms).await
        })
        .await
    }

    async fn remove_stored_account(
        database: &TestDatabase,
        identity: &str,
        now_ms: u64,
    ) -> Result<(), HarnessError> {
        let account = database
            .store()
            .begin(identity)
            .await
            .map_err(setup)?
            .ok_or_else(|| setup(format!("no account {identity}")))?;
        account.erase(now_ms).await.map_err(setup)
    }

    pub(crate) async fn set_account_missing(
        &mut self,
        identity: &str,
        missing: bool,
    ) -> Result<(), HarnessError> {
        if let Some((held, _)) = &self.original_database {
            if held != identity {
                return Err(setup("another account is missing from the test database"));
            }
            if missing {
                return Ok(());
            }
        } else if !missing {
            return Ok(());
        }
        let now = self.clock.now_ms();
        self.while_stopped(async |database, original, _| {
            if let Some((_, healthy)) = original.take() {
                let temporary = std::mem::replace(database, healthy);
                return temporary.drop_database().await.map_err(setup);
            }
            let temporary = database
                .snapshot(&pubky_dispatch::store::testing::test_config())
                .await
                .map_err(setup)?;
            Self::remove_stored_account(&temporary, identity, now).await?;
            *original = Some((identity.to_owned(), std::mem::replace(database, temporary)));
            Ok(())
        })
        .await
    }

    /// `identity`'s record at `key` is dropped from the database, while the service is
    /// stopped, as a faulty service that lost it would: reads answer `404` and listings
    /// leave it out (Dispatch spec 10.3.1 "Absence").
    ///
    /// # Errors
    ///
    /// When the database holds no such record, or the service can't be started again.
    pub async fn drop_record(
        &mut self,
        identity: &str,
        key: &[u8; 32],
    ) -> Result<(), HarnessError> {
        self.while_stopped(async |database, _, _| {
            if database.drop_record(identity, key).await.map_err(setup)? {
                Ok(())
            } else {
                Err(setup(format!("{identity} holds no record at the key")))
            }
        })
        .await
    }

    /// The operator retires `generation` for `identity` with the service's own step
    /// ([`pubky_dispatch::retire`]), the service stopped as the step requires (Dispatch spec
    /// 6.5; Dispatch wire 7.3, Table 3).
    ///
    /// # Errors
    ///
    /// When the step refuses or fails, or the service can't be started again.
    pub async fn retire(&mut self, identity: &str, generation: u64) -> Result<(), HarnessError> {
        let origin = self.origin.clone();
        self.while_stopped(async |database, _, key_dir| {
            let options = RetireOptions {
                database: database.options().clone(),
                key_dir: key_dir.to_path_buf(),
                origin,
                identity: identity.to_owned(),
                generation,
            };
            retire::run(&options).await.map(|_| ()).map_err(setup)
        })
        .await
    }

    /// The service's temporary key directory, while the dispatch holds it.
    pub fn key_directory(&self) -> Option<PathBuf> {
        self.key_dir
            .as_ref()
            .map(|key_dir| key_dir.path().to_path_buf())
    }

    fn key_path(&self) -> Result<&Path, HarnessError> {
        self.key_dir
            .as_ref()
            .map(tempfile::TempDir::path)
            .ok_or_else(|| setup("the service's key directory is dropped"))
    }

    /// The origin it serves.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The transport to it.
    pub fn transport(&self) -> Arc<ServiceTransport> {
        self.transport.clone()
    }

    /// Give the service a time sample that agrees with the clock, as its time source would
    /// (Dispatch spec 10.1). Call it after moving the clock, so the sample never gets too old.
    pub fn sample_time(&self) {
        self.time.note(
            TimeSample {
                utc_ms: self.clock.now_ms(),
                uncertainty_ms: 0,
            },
            self.clock.monotonic_ms(),
        );
    }

    /// How many accounts have a feed read held at the service now, waiting for a change
    /// (Dispatch wire 7.4.4 `wait`). A read counts from before its first look at the account,
    /// so a change made once it counts is one the read sees.
    pub fn held_reads(&self) -> usize {
        self.changes.waiting()
    }

    /// Close the service's connections to its database, as a server that takes no more:
    /// every later request fails in the service's storage. For a test of how that shows.
    pub async fn close_connections(&self) {
        if let Some(store) = self.store() {
            store.close().await;
        }
    }

    #[cfg(test)]
    pub(crate) fn push_service(&self, relay: SocketAddr) -> Result<Service, HarnessError> {
        let database = self
            .database
            .as_ref()
            .ok_or_else(|| setup("the database is closed"))?;
        Ok(open_service(
            &self.origin,
            database,
            self.key_path()?,
            self.service_secret,
            self.time.clone(),
            self.limits.clone(),
        )?
        .with_relay_route(Arc::new(move |_| Some(relay))))
    }

    /// The service's store; `None` once its database is dropped.
    pub(crate) fn store(&self) -> Option<Store> {
        self.database
            .as_ref()
            .map(|database| database.store().clone())
    }

    /// The test database's name; empty once it is dropped.
    pub fn database_name(&self) -> &str {
        self.database.as_ref().map_or("", TestDatabase::name)
    }

    /// Drop the test database, and wait until it is gone. A Dispatch that goes away without
    /// this, as when its test panics, still drops its database: the test database drops
    /// itself ([`pubky_dispatch::store::testing::TestDatabase`]).
    ///
    /// # Errors
    ///
    /// When the server refuses.
    pub async fn close(mut self) -> Result<(), HarnessError> {
        // No request outlives the service into a database that is gone.
        self.transport.stop().await;
        let mut parts = self.cleanup_parts();
        finish_close(&mut parts).await
    }

    fn cleanup_parts(&mut self) -> CleanupParts {
        CleanupParts {
            transport: self.transport.clone(),
            database: self.database.take(),
            original_database: self.original_database.take(),
            listening: self.listening.take(),
            key_dir: self.key_dir.take(),
            active: false,
            complete: false,
        }
    }
}

struct CleanupParts {
    transport: Arc<ServiceTransport>,
    database: Option<TestDatabase>,
    original_database: Option<OriginalDatabase>,
    listening: Option<tokio::task::JoinHandle<()>>,
    key_dir: Option<tempfile::TempDir>,
    active: bool,
    complete: bool,
}

impl CleanupParts {
    fn is_empty(&self) -> bool {
        self.database.is_none()
            && self.original_database.is_none()
            && self.listening.is_none()
            && self.key_dir.is_none()
    }
}

async fn finish_close(parts: &mut CleanupParts) -> Result<(), HarnessError> {
    parts.active = true;
    let pause = lock(&parts.transport.cleanup_pause).take();
    if let Some(pause) = pause {
        pause.wait().await;
    }
    end_listener(&parts.transport, &mut parts.listening).await;
    let database = match parts.database.take() {
        Some(database) => database
            .drop_database()
            .await
            .map_err(|error| HarnessError::Setup(error.to_string())),
        None => Ok(()),
    };
    let original = match parts.original_database.take() {
        Some((_, database)) => database
            .drop_database()
            .await
            .map_err(|error| HarnessError::Setup(error.to_string())),
        None => Ok(()),
    };
    drop(parts.key_dir.take());
    parts.transport.closed.send_replace(true);
    parts.complete = true;
    database.and(original)
}

impl Drop for CleanupParts {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        if !self.active {
            self.complete = true;
            return;
        }
        self.complete = true;
        let mut parts = CleanupParts {
            transport: self.transport.clone(),
            database: self.database.take(),
            original_database: self.original_database.take(),
            listening: self.listening.take(),
            key_dir: self.key_dir.take(),
            active: true,
            complete: false,
        };
        if parts.is_empty() {
            parts.transport.closed.send_replace(true);
            parts.complete = true;
            return;
        }
        let _ = std::thread::spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(async {
                    if let Err(error) = finish_close(&mut parts).await {
                        eprintln!("a cancelled service cleanup failed: {error}");
                    }
                }),
                Err(error) => {
                    eprintln!("a cancelled service cleanup runtime failed: {error}");
                    let transport = parts.transport.clone();
                    parts.complete = true;
                    drop(parts);
                    transport.closed.send_replace(true);
                }
            }
        });
    }
}

impl Drop for RealDispatch {
    fn drop(&mut self) {
        if self.transport.accepting.swap(false, Ordering::AcqRel) {
            self.transport.drained.send_replace(false);
        }
        let mut parts = self.cleanup_parts();
        if parts.is_empty() {
            return;
        }
        let transport = self.transport.clone();
        let cleanup = async move {
            transport.stop().await;
            if let Err(error) = finish_close(&mut parts).await {
                eprintln!("a dropped service wasn't cleaned up: {error}");
            }
        };
        let _ = std::thread::spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(cleanup),
                Err(error) => eprintln!("a dropped service's cleanup runtime failed: {error}"),
            }
        });
    }
}
