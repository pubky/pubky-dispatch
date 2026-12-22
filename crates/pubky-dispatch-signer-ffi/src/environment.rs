//! The signer's authenticated Homeserver, clock and restricted HTTP transport (Dispatch spec 4.1).

use crate::runtime::{OffWorkers, host_call};
use crate::{SignerFfiError, protocol};
use pubky_dispatch_client::clock::{Clock, SystemClock};
use pubky_dispatch_client::store::{MAX_VALUE_BYTES, StoreHandle};
use pubky_dispatch_client::transport::{
    BoxFuture, HttpConfig, HttpTransport, Transport, TransportError,
};
use pubky_dispatch_signer::{Homeserver, Protocols, SignerEnv};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// Why the host could not confirm a Homeserver operation (Dispatch spec 4.1).
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum HomeserverFailure {
    /// No connection could be made, so nothing was sent (Dispatch spec 4.1).
    #[error("homeserver unreachable")]
    Unreachable,
    /// The host's deadline passed (Dispatch spec 4.1).
    #[error("homeserver deadline passed")]
    Timeout,
    /// The Homeserver refused the session's access to the path, as with a `401` or a `403`:
    /// the file is unchanged (Dispatch wire 3.13).
    #[error("homeserver access denied")]
    Denied,
    /// The file is larger than the limit `get` gave. A read stops at the limit and returns
    /// this instead of the bytes (Dispatch wire 3.13).
    #[error("homeserver file exceeds byte limit")]
    TooLarge {
        /// The limit the file exceeds, in bytes (Dispatch wire 3.13).
        limit: u64,
    },
    /// The host could not establish the outcome (Dispatch spec 4.1).
    #[error("homeserver operation failed")]
    Other,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for HomeserverFailure {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Other
    }
}

impl From<HomeserverFailure> for TransportError {
    fn from(error: HomeserverFailure) -> Self {
        match error {
            HomeserverFailure::Unreachable => Self::Connect("homeserver connection".into()),
            HomeserverFailure::Timeout => Self::Timeout,
            HomeserverFailure::Denied => Self::Refused("homeserver access".into()),
            HomeserverFailure::TooLarge { limit } => Self::TooLarge(limit),
            HomeserverFailure::Other => Self::Other("homeserver operation".into()),
        }
    }
}

/// Access the identity's files with its authenticated session. Files are at most 16 MiB, the
/// signer's local value limit, which its largest backup fits (Dispatch wire 3.13). Report every
/// failure as a [`HomeserverFailure`]: another exception's text is dropped, and an error a
/// Kotlin callback throws that isn't an `Exception` leaves the call unanswered.
///
/// The signer waits for each call until a deadline, the long timeout of the environment's
/// [`TransportOptions`], and never cancels one. A call may take longer: it goes on to its end,
/// as it does after a shutdown, and its answer is dropped. Past the deadline the outcome of a
/// `put` or `delete` counts as unknown, and later writes to that path wait: a `put` or `delete`
/// starts only once every earlier one of the identity's path has ended, across all signers in
/// the process, so a late write never lands over a newer one. One whose turn doesn't come by
/// its own deadline isn't made and fails as a timeout.
///
/// That order rests on the host:
/// - Return, or throw, only when the request is really over. Limit the request itself, never
///   only the waiting for it: one still on its way after its callback returned can land late.
/// - Give every request a limit of its own. One that never ends blocks later writes to its path
///   until the process restarts.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait HostHomeserver: Send + Sync {
    /// Return None only for a confirmed absence. Throw if absence and denial cannot be
    /// distinguished, or if the read otherwise fails. Read at most `limit` bytes: stop reading
    /// past it and throw [`HomeserverFailure::TooLarge`] without returning the bytes, which
    /// would be copied in full before the signer could refuse them (Dispatch wire 3.13).
    async fn get(&self, path: String, limit: u64) -> Result<Option<Vec<u8>>, HomeserverFailure>;
    /// Confirm an accepted write. The signer may send the same bytes again (Dispatch wire 3.13).
    async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure>;
    /// Delete the file. Deleting an absent file succeeds (Dispatch spec 12.7).
    async fn delete(&self, path: String) -> Result<(), HomeserverFailure>;
}

/// A file of one identity's Homeserver.
type File = ([u8; 32], String);

/// The turn to write `file`, one for every signer in this process, whatever environment it is
/// in. The Homeserver keeps whichever write lands last, and one a signer no longer waits for
/// may still be on its way. Without turns it could put an older `identity.json` or signer
/// backup back over a newer one, and a restore refuses a stale backup (Dispatch spec 12.8).
fn turn(file: File) -> Arc<tokio::sync::Mutex<()>> {
    static TURNS: Mutex<BTreeMap<File, Arc<tokio::sync::Mutex<()>>>> = Mutex::new(BTreeMap::new());
    let mut turns = TURNS.lock().unwrap_or_else(PoisonError::into_inner);
    // A turn that is held or waited for has an owner besides the map; the others are over.
    turns.retain(|_, turn| Arc::strong_count(turn) > 1);
    turns.entry(file).or_default().clone()
}

/// The host's session, shared by the signers of an environment, the wait for each call
/// bounded by `deadline`.
#[derive(Clone)]
pub(crate) struct HostSession {
    host: Arc<OffWorkers<Box<dyn HostHomeserver>>>,
    deadline: Duration,
}

impl HostSession {
    /// The files of `identity`, as its signer reads and writes them.
    pub(crate) fn of(&self, identity: [u8; 32]) -> Arc<dyn Homeserver> {
        Arc::new(Session {
            identity,
            home: self.clone(),
        })
    }

    /// Until when a call that begins now is waited for.
    fn until(&self) -> Instant {
        Instant::now() + self.deadline
    }
}

/// The host's session for the files of `identity`.
struct Session {
    identity: [u8; 32],
    home: HostSession,
}

impl Session {
    /// Put `bytes` at `path`, or delete the file for `None`, once every earlier write of that
    /// file has ended ([`turn`]). Past the deadline it answers a timeout, the outcome unknown:
    /// the host's call goes on ([`host_call`]), or an earlier one still ran and this one is
    /// never made.
    async fn write(&self, path: String, bytes: Option<Vec<u8>>) -> Result<(), TransportError> {
        let until = self.home.until();
        let turn = turn((self.identity, path.clone())).lock_owned();
        let host = self.home.host.clone();
        let written = async {
            let turn = turn.await;
            // The turn can come as the time runs out, when the caller is told of the timeout.
            if Instant::now() >= until {
                return Some(Err(HomeserverFailure::Timeout));
            }
            host_call(async move {
                // Held until the host's call has ended, whoever still waits for it.
                let _turn = turn;
                match bytes {
                    Some(bytes) => host.put(path, bytes).await,
                    None => host.delete(path).await,
                }
            })
            .await
        };
        answer(until, written).await
    }
}

/// The host's answer to `call`, waited for `until` then: a host that never answers would hold
/// the signer's call, and the store's lock with it, without end.
async fn answer<T>(
    until: Instant,
    call: impl Future<Output = Option<Result<T, HomeserverFailure>>>,
) -> Result<T, TransportError> {
    match tokio::time::timeout_at(until, call).await {
        Ok(Some(answer)) => Ok(answer?),
        Ok(None) => Err(HomeserverFailure::Other.into()),
        Err(_) => Err(TransportError::Timeout),
    }
}

/// Bound each transfer of a signer file, including the backup (Dispatch wire 3.13).
pub(crate) fn check_file_size(len: usize) -> Result<(), TransportError> {
    if u64::try_from(len).is_ok_and(|bytes| bytes <= MAX_VALUE_BYTES) {
        Ok(())
    } else {
        Err(TransportError::TooLarge(MAX_VALUE_BYTES))
    }
}

impl Homeserver for Session {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let (host, path) = (self.home.host.clone(), path.to_owned());
        Box::pin(async move {
            let read = host_call(async move { host.get(path, MAX_VALUE_BYTES).await });
            // The host stops at the limit; a file over it is refused here all the same.
            let file = answer(self.home.until(), read).await?;
            if let Some(bytes) = &file {
                check_file_size(bytes.len())?;
            }
            Ok(file)
        })
    }

    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        let path = path.to_owned();
        Box::pin(async move {
            check_file_size(bytes.len())?;
            self.write(path, Some(bytes)).await
        })
    }

    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(self.write(path.to_owned(), None))
    }
}

/// Adapt the host's authenticated session to signer file operations, the wait for each call
/// bounded by the long timeout of `config` (Dispatch spec 4.1).
pub(crate) fn session(host: Box<dyn HostHomeserver>, config: &HttpConfig) -> HostSession {
    HostSession {
        host: Arc::new(OffWorkers::new(host)),
        deadline: Duration::from_millis(config.long_timeout_ms),
    }
}

/// What a signer runs on, before its key is read and tells which identity it signs for.
pub(crate) struct HostEnv {
    pub(crate) store: StoreHandle,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) transport: Arc<dyn Transport>,
    pub(crate) homeserver: HostSession,
    pub(crate) protocols: Protocols,
}

impl HostEnv {
    /// The environment of the signer of `identity`.
    pub(crate) fn of(self, identity: [u8; 32]) -> SignerEnv {
        SignerEnv {
            store: self.store,
            clock: self.clock,
            transport: self.transport,
            homeserver: self.homeserver.of(identity),
            protocols: self.protocols,
        }
    }
}

/// The longest timeout a host may set, in milliseconds: 10 minutes. A slow network raises
/// the timeouts toward it; a longer one would hold a signer call open past any use.
pub const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// The largest answer body a host may allow, in bytes: 256 MiB. The client's default, 33
/// MiB, holds the largest peer list at the service's default limits (Dispatch wire 9.3); a
/// service with higher limits needs more, and the bound keeps a read's memory finite.
pub const MAX_RESPONSE_BYTES: u64 = 256 << 20;

/// HTTP limits, each at least 1 and at most its maximum: 600,000 milliseconds (10 minutes) for
/// a timeout, and 268,435,456 bytes (256 MiB) for the response bound. A value out of range is
/// refused, naming its field. Omitted fields keep the client's defaults (Dispatch wire 7.1).
#[derive(Default, uniffi::Record)]
pub struct TransportOptions {
    /// Small request timeout in milliseconds (Dispatch wire 7.1).
    #[uniffi(default = None)]
    pub request_timeout_ms: Option<u64>,
    /// Bulk transfer timeout in milliseconds, also how long the signer waits for each
    /// Homeserver call (Dispatch wire 7.1).
    #[uniffi(default = None)]
    pub long_timeout_ms: Option<u64>,
    /// Connection timeout in milliseconds (Dispatch wire 7.1).
    #[uniffi(default = None)]
    pub connect_timeout_ms: Option<u64>,
    /// Upper bound on response bytes (Dispatch wire 7.1).
    #[uniffi(default = None)]
    pub max_response_bytes: Option<u64>,
}

impl TransportOptions {
    fn config(self) -> Result<HttpConfig, SignerFfiError> {
        let mut config = HttpConfig::default();
        // A value out of range is refused, naming the field: never clamped.
        macro_rules! apply {
            ($field:ident, $max:expr) => {
                match self.$field {
                    Some(value) if value == 0 || value > $max => {
                        return Err(SignerFfiError::InvalidInput {
                            reason: stringify!($field).into(),
                        })
                    }
                    Some(value) => config.$field = value,
                    None => {}
                }
            };
        }
        apply!(request_timeout_ms, MAX_TIMEOUT_MS);
        apply!(long_timeout_ms, MAX_TIMEOUT_MS);
        apply!(connect_timeout_ms, MAX_TIMEOUT_MS);
        apply!(max_response_bytes, MAX_RESPONSE_BYTES);
        Ok(config)
    }
}

/// The session and Rust-owned services shared by a signer (Dispatch spec 4.1). It holds the
/// host's Homeserver object until the environment itself is closed, not when a signer is.
#[derive(uniffi::Object)]
pub struct SignerEnvironment {
    homeserver: HostSession,
    transport: Arc<HttpTransport>,
    protocols: Protocols,
    /// The limits the transport and the session were built with, for tests to compare.
    #[cfg(test)]
    config: HttpConfig,
}

#[uniffi::export]
impl SignerEnvironment {
    /// Use the registered protocols, system clock and checked HTTP origins (Dispatch wire 7.1).
    #[uniffi::constructor]
    pub fn new(
        homeserver: Box<dyn HostHomeserver>,
        transport: TransportOptions,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let config = transport.config()?;
        let protocols = protocol::registered()?;
        let transport =
            HttpTransport::new(config.clone()).map_err(pubky_dispatch_client::ClientError::from)?;
        Ok(Arc::new(Self {
            homeserver: session(homeserver, &config),
            transport: Arc::new(transport),
            protocols,
            #[cfg(test)]
            config,
        }))
    }
}

impl SignerEnvironment {
    /// Pair this environment with the store holding the signer's records (Dispatch wire 2.1).
    // Used when opening a signer.
    #[allow(dead_code)]
    pub(crate) fn signer_env(&self, store: StoreHandle) -> HostEnv {
        HostEnv {
            store,
            clock: Arc::new(SystemClock),
            transport: self.transport.clone(),
            homeserver: self.homeserver.clone(),
            protocols: self.protocols.clone(),
        }
    }

    /// Build a `'static` factory that pairs this environment with a store opened on a worker
    /// or blocking thread, or later (Dispatch wire 2.1).
    pub(crate) fn signer_env_factory(
        &self,
    ) -> impl FnOnce(StoreHandle) -> HostEnv + Send + 'static {
        let transport = self.transport.clone();
        let homeserver = self.homeserver.clone();
        let protocols = self.protocols.clone();
        move |store| HostEnv {
            store,
            clock: Arc::new(SystemClock),
            transport,
            homeserver,
            protocols,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TransportFailure;
    use pubky_dispatch_client::store::MemoryStore;

    #[derive(Default)]
    struct MemoryHome {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        /// The limit each read was given.
        limits: Mutex<Vec<u64>>,
        denied: bool,
        unreachable: bool,
        failing_writes: bool,
        /// What each call waits for before it answers, if set: a permit of its own.
        permits: Option<tokio::sync::Semaphore>,
        /// The calls begun, and those that came to their end, in order.
        begun: Mutex<Vec<String>>,
        ended: Mutex<Vec<String>>,
    }

    impl MemoryHome {
        /// A host whose calls wait until the test lets them go.
        fn held() -> Self {
            Self {
                permits: Some(tokio::sync::Semaphore::new(0)),
                ..Default::default()
            }
        }

        async fn begin(&self, call: String) {
            self.begun.lock().unwrap().push(call);
            if let Some(permits) = &self.permits {
                permits.acquire().await.unwrap().forget();
            }
        }

        fn end(&self, call: String) {
            self.ended.lock().unwrap().push(call);
        }
    }

    #[async_trait::async_trait]
    impl HostHomeserver for MemoryHome {
        async fn get(
            &self,
            path: String,
            limit: u64,
        ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            self.limits.lock().unwrap().push(limit);
            self.begin(format!("get {path}")).await;
            if self.denied {
                return Err(HomeserverFailure::Denied);
            }
            if self.unreachable {
                return Err(HomeserverFailure::Unreachable);
            }
            let file = self.files.lock().unwrap().get(&path).cloned();
            if file
                .as_ref()
                .is_some_and(|bytes| bytes.len() as u64 > limit)
            {
                return Err(HomeserverFailure::TooLarge { limit });
            }
            self.end(format!("get {path}"));
            Ok(file)
        }

        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            self.begin(format!("put {path}")).await;
            if self.failing_writes {
                return Err(HomeserverFailure::Other);
            }
            self.files.lock().unwrap().insert(path.clone(), bytes);
            self.end(format!("put {path}"));
            Ok(())
        }

        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.begin(format!("delete {path}")).await;
            if self.failing_writes {
                return Err(HomeserverFailure::Other);
            }
            self.files.lock().unwrap().remove(&path);
            self.end(format!("delete {path}"));
            Ok(())
        }
    }

    // A host handle the test keeps while the bindings own the box.
    #[async_trait::async_trait]
    impl HostHomeserver for Arc<MemoryHome> {
        async fn get(
            &self,
            path: String,
            limit: u64,
        ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
            self.as_ref().get(path, limit).await
        }

        async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
            self.as_ref().put(path, bytes).await
        }

        async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
            self.as_ref().delete(path).await
        }
    }

    #[tokio::test]
    async fn test_environment_round_trip() {
        protocol::sample().unwrap();
        let host = Arc::new(MemoryHome::default());
        let environment =
            SignerEnvironment::new(Box::new(host.clone()), TransportOptions::default()).unwrap();
        let store = StoreHandle::new(Arc::new(MemoryStore::new()));
        let env = environment.signer_env(store.clone()).of([1; 32]);
        assert!(Arc::ptr_eq(env.store.store(), store.store()));
        assert!(env.clock.now_ms() > 0);
        assert_eq!(env.protocols.names(), ["sample"]);
        let path = "/sample";
        assert_eq!(env.homeserver.get(path).await.unwrap(), None);
        for _ in 0..2 {
            env.homeserver.put(path, vec![0, 255, 1]).await.unwrap();
            assert!(
                host.files
                    .lock()
                    .unwrap()
                    .get(path)
                    .is_some_and(|v| v == &[0, 255, 1])
            );
        }
        assert_eq!(
            env.homeserver.get(path).await.unwrap(),
            Some(vec![0, 255, 1])
        );
        env.homeserver.delete(path).await.unwrap();
        env.homeserver.delete(path).await.unwrap();
        assert_eq!(env.homeserver.get(path).await.unwrap(), None);
        // Every read carried the signer's 16 MiB file limit.
        let limits = host.limits.lock().unwrap().clone();
        assert_eq!(limits, [16 << 20; 3]);
    }

    #[tokio::test]
    async fn test_environment_failed_writes() {
        let home = session(
            Box::new(MemoryHome {
                failing_writes: true,
                ..Default::default()
            }),
            &HttpConfig::default(),
        )
        .of([6; 32]);
        assert!(matches!(
            home.put("/sample", vec![1]).await,
            Err(TransportError::Other(_))
        ));
        assert!(matches!(
            home.delete("/sample").await,
            Err(TransportError::Other(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn test_environment_uses_the_hosts_options() {
        protocol::sample().unwrap();
        let options = || TransportOptions {
            request_timeout_ms: Some(12),
            long_timeout_ms: Some(50),
            connect_timeout_ms: Some(16),
            max_response_bytes: Some(18),
        };
        let environment = SignerEnvironment::new(Box::new(MemoryHome::held()), options()).unwrap();
        assert_eq!(environment.config, options().config().unwrap());
        // A host that never answers fails at the long timeout, as a timeout.
        let store = StoreHandle::new(Arc::new(MemoryStore::new()));
        let env = environment.signer_env(store).of([2; 32]);
        let started = Instant::now();
        let calls: [BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>>; 3] = [
            env.homeserver.get("/sample"),
            Box::pin(async { env.homeserver.put("/sample", vec![1]).await.map(|()| None) }),
            Box::pin(async { env.homeserver.delete("/other").await.map(|()| None) }),
        ];
        for call in calls {
            assert!(matches!(call.await, Err(TransportError::Timeout)));
        }
        assert_eq!(started.elapsed(), Duration::from_millis(150));
    }

    /// The files of `identity` on `host`, each call waited for 50 ms.
    fn waiting_50_ms(host: &Arc<MemoryHome>, identity: [u8; 32]) -> Arc<dyn Homeserver> {
        let mut config = HttpConfig::default();
        config.long_timeout_ms = 50;
        session(Box::new(host.clone()), &config).of(identity)
    }

    fn assert_timeout<T>(answer: Result<T, TransportError>) {
        assert!(matches!(answer, Err(TransportError::Timeout)));
    }

    #[tokio::test(start_paused = true)]
    async fn test_environment_call_past_its_deadline_runs_to_its_end() {
        let host = Arc::new(MemoryHome::held());
        host.files
            .lock()
            .unwrap()
            .insert("/deleted".into(), vec![1]);
        let home = waiting_50_ms(&host, [3; 32]);
        let started = Instant::now();
        assert_timeout(home.get("/read").await);
        assert_timeout(home.put("/written", vec![2]).await);
        assert_timeout(home.delete("/deleted").await);
        assert_eq!(started.elapsed(), Duration::from_millis(150));
        assert!(host.ended.lock().unwrap().is_empty());
        // Nobody waits for them any more, and each still comes to its end.
        drop(home);
        host.permits.as_ref().unwrap().add_permits(3);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            *host.ended.lock().unwrap(),
            ["get /read", "put /written", "delete /deleted"]
        );
        let files = host.files.lock().unwrap().clone();
        assert_eq!(files, BTreeMap::from([("/written".into(), vec![2])]));
    }

    #[tokio::test(start_paused = true)]
    async fn test_environment_write_starts_only_once_the_earlier_one_ended() {
        let identity = [4; 32];
        let host = Arc::new(MemoryHome::held());
        assert_timeout(waiting_50_ms(&host, identity).put("/file", vec![1]).await);

        // Another signer's writes of that file wait, and one whose turn doesn't come isn't made.
        let home = waiting_50_ms(&host, identity);
        let started = Instant::now();
        assert_timeout(home.put("/file", vec![9]).await);
        assert_timeout(home.delete("/file").await);
        assert_eq!(started.elapsed(), Duration::from_millis(100));
        assert_eq!(*host.begun.lock().unwrap(), ["put /file"]);

        // Nothing else waits: a read, another path, another identity's file.
        assert_timeout(home.get("/file").await);
        assert_timeout(home.delete("/other").await);
        let begun = ["put /file", "get /file", "delete /other"];
        assert_eq!(*host.begun.lock().unwrap(), begun);
        let another = waiting_50_ms(&Arc::default(), [5; 32]);
        another.put("/file", vec![1]).await.unwrap();

        // The next write starts once the slow one has ended, and its bytes stay.
        let newer = tokio::spawn(async move { home.put("/file", vec![2]).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(*host.begun.lock().unwrap(), begun);
        host.permits.as_ref().unwrap().add_permits(4);
        newer.await.unwrap().unwrap();
        let ended = host.ended.lock().unwrap().clone();
        assert_eq!(ended.iter().filter(|c| *c == "put /file").count(), 2);
        assert_eq!(host.files.lock().unwrap()["/file"], [2]);
    }

    #[tokio::test(start_paused = true)]
    async fn test_environment_write_whose_turn_comes_at_its_deadline_is_not_made() {
        let identity = [6; 32];
        let host = Arc::new(MemoryHome::held());
        let home = waiting_50_ms(&host, identity);
        assert_timeout(home.put("/file", vec![1]).await);
        let second = tokio::spawn(async move { home.put("/file", vec![2]).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        // The first write ends exactly at the second one's deadline, before that one sees it.
        host.permits.as_ref().unwrap().add_permits(2);
        tokio::time::advance(Duration::from_millis(40)).await;
        assert_timeout(second.await.unwrap());
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(*host.begun.lock().unwrap(), ["put /file"]);
        assert_eq!(host.files.lock().unwrap()["/file"], [1]);
    }

    #[tokio::test]
    async fn test_environment_failed_read() {
        let denied = session(
            Box::new(MemoryHome {
                denied: true,
                ..Default::default()
            }),
            &HttpConfig::default(),
        )
        .of([7; 32]);
        assert!(matches!(
            denied.get("/missing").await,
            Err(TransportError::Refused(_))
        ));
        let offline = session(
            Box::new(MemoryHome {
                unreachable: true,
                ..Default::default()
            }),
            &HttpConfig::default(),
        )
        .of([7; 32]);
        assert!(matches!(
            offline.get("/missing").await,
            Err(TransportError::Connect(_))
        ));
    }

    #[test]
    fn test_environment_callback_errors() {
        let marker = "private callback text";
        let unexpected = uniffi::UnexpectedUniFFICallbackError::new(marker);
        for (source, expected, bytes) in [
            (
                HomeserverFailure::Unreachable,
                TransportFailure::Connect,
                None,
            ),
            (HomeserverFailure::Denied, TransportFailure::Refused, None),
            (HomeserverFailure::Timeout, TransportFailure::Timeout, None),
            (
                HomeserverFailure::TooLarge { limit: 20 },
                TransportFailure::TooLarge,
                Some(20),
            ),
            (HomeserverFailure::Other, TransportFailure::Other, None),
            (unexpected.into(), TransportFailure::Other, None),
        ] {
            let transport = TransportError::from(source);
            assert!(!transport.to_string().contains(marker));
            assert!(!format!("{transport:?}").contains(marker));
            let error =
                SignerFfiError::from(pubky_dispatch_signer::SignerError::Homeserver(transport));
            assert!(
                matches!(error, SignerFfiError::Homeserver { kind, size, status: None } if kind == expected && size == bytes)
            );
        }
    }

    #[tokio::test]
    async fn test_environment_file_size() {
        let limit = usize::try_from(MAX_VALUE_BYTES).unwrap();
        assert!(check_file_size(limit).is_ok());
        let host = Arc::new(MemoryHome::default());
        let home = session(Box::new(host.clone()), &HttpConfig::default()).of([8; 32]);
        let path = "/sample";
        assert!(matches!(
            home.put(path, vec![0; limit + 1]).await,
            Err(TransportError::TooLarge(MAX_VALUE_BYTES))
        ));
        assert!(host.files.lock().unwrap().is_empty());
        host.files
            .lock()
            .unwrap()
            .insert(path.into(), vec![0; limit + 1]);
        assert!(matches!(
            home.get(path).await,
            Err(TransportError::TooLarge(MAX_VALUE_BYTES))
        ));
    }

    #[test]
    fn test_environment_http_options() {
        assert_eq!(
            TransportOptions::default().config().unwrap(),
            HttpConfig::default()
        );
        let config = TransportOptions {
            request_timeout_ms: Some(12),
            long_timeout_ms: Some(14),
            connect_timeout_ms: Some(16),
            max_response_bytes: Some(18),
        }
        .config()
        .unwrap();
        assert_eq!(
            (
                config.request_timeout_ms,
                config.long_timeout_ms,
                config.connect_timeout_ms,
                config.max_response_bytes
            ),
            (12, 14, 16, 18)
        );
        assert!(config.extra_ports.is_empty());
    }

    #[cfg(feature = "test-fixtures")]
    #[tokio::test]
    async fn test_environment_host_fixtures() {
        use crate::{
            SampleFailure, homeserver_round_trip, register_sample_protocol, sample_failure,
        };
        register_sample_protocol().unwrap();
        assert_eq!(crate::protocol_names().unwrap(), ["sample"]);
        assert!(matches!(sample_failure(SampleFailure::NotNamed),
            Err(SignerFfiError::NotNamed { install }) if install == [5; 16]));
        let host = Arc::new(MemoryHome::default());
        let trip = homeserver_round_trip(Box::new(host.clone()), "/sample".into(), vec![255, 0])
            .await
            .unwrap();
        assert!(trip.absent_before && trip.matched_after_put && trip.absent_after);
        assert!(host.files.lock().unwrap().is_empty());
        // A file over the limit is refused before the host is called.
        let over = vec![0; usize::try_from(MAX_VALUE_BYTES).unwrap() + 1];
        assert!(matches!(
            homeserver_round_trip(Box::new(host.clone()), "/sample".into(), over).await,
            Err(SignerFfiError::Homeserver {
                kind: crate::TransportFailure::TooLarge,
                size: Some(MAX_VALUE_BYTES),
                ..
            })
        ));
        assert_eq!(
            host.limits.lock().unwrap().len(),
            3,
            "no call for the refused file"
        );
        host.put("/sample".into(), vec![4]).await.unwrap();
        assert!(matches!(
            homeserver_round_trip(Box::new(host.clone()), "/sample".into(), vec![]).await,
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert_eq!(
            host.get("/sample".into(), MAX_VALUE_BYTES).await.unwrap(),
            Some(vec![4])
        );
    }

    #[test]
    fn test_environment_limits_out_of_range() {
        protocol::sample().unwrap();
        for (value, top) in [(0, false), (MAX_TIMEOUT_MS + 1, true), (u64::MAX, true)] {
            let cases = [
                (
                    "request_timeout_ms",
                    TransportOptions {
                        request_timeout_ms: Some(value),
                        ..Default::default()
                    },
                ),
                (
                    "long_timeout_ms",
                    TransportOptions {
                        long_timeout_ms: Some(value),
                        ..Default::default()
                    },
                ),
                (
                    "connect_timeout_ms",
                    TransportOptions {
                        connect_timeout_ms: Some(value),
                        ..Default::default()
                    },
                ),
            ];
            for (name, options) in cases {
                assert!(
                    matches!(SignerEnvironment::new(Box::new(MemoryHome::default()), options), Err(SignerFfiError::InvalidInput { reason }) if reason == name),
                    "{name} {value} {top}"
                );
            }
        }
        for value in [MAX_RESPONSE_BYTES + 1, u64::MAX] {
            let options = TransportOptions {
                max_response_bytes: Some(value),
                ..Default::default()
            };
            assert!(
                matches!(SignerEnvironment::new(Box::new(MemoryHome::default()), options), Err(SignerFfiError::InvalidInput { reason }) if reason == "max_response_bytes")
            );
        }
        // The maximums themselves are taken.
        let config = TransportOptions {
            request_timeout_ms: Some(MAX_TIMEOUT_MS),
            long_timeout_ms: Some(MAX_TIMEOUT_MS),
            connect_timeout_ms: Some(MAX_TIMEOUT_MS),
            max_response_bytes: Some(MAX_RESPONSE_BYTES),
        }
        .config()
        .unwrap();
        assert_eq!(
            (
                config.request_timeout_ms,
                config.long_timeout_ms,
                config.connect_timeout_ms,
                config.max_response_bytes
            ),
            (
                MAX_TIMEOUT_MS,
                MAX_TIMEOUT_MS,
                MAX_TIMEOUT_MS,
                MAX_RESPONSE_BYTES
            )
        );
        assert_eq!((MAX_TIMEOUT_MS, MAX_RESPONSE_BYTES), (600_000, 256 << 20));
    }

    #[test]
    fn test_environment_zero_limits() {
        protocol::sample().unwrap();
        for (name, options) in [
            (
                "request_timeout_ms",
                TransportOptions {
                    request_timeout_ms: Some(0),
                    ..Default::default()
                },
            ),
            (
                "long_timeout_ms",
                TransportOptions {
                    long_timeout_ms: Some(0),
                    ..Default::default()
                },
            ),
            (
                "connect_timeout_ms",
                TransportOptions {
                    connect_timeout_ms: Some(0),
                    ..Default::default()
                },
            ),
            (
                "max_response_bytes",
                TransportOptions {
                    max_response_bytes: Some(0),
                    ..Default::default()
                },
            ),
        ] {
            assert!(
                matches!(SignerEnvironment::new(Box::new(MemoryHome::default()), options), Err(SignerFfiError::InvalidInput { reason }) if reason == name)
            );
        }
    }
}
