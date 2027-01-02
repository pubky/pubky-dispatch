//! The service behind the client's transport: a request takes the service's own path, with
//! its routing, its body caps and its signed refusals.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pubky_dispatch::limits::Limits;
use pubky_dispatch::store::testing::TEST_DATABASE_URL_ENV;
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::app::{App, AppConfig, AppEnv, HomeserverReader, HomeserverWriter};
use pubky_dispatch_client::client::{Credentials, DispatchClient, FeedQuery};
use pubky_dispatch_client::clock::{Clock, TestClock};
use pubky_dispatch_client::error::ClientError;
use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
use pubky_dispatch_client::testing::{START_MS, TestHomeserver};
use pubky_dispatch_client::transport::{BoxFuture, Request, Response, TimeoutClass, Transport};
use pubky_dispatch_core::http::header;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_harness::parties::{Asking, Notes, notes_protocol};
use pubky_dispatch_harness::service::RealDispatch;
use pubky_dispatch_harness::{Backend, HarnessError, run};
use pubky_dispatch_signer::{
    AddOutcome, Homeserver, IdentityKeyring, IdentitySecret, Protocols, SecretVault, Signer,
    SignerEnv, VaultError,
};

const ORIGIN: &str = "https://dispatch.example";
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

async fn wait_for<T>(label: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT_TIMEOUT, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

/// A service with no account, or `None` when no test database is configured.
async fn dispatch(clock: Arc<TestClock>) -> Option<RealDispatch> {
    RealDispatch::start(ORIGIN, clock, [1; 32], Limits::default())
        .await
        .expect("a service")
}

fn request(method: &str, origin: &str, path: &str, body: Vec<u8>) -> Request {
    Request {
        method: method.into(),
        origin: origin.into(),
        path_and_query: path.into(),
        headers: Vec::new(),
        body,
        timeout: TimeoutClass::Bulk,
    }
}

fn code(answer: &Response) -> String {
    let body: serde_json::Value = serde_json::from_slice(&answer.body).expect("json");
    body["code"].as_str().expect("a code").to_owned()
}

fn missing_route() -> Request {
    request("GET", ORIGIN, "/v1/someone/nowhere", Vec::new())
}

fn expect_stopped(error: TransportError) {
    match error {
        TransportError::Other(message) => assert_eq!(
            message,
            format!("the service at {ORIGIN} stopped during the request")
        ),
        other => panic!("the request ended with {other:?}"),
    }
}

fn expect_client_stopped(error: ClientError) {
    match error {
        ClientError::Transport(error) => expect_stopped(error),
        other => panic!("the request ended with {other:?}"),
    }
}

fn assert_keys_exist(key_dir: &Path) {
    assert!(
        key_dir.join("service-key").exists(),
        "the service key is gone"
    );
}

struct OwnHome {
    identity: [u8; 32],
    files: Arc<TestHomeserver>,
}

impl Homeserver for OwnHome {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        self.files.get(self.identity, path.to_owned(), None)
    }

    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        self.files.put(self.identity, path, bytes);
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        self.files.remove(self.identity, path);
        Box::pin(async { Ok(()) })
    }
}

struct FixedVault([u8; 32]);

impl SecretVault for FixedVault {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        Ok(Some(IdentitySecret::from_bytes(self.0)))
    }

    fn add(&self, _: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        Ok(AddOutcome::Occupied)
    }

    fn delete(&self, _: &IdentitySecret) -> Result<(), VaultError> {
        Ok(())
    }
}

/// Enroll an identity and join one app against `dispatch`, returning an authenticated app client
/// and the current feed tip position for starting a held long-poll read.
async fn joined_app_client(
    dispatch: &RealDispatch,
    clock: Arc<TestClock>,
) -> (Arc<DispatchClient>, Position) {
    let files = Arc::new(TestHomeserver::default());
    let identity = IdentityKey::from_secret([7; 32]);
    let signer_env = SignerEnv {
        store: StoreHandle::inline(Arc::new(MemoryStore::new())),
        clock: clock.clone() as Arc<dyn Clock>,
        transport: dispatch.transport(),
        homeserver: Arc::new(OwnHome {
            identity: identity.public(),
            files: files.clone(),
        }),
        protocols: Protocols::new(vec![Arc::new(Notes)]).expect("protocols"),
    };
    let keyring =
        IdentityKeyring::open(Arc::new(FixedVault(identity.secret_bytes()))).expect("keyring");
    let mut signer = Box::pin(Signer::create(signer_env, keyring, ORIGIN))
        .await
        .expect("signer");
    Box::pin(signer.resume()).await.expect("enrolled");

    let asking = Asking::new(AppKeys::from_secrets([3; 32], [4; 32])).expect("asking");
    let reviewed = signer
        .review(asking.request.signed(), &asking.auth)
        .expect("review");
    let approved = Box::pin(signer.approve(reviewed)).await.expect("approved");
    signer
        .claim_delivered(&approved.request)
        .await
        .expect("claim delivered");
    let app_env = AppEnv {
        store: StoreHandle::inline(Arc::new(MemoryStore::new())),
        transport: dispatch.transport(),
        clock: clock.clone() as Arc<dyn Clock>,
        homeserver: files.clone() as Arc<dyn HomeserverReader>,
        homeserver_writer: Some(files as Arc<dyn HomeserverWriter>),
    };
    let mut app = Box::pin(App::join(
        app_env,
        notes_protocol(),
        AppConfig::default(),
        asking
            .join_request(identity.public(), &approved)
            .expect("join"),
    ))
    .await
    .expect("joined");
    Box::pin(app.receive(None)).await.expect("received");

    let client = Arc::new(
        DispatchClient::new(
            ORIGIN,
            identity.public(),
            Credentials::App {
                identity: identity.public(),
                keys: asking.keys,
                cert: app.cert().clone(),
            },
            Some(app.own_identity().inbox().service_key),
            dispatch.transport(),
            clock,
        )
        .expect("app client"),
    );
    let page = client
        .feed(FeedQuery {
            after: None,
            limit: Some(500),
            wait: None,
        })
        .await
        .expect("initial feed");
    assert!(!page.more);
    (client, page.next)
}

async fn wait_held_read(dispatch: &RealDispatch) {
    wait_for("held feed read", async {
        while dispatch.held_reads() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// Whether the test server holds a database named `name`.
async fn database_exists(name: &str) -> bool {
    use std::str::FromStr;

    use sqlx::Connection;

    let url = std::env::var(TEST_DATABASE_URL_ENV).expect("the test database's URL");
    let options = sqlx::postgres::PgConnectOptions::from_str(&url).expect("options");
    let mut admin = sqlx::PgConnection::connect_with(&options)
        .await
        .expect("a connection");
    let found: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM pg_database WHERE datname = $1")
        .bind(name)
        .fetch_optional(&mut admin)
        .await
        .expect("the query");
    admin.close().await.expect("closed");
    found.is_some()
}

/// One service, asked four things in turn: one test database for them all.
#[tokio::test]
async fn test_service_transport_takes_the_services_own_path() {
    let clock = Arc::new(TestClock::new(START_MS));
    let Some(dispatch) = dispatch(clock.clone()).await else {
        return;
    };
    let transport = dispatch.transport();
    let ask = |method: &str, origin: &str, path: &str, body: Vec<u8>| {
        transport.send(request(method, origin, path, body))
    };

    // No such route: the `404` signed with the service key (Dispatch wire 7.3 step 1).
    let answer = transport.send(missing_route()).await.expect("an answer");
    assert_eq!((answer.status, code(&answer).as_str()), (404, "not_found"));
    assert!(answer.header(header::SERVICE_SIGNATURE).is_some());
    assert_eq!(
        answer.header(header::SERVER_TIME),
        Some("2026-01-01T00:00:00.000Z")
    );
    assert_eq!(answer.header("content-type"), Some("application/json"));

    // A body over its call's cap: a `GET` takes none (Dispatch wire 7.1).
    let answer = ask("GET", ORIGIN, "/v1/someone/feed", vec![b'x'])
        .await
        .expect("an answer");
    assert_eq!((answer.status, code(&answer).as_str()), (413, "too_large"));

    // Another origin: no service there.
    let error = ask(
        "GET",
        "https://other.example",
        "/v1/someone/feed",
        Vec::new(),
    )
    .await
    .expect_err("no service there");
    assert!(matches!(error, TransportError::Connect(_)), "{error:?}");

    // Two days on, past the oldest sample the service trusts: a fresh sample keeps its
    // time with the clock's.
    clock.advance_ms(2 * 24 * 3_600_000);
    dispatch.sample_time();
    let answer = transport.send(missing_route()).await.expect("an answer");
    assert_eq!(
        answer.header(header::SERVER_TIME),
        Some("2026-01-03T00:00:00.000Z")
    );

    drop(transport);
    let name = dispatch.database_name().to_owned();
    wait_for("dispatch close", dispatch.close())
        .await
        .expect("closed");
    assert!(!database_exists(&name).await, "{name} was left behind");
}

/// A run against the service whose database takes no connection answers `503 unavailable`
/// under its service key and ends as the database's failure, with the service's log line,
/// whether the flow fails on the `503` or passes it by.
#[tokio::test]
async fn test_run_at_the_service_fails_as_the_database_when_it_takes_no_connection() {
    for flow_fails in [true, false] {
        let ended = run(Backend::Service, async |world| {
            let alice = world.identity("alice")?;
            world.add_dispatch(ORIGIN, &[&alice]).await?;
            let read = format!("/v1/{}/identity", alice.key().id());
            let answer = world.request("GET", ORIGIN, &read).await?;
            if answer.status != 404 || code(&answer) != "not_found" {
                return Err(format!(
                    "with its database the read was answered {} ({})",
                    answer.status,
                    code(&answer)
                )
                .into());
            }
            world.close_database_connections(ORIGIN).await;
            let answer = world.request("GET", ORIGIN, &read).await?;
            if answer.status != 503
                || code(&answer) != "unavailable"
                || answer.header(header::SERVICE_SIGNATURE).is_none()
            {
                return Err(format!(
                    "without a connection the read was answered {} ({})",
                    answer.status,
                    code(&answer)
                )
                .into());
            }
            if flow_fails {
                return Err(format!("the read was answered {}", answer.status).into());
            }
            Ok(())
        })
        .await;
        let (logged, flow) = match ended {
            Ok(None) => {
                eprintln!("skipped: no test database to run against the service");
                return;
            }
            Err(HarnessError::Database {
                backend: Backend::Service,
                logged,
                ended,
                ..
            }) => (logged, ended),
            other => panic!("the run ended {other:?}"),
        };
        assert_eq!(
            logged,
            "  WARN pubky_dispatch::service: storage error=database: attempted to acquire a \
             connection on a closed pool"
        );
        let expected = if flow_fails {
            "the read was answered 503"
        } else {
            "with no error"
        };
        assert_eq!(flow, expected);
    }
}

/// Restarting drains in-flight requests, keeps the database and keys intact, and serves again.
#[tokio::test]
async fn test_service_restart_drains_in_flight_work() {
    let clock = Arc::new(TestClock::new(START_MS));
    let Some(mut dispatch) = dispatch(clock.clone()).await else {
        return;
    };
    let transport = dispatch.transport();
    let name = dispatch.database_name().to_owned();
    let key_dir = dispatch.key_directory().expect("a key directory");
    let (client, after) = joined_app_client(&dispatch, clock).await;

    let reading = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .feed(FeedQuery {
                    after: Some(after),
                    limit: None,
                    wait: Some(25),
                })
                .await
        }
    });
    wait_held_read(&dispatch).await;

    wait_for("restart", dispatch.restart())
        .await
        .expect("restarted");
    let error = wait_for("in-flight read", reading)
        .await
        .expect("read task")
        .expect_err("the old generation stopped");
    expect_client_stopped(error);
    assert!(database_exists(&name).await, "{name} was dropped");
    assert_keys_exist(&key_dir);

    let answer = transport.send(missing_route()).await.expect("an answer");
    assert_eq!((answer.status, code(&answer).as_str()), (404, "not_found"));
    wait_for("dispatch close", dispatch.close())
        .await
        .expect("closed");
    assert!(!database_exists(&name).await, "{name} was left behind");
    assert!(!key_dir.exists(), "the key directory was left behind");
}

/// Closing explicitly or dropping (including during panic unwinding) drains in-flight work,
/// drops the database and key directory, releases the service, and disconnects retained
/// transports.
#[tokio::test]
async fn test_service_close_and_drop_release_resources() {
    // Explicit close drains an in-flight long-poll request and releases resources.
    {
        let clock = Arc::new(TestClock::new(START_MS));
        let Some(dispatch) = dispatch(clock.clone()).await else {
            return;
        };
        let transport = dispatch.transport();
        let service = transport.service_weak().await.expect("a service");
        let name = dispatch.database_name().to_owned();
        let key_dir = dispatch.key_directory().expect("a key directory");
        let (client, after) = joined_app_client(&dispatch, clock).await;

        let reading = tokio::spawn(async move {
            client
                .feed(FeedQuery {
                    after: Some(after),
                    limit: None,
                    wait: Some(25),
                })
                .await
        });
        wait_held_read(&dispatch).await;

        wait_for("dispatch close", dispatch.close())
            .await
            .expect("closed");
        let error = wait_for("in-flight read", reading)
            .await
            .expect("read task")
            .expect_err("the old generation stopped");
        expect_client_stopped(error);
        assert!(!database_exists(&name).await, "{name} was left behind");
        assert!(!key_dir.exists(), "the key directory was left behind");
        assert!(service.upgrade().is_none(), "the old service was retained");
        let error = transport
            .send(missing_route())
            .await
            .expect_err("the service is closed");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }

    // Dropping without `close()` (as when a test unwinds) still releases database and keys.
    {
        let clock = Arc::new(TestClock::new(START_MS));
        let Some(dispatch) = dispatch(clock).await else {
            return;
        };
        let transport = dispatch.transport();
        let service = transport.service_weak().await.expect("a service");
        let name = dispatch.database_name().to_owned();
        let key_dir = dispatch.key_directory().expect("a key directory");
        assert!(database_exists(&name).await);

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = dispatch;
            panic!("a failing test");
        }));
        assert!(unwound.is_err());
        wait_for("closed", transport.closed()).await;
        assert!(!database_exists(&name).await, "{name} was left behind");
        assert!(!key_dir.exists(), "the key directory was left behind");
        assert!(service.upgrade().is_none(), "the old service was retained");
        let error = transport
            .send(missing_route())
            .await
            .expect_err("the service is closed");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }
}
