//! The service behind the client's transport: a request takes the service's own path, with
//! its routing, its body caps and its signed refusals.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pubky_dispatch::limits::Limits;
use pubky_dispatch::marks::{MarkRead, MarkView};
use pubky_dispatch::store::testing::TEST_DATABASE_URL_ENV;
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::client::{Credentials, DispatchClient};
use pubky_dispatch_client::clock::TestClock;
use pubky_dispatch_client::error::ClientError;
use pubky_dispatch_client::testing::START_MS;
use pubky_dispatch_client::transport::{Request, Response, TimeoutClass, Transport};
use pubky_dispatch_core::http::header;
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{Enrollment, EnrollmentBody, EnrollmentIntent, IdentityPolicy};
use pubky_dispatch_harness::service::{AdmissionPause, RealDispatch, ServiceTransport};
use pubky_dispatch_harness::service_log::ServiceLog;
use pubky_dispatch_harness::{Backend, HarnessError, run};

const ORIGIN: &str = "https://dispatch.example";
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

async fn wait_for<T>(label: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT_TIMEOUT, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

async fn wait_drained(transport: &ServiceTransport) {
    if tokio::time::timeout(WAIT_TIMEOUT, transport.drained())
        .await
        .is_err()
    {
        let work = transport.admitted_work().await;
        panic!("timed out waiting for drained; admitted_work={work:?}");
    }
}

async fn wait_erasure_attempt(
    running: &AdmissionPause,
    pause: &pubky_dispatch::service::RequestPause,
    erasing: &mut tokio::task::JoinHandle<Result<(), ClientError>>,
) {
    tokio::select! {
        result = &mut *erasing => panic!("erasure ended before reaching the router: {result:?}"),
        _ = wait_for("erasure request task to start", running.reached()) => {}
    }
    running.release();
    tokio::select! {
        result = &mut *erasing => panic!("erasure ended before its attempt pause: {result:?}"),
        _ = wait_for("erasure attempt pause", pause.reached()) => {}
    }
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

fn assert_erasure_completed(key_dir: &Path, identity: &IdentityKey) {
    let marks = MarkView::open(key_dir).expect("a mark view");
    assert!(
        marks
            .erasure(&identity.id())
            .expect("the erasure record")
            .is_some(),
        "the detached erasure did not finish"
    );
    let mark = marks
        .read(&identity.id())
        .expect("the erasure attempt ended");
    assert!(matches!(mark, MarkRead::Missing | MarkRead::Mark(_)));
}

async fn enrolled_client(
    dispatch: &RealDispatch,
    clock: Arc<TestClock>,
    identity: &IdentityKey,
) -> (Arc<DispatchClient>, u64) {
    let client = DispatchClient::new(
        ORIGIN,
        identity.public(),
        Credentials::Signer {
            identity: identity.public(),
            key: Arc::new(IdentityKey::from_secret(identity.secret_bytes())),
        },
        None,
        dispatch.transport(),
        clock,
    )
    .expect("a client");
    let observation = client.observe_account().await.expect("an observation");
    let enrollment = Enrollment::sign(
        identity,
        EnrollmentBody {
            identity: identity.public(),
            origin: ORIGIN.into(),
            nonce: [9; 16],
            intent: EnrollmentIntent::Create {
                observation: observation.carried().clone(),
            },
            policy: IdentityPolicy::default(),
            identity_doc: None,
            revoked_apps: None,
        },
    )
    .expect("an enrollment");
    let answer = client.enroll(&enrollment).await.expect("enrolled");
    let client = Arc::new(
        client
            .with_account_created(answer.created)
            .expect("the account creation binding"),
    );
    (client, answer.created)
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

/// A storage failure answers `503 unavailable` under the service key and logs its database
/// cause, while healthy requests log nothing.
#[tokio::test]
async fn test_service_storage_failure_is_a_503_whose_cause_the_log_names() {
    let Some(dispatch) = dispatch(Arc::new(TestClock::new(START_MS))).await else {
        return;
    };
    let identity = IdentityKey::from_secret([7; 32]);
    let id = pubky_dispatch_core::enc::zbase32_encode(&identity.public());
    let read = request("GET", ORIGIN, &format!("/v1/{id}/identity"), Vec::new());
    let log = ServiceLog::default();
    let keeping = log.keep();

    // With its database: no such account, and nothing logged.
    let answer = dispatch
        .transport()
        .send(read.clone())
        .await
        .expect("an answer");
    assert_eq!((answer.status, code(&answer).as_str()), (404, "not_found"));
    assert!(log.lines().is_empty(), "{:?}", log.lines());

    // Without a connection to it.
    dispatch.close_connections().await;
    let answer = dispatch.transport().send(read).await.expect("an answer");
    drop(keeping);
    assert_eq!(
        (answer.status, code(&answer).as_str()),
        (503, "unavailable")
    );
    assert!(answer.header(header::SERVICE_SIGNATURE).is_some());
    let failures = log.database_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].starts_with("WARN pubky_dispatch::service: storage error=database: "),
        "{failures:?}"
    );

    wait_for("dispatch close", dispatch.close())
        .await
        .expect("closed");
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

/// Restarting drains both an admitted request paused before task start (resetting the drain
/// latch on subsequent stops) and a detached erasure after its request task is cut off, while
/// keeping the database and keys intact.
#[tokio::test]
async fn test_service_restart_drains_admission_and_detached_erasure() {
    let clock = Arc::new(TestClock::new(START_MS));
    let Some(mut dispatch) = dispatch(clock.clone()).await else {
        return;
    };
    let transport = dispatch.transport();
    let name = dispatch.database_name().to_owned();
    let key_dir = dispatch.key_directory().expect("a key directory");

    // First restart latches `drained`; second stop must clear the latch until admission drains.
    wait_for("first restart", dispatch.restart())
        .await
        .expect("the first restart");
    wait_drained(&transport).await;
    assert!(transport.has_drained());

    let pause = transport.pause_next_admission();
    let _running = transport.pause_next_request();
    let asking = tokio::spawn({
        let transport = transport.clone();
        async move { transport.send(missing_route()).await }
    });
    wait_for("admission pause", pause.reached()).await;

    let restarting = tokio::spawn(async move {
        let restarted = dispatch.restart().await;
        (dispatch, restarted)
    });
    wait_for("stop to begin", transport.stop_pending()).await;
    let latched = transport.has_drained();
    let pending = !restarting.is_finished();
    pause.release();
    assert!(!latched, "the second stop left its predecessor drained");
    assert!(pending, "restart crossed a request admitted before it");
    wait_drained(&transport).await;

    let error = wait_for("request task", asking)
        .await
        .expect("the request task")
        .expect_err("the old generation stopped");
    expect_stopped(error);
    let (dispatch, restarted) = wait_for("restart task", restarting)
        .await
        .expect("the restart task");
    restarted.expect("restarted");
    let answer = transport.send(missing_route()).await.expect("an answer");
    assert_eq!((answer.status, code(&answer).as_str()), (404, "not_found"));

    // Now pause a detached erasure mid-deletion and verify restart waits for it to drain.
    let identity = IdentityKey::from_secret([7; 32]);
    let (client, created) = enrolled_client(&dispatch, clock, &identity).await;
    let pause = dispatch.pause_next_erase_attempt().await.expect("a pause");
    let running = transport.pause_next_request();
    let mut erasing = tokio::spawn(async move { client.erase(Some(created), None).await });
    wait_erasure_attempt(&running, &pause, &mut erasing).await;

    let restarting = tokio::spawn(async move {
        let mut dispatch = dispatch;
        let restarted = dispatch.restart().await;
        (dispatch, restarted)
    });
    wait_for("request tasks to end", transport.draining()).await;
    let error = transport
        .send(missing_route())
        .await
        .expect_err("admission closed before the drain");
    assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    assert!(
        !restarting.is_finished(),
        "restart crossed the detached erasure"
    );
    assert!(!transport.has_drained(), "the erasure is still paused");
    assert_keys_exist(&key_dir);
    pause.release();
    wait_drained(&transport).await;
    assert!(transport.has_drained());
    assert_erasure_completed(&key_dir, &identity);

    let error = wait_for("erasure task", erasing)
        .await
        .expect("the erasure task")
        .expect_err("the old generation stopped");
    expect_client_stopped(error);
    let (dispatch, restarted) = wait_for("restart task", restarting)
        .await
        .expect("the restart task");
    restarted.expect("restarted");
    assert!(transport.has_drained(), "drained stays latched");
    assert!(database_exists(&name).await, "{name} was dropped");
    assert_keys_exist(&key_dir);

    let read = request(
        "GET",
        ORIGIN,
        &format!("/v1/{}/identity", identity.id()),
        Vec::new(),
    );
    let answer = transport.send(read).await.expect("an answer");
    assert_eq!((answer.status, code(&answer).as_str()), (404, "not_found"));
    assert!(answer.header(header::SERVICE_SIGNATURE).is_some());

    wait_for("dispatch close", dispatch.close())
        .await
        .expect("closed");
    assert!(!database_exists(&name).await, "{name} was left behind");
    assert!(!key_dir.exists(), "the key directory was left behind");
}

/// Restart failure, cancellation before the stop lock, cancellation after database ownership
/// transfer, and cancellation after listener abort each preserve or restore ownership and the
/// listener handle so subsequent restarts succeed.
#[tokio::test]
async fn test_service_restart_failure_and_cancellations_restore_ownership() {
    let Some(mut dispatch) = dispatch(Arc::new(TestClock::new(START_MS))).await else {
        return;
    };
    let transport = dispatch.transport();
    let name = dispatch.database_name().to_owned();
    let key_dir = dispatch.key_directory().expect("a key directory");

    // 1. Restart error restores database ownership rather than dropping it.
    dispatch.fail_next_restart();
    dispatch.restart().await.expect_err("the injected failure");
    assert_eq!(dispatch.database_name(), name);
    assert!(database_exists(&name).await, "{name} was dropped");
    assert_keys_exist(&key_dir);
    wait_for("recovery restart", dispatch.restart())
        .await
        .expect("restarted");
    assert!(database_exists(&name).await, "{name} was dropped");

    // 2. Cancelling before stop acquires the lifecycle lock preserves the generation and still
    // rejects new requests immediately without waiting on the paused admission.
    {
        let pause = transport.pause_next_admission();
        let _running = transport.pause_next_request();
        let asking = tokio::spawn({
            let transport = transport.clone();
            async move { transport.send(missing_route()).await }
        });
        wait_for("admission pause", pause.reached()).await;

        let mut restarting = Box::pin(dispatch.restart());
        tokio::select! {
            result = &mut restarting => panic!("restart finished while admission was paused: {result:?}"),
            _ = wait_for("stop to begin", transport.stop_pending()) => {}
        }
        let refused =
            tokio::time::timeout(Duration::from_secs(1), transport.send(missing_route())).await;
        drop(restarting);
        pause.release();
        let error = refused
            .expect("request B waited for request A's lifecycle lock")
            .expect_err("admission closed before stop took the lock");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");

        let restarting = tokio::spawn(async move {
            let restarted = dispatch.restart().await;
            (dispatch, restarted)
        });
        let error = wait_for("request task", asking)
            .await
            .expect("the request task")
            .expect_err("the old generation stopped");
        expect_stopped(error);
        let (reclaimed, restarted) = wait_for("restart task", restarting)
            .await
            .expect("the restart task");
        restarted.expect("restarted");
        dispatch = reclaimed;
        let answer = transport.send(missing_route()).await.expect("an answer");
        assert_eq!((answer.status, code(&answer).as_str()), (404, "not_found"));
    }

    // 3. Cancelling after database ownership transfer restores ownership on drop.
    {
        let pause = transport.pause_next_stopped();
        let mut restarting = Box::pin(dispatch.restart());
        tokio::select! {
            result = &mut restarting => panic!("restart crossed the post-take pause: {result:?}"),
            _ = wait_for("database ownership pause", pause.reached()) => {}
        }
        drop(restarting);

        assert_eq!(dispatch.database_name(), name);
        assert!(database_exists(&name).await, "{name} was dropped");
        assert_keys_exist(&key_dir);
        wait_for("post-take restart", dispatch.restart())
            .await
            .expect("restarted");
        assert!(database_exists(&name).await, "{name} was dropped");
    }

    // 4. Cancelling after listener abort leaves the listener handle for the next restart.
    {
        let pause = transport.pause_next_listener();
        let mut restarting = Box::pin(dispatch.restart());
        tokio::select! {
            result = &mut restarting => panic!("restart crossed the listener pause: {result:?}"),
            _ = wait_for("listener shutdown pause", pause.reached()) => {}
        }
        drop(restarting);

        assert_eq!(dispatch.database_name(), name);
        assert!(database_exists(&name).await, "{name} was dropped");
        let pause = transport.pause_next_listener();
        let mut restarting = Box::pin(dispatch.restart());
        tokio::select! {
            result = &mut restarting => panic!("retry skipped the retained listener: {result:?}"),
            _ = wait_for("listener shutdown pause", pause.reached()) => {}
        }
        pause.release();
        wait_for("listener retry", restarting)
            .await
            .expect("the listener was awaited");
    }

    wait_for("dispatch close", dispatch.close())
        .await
        .expect("closed");
    assert!(!database_exists(&name).await, "{name} was left behind");
    assert!(!key_dir.exists(), "the key directory was left behind");
}

/// Closing drains admitted requests, resumes cleanup if cancelled mid-cleanup, and resumes an
/// in-flight detached erasure drain left behind by a cancelled restart before dropping the
/// database and key directory.
#[tokio::test]
async fn test_service_close_drains_admission_and_cancelled_restart_erasure() {
    // 1. Close drains a paused admission both on a clean uncancelled close and when cancelled
    // at the cleanup gate (where CleanupParts::drop must resume and signal retained transports).
    for cancel_at_cleanup in [false, true] {
        let Some(dispatch) = dispatch(Arc::new(TestClock::new(START_MS))).await else {
            return;
        };
        let transport = dispatch.transport();
        let service = transport.service_weak().await.expect("a service");
        let name = dispatch.database_name().to_owned();
        let key_dir = dispatch.key_directory().expect("a key directory");

        let pause = transport.pause_next_admission();
        let _running = transport.pause_next_request();
        let asking = tokio::spawn({
            let transport = transport.clone();
            async move { transport.send(missing_route()).await }
        });
        wait_for("admission pause", pause.reached()).await;

        let cleanup = cancel_at_cleanup.then(|| transport.pause_next_cleanup());
        let mut closing = Box::pin(dispatch.close());
        tokio::select! {
            result = &mut closing => panic!("close crossed a request admitted before it: {result:?}"),
            _ = wait_for("stop to begin", transport.stop_pending()) => {}
        }
        pause.release();
        if let Some(cleanup) = cleanup {
            tokio::select! {
                result = &mut closing => panic!("close crossed the cleanup pause: {result:?}"),
                _ = wait_for("cleanup to start", cleanup.reached()) => {}
            }
            let error = wait_for("request task", asking)
                .await
                .expect("the request task")
                .expect_err("the old generation stopped");
            expect_stopped(error);
            assert!(database_exists(&name).await, "{name} was dropped early");
            assert_keys_exist(&key_dir);

            // Cancel close mid-cleanup; CleanupParts::drop must resume and signal `closed()`.
            drop(closing);
            wait_for("cancelled cleanup", transport.closed()).await;
        } else {
            wait_for("close to finish", closing)
                .await
                .expect("closed cleanly");
            let error = wait_for("request task", asking)
                .await
                .expect("the request task")
                .expect_err("the old generation stopped");
            expect_stopped(error);
        }
        assert!(!database_exists(&name).await, "{name} was left behind");
        assert!(!key_dir.exists(), "the key directory was left behind");
        assert!(service.upgrade().is_none(), "the old service was retained");
        let error = transport
            .send(missing_route())
            .await
            .expect_err("the service is closed");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }

    // 2. A close after a cancelled restart resumes the same detached-erasure drain and waits
    // for it to complete before dropping the database, keys, and service.
    {
        let clock = Arc::new(TestClock::new(START_MS));
        let Some(mut dispatch) = dispatch(clock.clone()).await else {
            return;
        };
        let identity = IdentityKey::from_secret([7; 32]);
        let (client, created) = enrolled_client(&dispatch, clock, &identity).await;
        let transport = dispatch.transport();
        let service = transport.service_weak().await.expect("a service");
        let name = dispatch.database_name().to_owned();
        let key_dir = dispatch.key_directory().expect("a key directory");
        let pause = dispatch.pause_next_erase_attempt().await.expect("a pause");
        let running = transport.pause_next_request();
        let mut erasing = tokio::spawn(async move { client.erase(Some(created), None).await });
        wait_erasure_attempt(&running, &pause, &mut erasing).await;

        let mut restarting = Box::pin(dispatch.restart());
        tokio::select! {
            result = &mut restarting => panic!("restart crossed the paused erasure: {result:?}"),
            _ = wait_for("request tasks to end", transport.draining()) => {}
        }
        assert!(!transport.has_drained(), "the erasure is still paused");
        drop(restarting);

        let cleanup = transport.pause_next_cleanup();
        let closing = tokio::spawn(async move { dispatch.close().await });
        let error = transport
            .send(missing_route())
            .await
            .expect_err("admission stayed closed");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
        assert!(!transport.has_drained(), "the erasure is still paused");
        assert!(!closing.is_finished(), "close crossed the paused erasure");
        assert!(database_exists(&name).await, "{name} was dropped early");
        assert_keys_exist(&key_dir);
        pause.release();
        wait_drained(&transport).await;
        assert!(transport.has_drained());
        wait_for("cleanup to start", cleanup.reached()).await;
        assert_keys_exist(&key_dir);
        assert_erasure_completed(&key_dir, &identity);
        assert!(database_exists(&name).await, "{name} was dropped early");
        cleanup.release();

        let error = wait_for("erasure task", erasing)
            .await
            .expect("the erasure task")
            .expect_err("the old generation stopped");
        expect_client_stopped(error);
        wait_for("close task", closing)
            .await
            .expect("the close task")
            .expect("closed");
        assert!(!database_exists(&name).await, "{name} was left behind");
        assert!(!key_dir.exists(), "the key directory was left behind");
        assert!(service.upgrade().is_none(), "the old service was retained");
        let error = transport
            .send(missing_route())
            .await
            .expect_err("the service is closed");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }

    // 3. A direct close (without a prior cancelled restart) waits for detached erasure work
    // after request tasks finish, and only drops the database and keys once it completes.
    {
        let clock = Arc::new(TestClock::new(START_MS));
        let Some(dispatch) = dispatch(clock.clone()).await else {
            return;
        };
        let identity = IdentityKey::from_secret([7; 32]);
        let (client, created) = enrolled_client(&dispatch, clock, &identity).await;
        let transport = dispatch.transport();
        let service = transport.service_weak().await.expect("a service");
        let name = dispatch.database_name().to_owned();
        let key_dir = dispatch.key_directory().expect("a key directory");
        let pause = dispatch.pause_next_erase_attempt().await.expect("a pause");
        let running = transport.pause_next_request();
        let mut erasing = tokio::spawn(async move { client.erase(Some(created), None).await });
        wait_erasure_attempt(&running, &pause, &mut erasing).await;

        let cleanup = transport.pause_next_cleanup();
        let mut closing = tokio::spawn(async move { dispatch.close().await });
        tokio::select! {
            result = &mut closing => panic!("close crossed the detached erasure: {result:?}"),
            _ = wait_for("request tasks to end", transport.draining()) => {}
        }
        assert!(!transport.has_drained(), "the erasure is still paused");
        assert!(database_exists(&name).await, "{name} was dropped early");
        assert_keys_exist(&key_dir);
        pause.release();
        wait_drained(&transport).await;
        assert!(transport.has_drained());
        wait_for("cleanup to start", cleanup.reached()).await;
        assert_keys_exist(&key_dir);
        assert_erasure_completed(&key_dir, &identity);
        assert!(database_exists(&name).await, "{name} was dropped early");
        cleanup.release();

        let error = wait_for("erasure task", erasing)
            .await
            .expect("the erasure task")
            .expect_err("the old generation stopped");
        expect_client_stopped(error);
        wait_for("close task", closing)
            .await
            .expect("the close task")
            .expect("closed");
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

/// Dropping a dispatch (both with retained transport and detached erasure after restart, and
/// during panic unwinding) drains detached work before cleanup and releases database, keys,
/// and service.
#[tokio::test]
async fn test_service_drop_drains_detached_erasure_and_panic_unwind_cleans_up() {
    // 1. Drop after a restart clears the drain latch and drains detached erasure before
    // dropping the database and keys while a transport remains held.
    {
        let clock = Arc::new(TestClock::new(START_MS));
        let Some(mut dispatch) = dispatch(clock.clone()).await else {
            return;
        };
        let identity = IdentityKey::from_secret([7; 32]);
        let (client, created) = enrolled_client(&dispatch, clock, &identity).await;
        let transport = dispatch.transport();
        wait_for("first restart", dispatch.restart())
            .await
            .expect("the first restart");
        wait_drained(&transport).await;
        assert!(transport.has_drained());
        let service = transport.service_weak().await.expect("a service");
        let key_dir = dispatch.key_directory().expect("a key directory");
        let pause = dispatch.pause_next_erase_attempt().await.expect("a pause");
        let running = transport.pause_next_request();
        let mut erasing = tokio::spawn(async move { client.erase(Some(created), None).await });
        wait_erasure_attempt(&running, &pause, &mut erasing).await;

        let name = dispatch.database_name().to_owned();
        let cleanup = transport.pause_next_cleanup();
        drop(dispatch);
        wait_for("request tasks to end", transport.draining()).await;
        assert!(
            !transport.has_drained(),
            "drop left the restarted generation drained"
        );
        assert!(database_exists(&name).await, "{name} was dropped early");
        let error = transport
            .send(missing_route())
            .await
            .expect_err("drop closed admission");
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
        assert_keys_exist(&key_dir);
        pause.release();
        wait_drained(&transport).await;
        assert!(transport.has_drained());
        wait_for("cleanup to start", cleanup.reached()).await;
        assert_keys_exist(&key_dir);
        assert_erasure_completed(&key_dir, &identity);
        assert!(database_exists(&name).await, "{name} was dropped early");
        cleanup.release();

        let error = wait_for("erasure task", erasing)
            .await
            .expect("the erasure task")
            .expect_err("the old generation stopped");
        expect_client_stopped(error);
        wait_for("closed", transport.closed()).await;
        assert!(!database_exists(&name).await, "{name} was left behind");
        assert!(!key_dir.exists(), "the key directory was left behind");
        assert!(service.upgrade().is_none(), "the old service was retained");
    }

    // 2. Dropping during panic unwinding leaves no database, keys, or service behind.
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
