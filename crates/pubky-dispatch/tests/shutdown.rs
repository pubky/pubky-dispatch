//! The executable's stop on `SIGTERM`: it drains and exits 0, and a request whose body never
//! comes doesn't hold it past the shutdown deadline, after which it exits 1
//! (docs/configuration.md, "Running"). Each test runs the built binary on a test database;
//! set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see `store::testing`.
#![cfg(unix)]
// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use pubky_dispatch::store::{
    DatabaseConfig,
    testing::{TEST_DATABASE_URL_ENV, TestDatabase, TestDatabaseError, test_config},
};
use sqlx::Connection;

/// The database waits the binary runs with, small so the deadline is short.
const LOCK_TIMEOUT_MS: u64 = 100;
const ACQUIRE_TIMEOUT_MS: u64 = 100;
/// The deadline those give: the longest feed wait, 25 seconds, plus 5, plus 4 lock waits and
/// 6 connection waits.
const DEADLINE: Duration = Duration::from_millis(30_000 + 4 * 100 + 6 * 100);

/// A test database, or `None` when the test is skipped.
async fn database() -> Option<TestDatabase> {
    match TestDatabase::create(&test_config()).await {
        Ok(db) => Some(db),
        Err(TestDatabaseError::Skipped) => None,
        Err(error) => panic!("test database: {error}"),
    }
}

/// The URL of the test database `name`, on the server the test URL names.
fn database_url(name: &str) -> String {
    let base = std::env::var(TEST_DATABASE_URL_ENV).expect("test database URL");
    let (main, query) = match base.split_once('?') {
        Some((main, query)) => (main.to_string(), format!("?{query}")),
        None => (base.clone(), String::new()),
    };
    let authority = main.find("://").expect("a URL") + 3;
    let server = match main[authority..].find('/') {
        Some(path) => &main[..authority + path],
        None => main.as_str(),
    };
    format!("{server}/{name}{query}")
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .expect("bind")
        .local_addr()
        .expect("address")
        .port()
}

/// The binary, serving on a test database and a fresh key store.
struct Running {
    child: Child,
    api_port: u16,
    dir: tempfile::TempDir,
}

impl Running {
    fn start(db: &TestDatabase) -> Self {
        let mut running = Self::spawn(db);
        running.wait_until_serving();
        running
    }

    /// Start the binary, without waiting for it to serve.
    fn spawn(db: &TestDatabase) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let api_port = free_port();
        let admin_port = free_port();
        let database = DatabaseConfig {
            lock_timeout_ms: LOCK_TIMEOUT_MS,
            acquire_timeout_ms: ACQUIRE_TIMEOUT_MS,
            ..test_config()
        };
        let config = format!(
            "[server]\nlisten = \"127.0.0.1:{api_port}\"\norigin = \"https://dispatch.test\"\n\
             [admin]\nlisten = \"127.0.0.1:{admin_port}\"\n\
             [keys]\npath = \"{keys}\"\n\
             [database]\nmigrate_on_start = false\nmax_connections = {max}\n\
             snapshot_readers = {readers}\nlock_timeout_ms = {lock}\nacquire_timeout_ms = {acquire}\n\
             [trusted_time]\nrequired = false\n",
            keys = dir.path().join("keys").display(),
            max = database.max_connections,
            readers = database.snapshot_readers,
            lock = database.lock_timeout_ms,
            acquire = database.acquire_timeout_ms,
        );
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, config).expect("config");
        let log = std::fs::File::create(dir.path().join("log")).expect("log file");
        let child = Command::new(env!("CARGO_BIN_EXE_pubky-dispatch"))
            .arg("--config")
            .arg(&config_path)
            .env("PUBKY_DISPATCH_DATABASE_URL", database_url(db.name()))
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("log file"))
            .stderr(log)
            .spawn()
            .expect("start the binary");
        Self {
            child,
            api_port,
            dir,
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }

    fn wait_until_serving(&mut self) {
        let until = Instant::now() + Duration::from_secs(60);
        while TcpStream::connect(("127.0.0.1", self.api_port)).is_err() {
            if let Some(status) = self.child.try_wait().expect("status") {
                panic!("the binary exited at start, {status}: {}", self.log());
            }
            assert!(Instant::now() < until, "not serving: {}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Send `SIGTERM`, and wait at most `wait` for the exit: its status and how long it took.
    fn terminate(&mut self, wait: Duration) -> (ExitStatus, Duration) {
        let sent = Instant::now();
        let killed = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(killed.success());
        loop {
            if let Some(status) = self.child.try_wait().expect("status") {
                return (status, sent.elapsed());
            }
            if sent.elapsed() > wait {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("still running {wait:?} after SIGTERM: {}", self.log());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn test_shutdown_drains_and_exits_cleanly() {
    let Some(db) = database().await else { return };
    let mut running = Running::start(&db);
    let (status, took) = running.terminate(Duration::from_secs(20));
    assert_eq!(status.code(), Some(0), "{}", running.log());
    assert!(took < DEADLINE, "{took:?}");
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_shutdown_deadline_ends_a_stalled_request() {
    // A client sends a request's head, waits for the service to ask for the body, and never
    // sends it. Graceful shutdown waits for that request; the deadline, counted from the
    // signal, ends the process with status 1.
    let Some(db) = database().await else { return };
    let mut running = Running::start(&db);
    let mut client = TcpStream::connect(("127.0.0.1", running.api_port)).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    client
        .write_all(
            b"POST /v1/enroll HTTP/1.1\r\nHost: dispatch.test\r\nContent-Length: 1\r\n\
              Expect: 100-continue\r\n\r\n",
        )
        .expect("request head");
    // The service reads the body, and so answers `100 Continue`: the request is under way.
    let mut answer = Vec::new();
    let mut byte = [0u8; 1];
    while !answer.ends_with(b"\r\n\r\n") {
        let read = client
            .read(&mut byte)
            .expect("the service asks for the body");
        assert_eq!(read, 1, "{}", String::from_utf8_lossy(&answer));
        answer.push(byte[0]);
    }
    assert!(
        answer.starts_with(b"HTTP/1.1 100"),
        "{}",
        String::from_utf8_lossy(&answer)
    );

    let (status, took) = running.terminate(DEADLINE + Duration::from_secs(20));
    assert_eq!(status.code(), Some(1), "{}", running.log());
    assert!(
        took >= DEADLINE - Duration::from_millis(500),
        "exited before the deadline, {took:?}: {}",
        running.log()
    );
    assert!(took < DEADLINE + Duration::from_secs(10), "{took:?}");
    assert!(
        running.log().contains("graceful shutdown timed out"),
        "{}",
        running.log()
    );
    drop(client);
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_shutdown_deadline_ends_a_stalled_start() {
    // Startup waits on a table another session holds locked, before any listener is up. The
    // signal still starts the deadline, which ends the process with status 1.
    let Some(db) = database().await else { return };
    let mut holder = sqlx::PgConnection::connect_with(db.options())
        .await
        .expect("connection");
    let mut held = holder.begin().await.expect("begin");
    sqlx::query("LOCK TABLE erasure_outcomes IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await
        .expect("lock");
    let mut running = Running::spawn(&db);
    let mut watcher = sqlx::PgConnection::connect_with(db.options())
        .await
        .expect("connection");
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks \
             WHERE relation = 'erasure_outcomes'::regclass AND NOT granted",
        )
        .fetch_one(&mut watcher)
        .await
        .expect("locks");
        if waiting > 0 {
            break;
        }
        if let Some(status) = running.child.try_wait().expect("status") {
            panic!("the binary exited at start, {status}: {}", running.log());
        }
        assert!(
            Instant::now() < until,
            "startup never waited: {}",
            running.log()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let (status, took) = running.terminate(DEADLINE + Duration::from_secs(20));
    assert_eq!(status.code(), Some(1), "{}", running.log());
    assert!(took >= DEADLINE - Duration::from_millis(500), "{took:?}");
    assert!(took < DEADLINE + Duration::from_secs(10), "{took:?}");
    held.rollback().await.expect("rollback");
    drop(holder);
    drop(watcher);
    drop(running);
    db.drop_database().await.expect("drop");
}
