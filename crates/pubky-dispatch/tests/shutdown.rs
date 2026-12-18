//! The executable's stop on `SIGTERM`: it drains and exits 0, and a request whose body never
//! comes, a startup that waits, or a stalled runtime doesn't hold it past the shutdown
//! deadline, after which it exits 1 (docs/configuration.md, "Running"). Each test runs the built binary on a test database;
//! set `PUBKY_DISPATCH_TEST_DATABASE_URL` to run them; see `store::testing`.
#![cfg(unix)]
// Test helpers fail the test on any error.
#![allow(clippy::expect_used, clippy::panic)]

use std::{
    io::{Read, Write},
    net::TcpStream,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use pubky_dispatch::{
    store::{
        DatabaseConfig,
        testing::{TEST_DATABASE_URL_ENV, TestDatabase, TestDatabaseError, test_config},
    },
    telemetry::LOG_FILTER_ENV,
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

/// The URL of the test database `name`, on the server `base` names, with `base`'s other
/// parameters: a `dbname` parameter would name another database, so it is left out.
fn child_database_url(base: &str, name: &str) -> String {
    let (main, query) = base.split_once('?').unwrap_or((base, ""));
    let authority = main.find("://").expect("a URL") + 3;
    let server = match main[authority..].find('/') {
        Some(path) => &main[..authority + path],
        None => main,
    };
    let query: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && pair.split('=').next() != Some("dbname"))
        .collect();
    if query.is_empty() {
        format!("{server}/{name}")
    } else {
        format!("{server}/{name}?{}", query.join("&"))
    }
}

fn database_url(name: &str) -> String {
    let base = std::env::var(TEST_DATABASE_URL_ENV).expect("test database URL");
    child_database_url(&base, name)
}

/// The API and admin ports the binary logged, once it logged both.
fn logged_ports(log: &str) -> Option<(u16, u16)> {
    let port = |line: &serde_json::Value, field: &str| {
        line.get(field)?
            .as_str()?
            .parse::<std::net::SocketAddr>()
            .ok()
            .map(|address| address.port())
    };
    let (mut api, mut admin) = (None, None);
    for line in log.lines() {
        let Ok(line) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        match line.get("message").and_then(|message| message.as_str()) {
            Some("serving the API") => api = port(&line, "api"),
            Some("pubky-dispatch started") => admin = port(&line, "admin"),
            _ => {}
        }
    }
    Some((api?, admin?))
}

/// How the binary runs.
struct Options {
    /// The log filter, set explicitly so the caller's environment doesn't change it.
    log_filter: &'static str,
    /// Its standard output, the log, goes to a pipe the test reads, not to the log file.
    piped_stdout: bool,
    /// Its runtime's worker threads, when set.
    worker_threads: Option<usize>,
}

const DEFAULT: Options = Options {
    log_filter: "info",
    piped_stdout: false,
    worker_threads: None,
};

/// The binary, serving on a test database and a fresh key store.
struct Running {
    child: Child,
    api_port: u16,
    admin_port: u16,
    dir: tempfile::TempDir,
}

impl Running {
    fn start(db: &TestDatabase) -> Self {
        let mut running = Self::spawn(db, &DEFAULT);
        running.wait_until_serving();
        running
    }

    /// Start the binary, without waiting for it to serve. It binds ports the system picks,
    /// and logs them.
    fn spawn(db: &TestDatabase, options: &Options) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let database = DatabaseConfig {
            lock_timeout_ms: LOCK_TIMEOUT_MS,
            acquire_timeout_ms: ACQUIRE_TIMEOUT_MS,
            ..test_config()
        };
        let config = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\norigin = \"https://dispatch.test\"\n\
             [admin]\nlisten = \"127.0.0.1:0\"\n\
             [log]\nformat = \"json\"\n\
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
        let mut command = Command::new(env!("CARGO_BIN_EXE_pubky-dispatch"));
        command
            .arg("--config")
            .arg(&config_path)
            .env("PUBKY_DISPATCH_DATABASE_URL", database_url(db.name()))
            .env(LOG_FILTER_ENV, options.log_filter)
            .stdin(Stdio::null());
        if options.piped_stdout {
            command.stdout(Stdio::piped());
        } else {
            command.stdout(log.try_clone().expect("log file"));
        }
        if let Some(threads) = options.worker_threads {
            command.env("TOKIO_WORKER_THREADS", threads.to_string());
        }
        let child = command.stderr(log).spawn().expect("start the binary");
        Self {
            child,
            api_port: 0,
            admin_port: 0,
            dir,
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }

    fn wait_until_serving(&mut self) {
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some((api, admin)) = logged_ports(&self.log()) {
                (self.api_port, self.admin_port) = (api, admin);
                return;
            }
            if let Some(status) = self.child.try_wait().expect("status") {
                panic!("the binary exited at start, {status}: {}", self.log());
            }
            assert!(Instant::now() < until, "not serving: {}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Read the piped log until the binary serves, and keep the pipe open, unread from then on.
    fn wait_until_serving_piped(&mut self) -> std::process::ChildStdout {
        let stdout = self.child.stdout.take().expect("piped stdout");
        let mut lines = std::io::BufReader::new(stdout);
        let mut log = String::new();
        loop {
            let read = std::io::BufRead::read_line(&mut lines, &mut log).expect("log");
            assert!(read > 0, "the binary closed its log: {log} {}", self.log());
            if let Some((api, admin)) = logged_ports(&log) {
                (self.api_port, self.admin_port) = (api, admin);
                return lines.into_inner();
            }
        }
    }

    /// Send `SIGTERM`, and wait at most `wait` for the exit: its status and how long it took.
    fn terminate(&mut self, wait: Duration) -> (ExitStatus, Duration) {
        let sent = self.send_terminate();
        self.wait_for_exit(sent, wait)
    }

    /// Send `SIGTERM`: when it was sent.
    fn send_terminate(&self) -> Instant {
        let sent = Instant::now();
        let killed = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(killed.success());
        sent
    }

    /// Wait at most `wait` after `sent` for the exit: its status and how long it took.
    fn wait_for_exit(&mut self, sent: Instant, wait: Duration) -> (ExitStatus, Duration) {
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

/// Lock `erasure_outcomes` on a connection of its own, start the binary, and wait until its
/// startup waits on the lock, before any listener is up. `ROLLBACK` on the connection
/// releases it.
async fn start_on_a_held_table(db: &TestDatabase) -> (sqlx::PgConnection, Running) {
    let mut holder = sqlx::PgConnection::connect_with(db.options())
        .await
        .expect("connection");
    for statement in [
        "BEGIN",
        "LOCK TABLE erasure_outcomes IN ACCESS EXCLUSIVE MODE",
    ] {
        sqlx::query(statement)
            .execute(&mut holder)
            .await
            .expect("lock");
    }
    let mut running = Running::spawn(db, &DEFAULT);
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
            return (holder, running);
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
}

/// Whether the API answers a request, on a connection of its own, within 2 seconds.
fn answers(api_port: u16) -> bool {
    let wait = Duration::from_secs(2);
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], api_port));
    let Ok(mut client) = TcpStream::connect_timeout(&address, wait) else {
        return false;
    };
    client.set_read_timeout(Some(wait)).expect("read timeout");
    client.set_write_timeout(Some(wait)).expect("write timeout");
    let asked = client
        .write_all(b"GET /stall HTTP/1.1\r\nHost: dispatch.test\r\nConnection: close\r\n\r\n");
    let mut answer = Vec::new();
    asked.is_ok() && client.read_to_end(&mut answer).is_ok() && !answer.is_empty()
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
    let (mut holder, mut running) = start_on_a_held_table(&db).await;
    let (status, took) = running.terminate(DEADLINE + Duration::from_secs(20));
    assert_eq!(status.code(), Some(1), "{}", running.log());
    assert!(took >= DEADLINE - Duration::from_millis(500), "{took:?}");
    assert!(took < DEADLINE + Duration::from_secs(10), "{took:?}");
    sqlx::query("ROLLBACK")
        .execute(&mut holder)
        .await
        .expect("rollback");
    drop(holder);
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_shutdown_stop_during_startup_binds_no_listener() {
    // The signal comes while startup waits; then startup can go on. It stops instead of
    // binding a listener, and the stop is clean.
    let Some(db) = database().await else { return };
    let (mut holder, mut running) = start_on_a_held_table(&db).await;
    let sent = running.send_terminate();
    tokio::time::sleep(Duration::from_millis(300)).await;
    sqlx::query("ROLLBACK")
        .execute(&mut holder)
        .await
        .expect("rollback");
    let (status, _) = running.wait_for_exit(sent, DEADLINE + Duration::from_secs(20));
    assert_eq!(status.code(), Some(0), "{}", running.log());
    let log = running.log();
    assert!(log.contains("shutting down"), "{log}");
    assert!(!log.contains("serving the API"), "{log}");
    assert!(!log.contains("pubky-dispatch started"), "{log}");
    drop(holder);
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_shutdown_deadline_ends_a_stalled_runtime() {
    // The service runs on one worker thread and logs every request to a pipe nobody reads.
    // Once the pipe is full, the next log write blocks the worker, and the service stalls:
    // the signal is still heard, and the deadline, counted from it, ends the process with
    // status 1.
    let Some(db) = database().await else { return };
    let mut running = Running::spawn(
        &db,
        &Options {
            log_filter: "debug",
            piped_stdout: true,
            worker_threads: Some(1),
        },
    );
    let _unread = running.wait_until_serving_piped();
    let until = Instant::now() + Duration::from_secs(120);
    while answers(running.api_port) {
        assert!(Instant::now() < until, "the service never stalled");
    }
    let (status, took) = running.terminate(DEADLINE + Duration::from_secs(20));
    assert_eq!(status.code(), Some(1), "{}", running.log());
    assert!(took >= DEADLINE - Duration::from_millis(500), "{took:?}");
    assert!(took < DEADLINE + Duration::from_secs(10), "{took:?}");
    drop(running);
    db.drop_database().await.expect("drop");
}

#[test]
fn test_shutdown_child_database_url_names_the_test_database() {
    for base in [
        "postgres://user:secret@db:5432/main",
        "postgres://user:secret@db:5432/main?dbname=other",
        "postgres://user@db/main?sslmode=disable&dbname=other&application_name=tests",
        "postgres://db?dbname=other",
    ] {
        let url = child_database_url(base, "named");
        let options: sqlx::postgres::PgConnectOptions = url.parse().expect("a database URL");
        assert_eq!(options.get_database(), Some("named"), "{base}");
    }
    let url = child_database_url(
        "postgres://user@db/main?sslmode=disable&dbname=other&application_name=tests",
        "named",
    );
    assert_eq!(
        url,
        "postgres://user@db/named?sslmode=disable&application_name=tests"
    );
}
