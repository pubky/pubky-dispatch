//! The executable as it runs: its readiness follows the mark store (docs/configuration.md,
//! "Starting the mark store"), and on `SIGTERM` it drains and exits 0, and a request whose body never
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

/// The database waits the binary runs with, small so the deadline is short. A connection gets
/// long enough on a busy machine: a start that has none by then ends the binary.
const LOCK_TIMEOUT_MS: u64 = 100;
const ACQUIRE_TIMEOUT_MS: u64 = 2_000;
/// The deadline those give: the longest feed wait, 25 seconds, plus 5, plus 4 lock waits and
/// 6 connection waits.
const DEADLINE: Duration =
    Duration::from_millis(30_000 + 4 * LOCK_TIMEOUT_MS + 6 * ACQUIRE_TIMEOUT_MS);

/// A test database, or `None` when the test is skipped.
async fn database() -> Option<TestDatabase> {
    match TestDatabase::create(&test_config()).await {
        Ok(db) => Some(db),
        Err(TestDatabaseError::Skipped) => None,
        Err(error) => panic!("test database: {error}"),
    }
}

/// The URL of the test database `name`, on the server `base` names, with `base`'s other
/// parameters: a `dbname` parameter, however it is encoded, would name another database, so
/// it is left out.
fn child_database_url(base: &str, name: &str) -> String {
    let mut url = url::Url::parse(base).expect("a database URL");
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "dbname")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.set_path(&format!("/{name}"));
    url.set_query(None);
    if !kept.is_empty() {
        url.query_pairs_mut().extend_pairs(kept);
    }
    url.into()
}

fn database_url(name: &str) -> String {
    let base = std::env::var(TEST_DATABASE_URL_ENV).expect("test database URL");
    child_database_url(&base, name)
}

/// `url`, sent to the relay on `port` in plain text, so the relay can read it.
fn through_relay(url: &str, port: u16) -> String {
    let mut url = url::Url::parse(url).expect("a database URL");
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| !["sslmode", "host", "hostaddr", "port"].contains(&key.as_ref()))
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.set_host(Some("127.0.0.1")).expect("host");
    url.set_port(Some(port)).expect("port");
    url.set_query(None);
    url.query_pairs_mut()
        .extend_pairs(kept)
        .append_pair("sslmode", "disable");
    url.into()
}

/// A relay to the test database server that counts the `LISTEN` commands sent through it,
/// `UNLISTEN` aside, and, when asked to, holds back the first one: `held` is notified when it
/// arrives, and it goes on once `release` is.
struct ListenRelay {
    port: u16,
    listens: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    held: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Arc<tokio::sync::Notify>,
}

impl ListenRelay {
    fn listens(&self) -> usize {
        self.listens.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The `LISTEN` commands in `bytes`, `UNLISTEN` aside, that end past `seen`: the bytes before
/// it were counted with the read before.
fn listens_in(bytes: &[u8], seen: usize) -> usize {
    bytes
        .windows(6)
        .enumerate()
        .filter(|(at, word)| {
            *word == b"LISTEN" && at + 6 > seen && (*at == 0 || bytes[at - 1] != b'N')
        })
        .count()
}

async fn listen_relay(hold_first: bool) -> ListenRelay {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let base = std::env::var(TEST_DATABASE_URL_ENV).expect("test database URL");
    let base = url::Url::parse(&base).expect("a database URL");
    let server = (
        base.host_str().expect("a database host").to_string(),
        base.port().unwrap_or(5432),
    );
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = relay.local_addr().expect("address").port();
    let listens = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let armed = Arc::new(AtomicBool::new(hold_first));
    let (counted, on_held, on_release) = (listens.clone(), held.clone(), release.clone());
    tokio::spawn(async move {
        while let Ok((client, _)) = relay.accept().await {
            let server = server.clone();
            let (counted, on_held, on_release, armed) = (
                counted.clone(),
                on_held.clone(),
                on_release.clone(),
                armed.clone(),
            );
            tokio::spawn(async move {
                let Ok(upstream) =
                    tokio::net::TcpStream::connect((server.0.as_str(), server.1)).await
                else {
                    return;
                };
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = upstream.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
                });
                let mut buffer = vec![0u8; 16 * 1024];
                // The last bytes of the read before, so a command split across reads is seen.
                let mut tail: Vec<u8> = Vec::new();
                loop {
                    let read = match from_client.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => read,
                    };
                    let seen = tail.len();
                    tail.extend_from_slice(&buffer[..read]);
                    let found = listens_in(&tail, seen);
                    tail.drain(..tail.len().saturating_sub(7));
                    if found > 0 {
                        counted.fetch_add(found, Ordering::SeqCst);
                        if armed.swap(false, Ordering::SeqCst) {
                            on_held.notify_one();
                            on_release.notified().await;
                        }
                    }
                    if to_server.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    ListenRelay {
        port,
        listens,
        held,
        release,
    }
}

/// The API and admin ports the binary logged, once it logged both; the API port is 0 when it
/// logged that the API is off.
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
            Some("no server.origin: the API listener is off") => api = Some(0),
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
    /// It reaches the database through the relay on this port, when set.
    relay_port: Option<u16>,
    /// It has a `server.origin`, so it serves the API.
    origin: bool,
    /// What its `accounts/` holds before it starts, when there is one: directories by a
    /// trailing `/`, and files with their content.
    accounts: Option<&'static [(&'static str, &'static str)]>,
}

const DEFAULT: Options = Options {
    log_filter: "info",
    piped_stdout: false,
    worker_threads: None,
    relay_port: None,
    origin: true,
    accounts: None,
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
        Self::start_with(db, &DEFAULT)
    }

    fn start_with(db: &TestDatabase, options: &Options) -> Self {
        let mut running = Self::spawn(db, options);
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
            "[server]\nlisten = \"127.0.0.1:0\"\n{origin}\
             [admin]\nlisten = \"127.0.0.1:0\"\n\
             [log]\nformat = \"json\"\n\
             [keys]\npath = \"{keys}\"\n\
             [database]\nmigrate_on_start = false\nmax_connections = {max}\n\
             snapshot_readers = {readers}\nlock_timeout_ms = {lock}\nacquire_timeout_ms = {acquire}\n\
             [trusted_time]\nrequired = false\n",
            origin = if options.origin {
                "origin = \"https://dispatch.test\"\n"
            } else {
                ""
            },
            keys = dir.path().join("keys").display(),
            max = database.max_connections,
            readers = database.snapshot_readers,
            lock = database.lock_timeout_ms,
            acquire = database.acquire_timeout_ms,
        );
        if let Some(entries) = options.accounts {
            let accounts = dir.path().join("keys/accounts");
            std::fs::create_dir_all(&accounts).expect("accounts/");
            for (name, content) in entries {
                match name.strip_suffix('/') {
                    Some(dir) => std::fs::create_dir(accounts.join(dir)),
                    None => std::fs::write(accounts.join(name), content),
                }
                .expect("an entry");
            }
        }
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, config).expect("config");
        let log = std::fs::File::create(dir.path().join("log")).expect("log file");
        let mut command = Command::new(env!("CARGO_BIN_EXE_pubky-dispatch"));
        command
            .arg("--config")
            .arg(&config_path)
            .env(
                "PUBKY_DISPATCH_DATABASE_URL",
                match options.relay_port {
                    Some(port) => through_relay(&database_url(db.name()), port),
                    None => database_url(db.name()),
                },
            )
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

    /// Read the piped log until the binary serves, at most 60 seconds, and keep the pipe
    /// open, unread from then on.
    fn wait_until_serving_piped(&mut self) -> std::process::ChildStdout {
        let stdout = self.child.stdout.take().expect("piped stdout");
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let (served, wait_served) = std::sync::mpsc::channel();
        let log = captured.clone();
        std::thread::spawn(move || {
            let mut lines = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match std::io::BufRead::read_line(&mut lines, &mut line) {
                    Ok(read) if read > 0 => {}
                    _ => return,
                }
                let Ok(mut log) = log.lock() else { return };
                log.push_str(&line);
                if let Some(ports) = logged_ports(&log) {
                    let _ = served.send((ports, lines.into_inner()));
                    return;
                }
            }
        });
        match wait_served.recv_timeout(Duration::from_secs(60)) {
            Ok(((api, admin), stdout)) => {
                (self.api_port, self.admin_port) = (api, admin);
                stdout
            }
            Err(_) => {
                let stdout = captured.lock().map(|log| log.clone()).unwrap_or_default();
                panic!("not serving: {stdout} {}", self.log())
            }
        }
    }

    /// Wait at most 60 seconds until the log holds `text`.
    async fn wait_for_log(&mut self, text: &str) {
        let until = Instant::now() + Duration::from_secs(60);
        while !self.log().contains(text) {
            if let Some(status) = self.child.try_wait().expect("status") {
                panic!("the binary exited, {status}: {}", self.log());
            }
            assert!(
                Instant::now() < until,
                "never logged {text}: {}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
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
async fn start_on_a_held_table(
    db: &TestDatabase,
    options: &Options,
) -> (sqlx::PgConnection, Running) {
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
    let mut running = Running::spawn(db, options);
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

/// The whole answer to `GET path` on the operator listener.
fn admin_get(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("the admin listener");
    let request = format!("GET {path} HTTP/1.1\r\nHost: admin\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("request");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("answer");
    answer
}

#[tokio::test]
async fn test_readiness_fails_while_the_mark_store_is_away() {
    let Some(db) = database().await else {
        return;
    };
    let running = Running::start(&db);
    let ready = || admin_get(running.admin_port, "/health/ready");
    let keys = running.dir.path().join("keys");
    let answer = ready();
    assert!(
        answer.starts_with("HTTP/1.1 200"),
        "a new service: {answer}"
    );
    assert!(answer.contains("\"marks\":\"ok\""), "{answer}");

    std::fs::rename(keys.join("accounts"), keys.join("away")).expect("unmount");
    let missing = ready();
    assert!(
        missing.starts_with("HTTP/1.1 503"),
        "no accounts/: {missing}"
    );
    std::fs::create_dir(keys.join("accounts")).expect("an empty mount point");
    let answer = ready();
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert!(answer.contains("\"database\":\"ok\""), "{answer}");
    assert!(answer.contains("accounts/ can't be read"), "{answer}");
    let live = admin_get(running.admin_port, "/health/live");
    assert!(live.starts_with("HTTP/1.1 200"), "{live}");

    std::fs::remove_dir(keys.join("accounts")).expect("remove");
    std::fs::rename(keys.join("away"), keys.join("accounts")).expect("mount");
    let answer = ready();
    assert!(
        answer.starts_with("HTTP/1.1 200"),
        "the store is back: {answer}"
    );
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_start_without_an_origin_makes_the_mark_store_on_a_new_volume() {
    let Some(db) = database().await else {
        return;
    };
    let options = Options {
        origin: false,
        accounts: Some(&[("lost+found/", "")]),
        ..DEFAULT
    };
    let running = Running::start_with(&db, &options);
    let answer = admin_get(running.admin_port, "/health/ready");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("\"marks\":\"ok\""), "{answer}");
    assert!(running.dir.path().join("keys/accounts/store-id").exists());
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_start_logs_why_the_mark_store_cannot_be_read() {
    let Some(db) = database().await else {
        return;
    };
    let options = Options {
        accounts: Some(&[
            ("marks/", ""),
            ("retired/", ""),
            ("erasures/", ""),
            ("erasure-attempts/", ""),
            ("store-id", "not an identity"),
        ]),
        ..DEFAULT
    };
    let running = Running::start_with(&db, &options);
    let log = running.log();
    let line = log
        .lines()
        .find(|line| line.contains("none is made"))
        .unwrap_or_else(|| panic!("no reason logged: {log}"));
    assert!(line.contains("store-id isn't 16 bytes in hex"), "{line}");
    let answer = admin_get(running.admin_port, "/health/ready");
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn test_start_refuses_a_database_made_by_an_earlier_schema_without_migrating() {
    // The binary runs here with `migrate_on_start = false`. On a database the build before
    // created it still checks the schema, logs why and exits 1 before it serves anything
    // (docs/known-issues.md, "Stores and backups"); on this build's it serves, as
    // `test_shutdown_drains_and_exits_cleanly` shows.
    let Some(db) = database().await else { return };
    db.make_earlier_schema().await.expect("the earlier schema");
    let mut running = Running::spawn(&db, &DEFAULT);
    let (status, _) = running.wait_for_exit(Instant::now(), Duration::from_secs(60));
    let log = running.log();
    assert_eq!(status.code(), Some(1), "{log}");
    assert!(log.contains("the service stopped"), "{log}");
    assert!(
        log.contains("migration: migration 1 was previously applied but has been modified"),
        "{log}"
    );
    assert!(!log.contains("serving the API"), "{log}");
    assert!(!log.contains("pubky-dispatch started"), "{log}");
    drop(running);
    db.drop_database().await.expect("drop");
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
    let (mut holder, mut running) = start_on_a_held_table(&db, &DEFAULT).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_shutdown_stop_during_startup_binds_no_listener() {
    // The signal comes while startup waits; then startup can go on. It stops instead of
    // opening the change listener's connection or binding a listener, and the stop is clean.
    let Some(db) = database().await else { return };
    let relay = listen_relay(false).await;
    let (mut holder, mut running) = start_on_a_held_table(
        &db,
        &Options {
            relay_port: Some(relay.port),
            ..DEFAULT
        },
    )
    .await;
    let sent = running.send_terminate();
    running.wait_for_log("shutting down").await;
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
    assert_eq!(relay.listens(), 0, "{log}");
    drop(holder);
    drop(running);
    db.drop_database().await.expect("drop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_shutdown_stop_while_listening_for_changes_binds_no_listener() {
    // The signal comes while startup waits on the change notifications' `LISTEN`, its last
    // wait; then the `LISTEN` goes on. Startup stops instead of binding a listener.
    let Some(db) = database().await else { return };
    let hold = listen_relay(true).await;
    let mut running = Running::spawn(
        &db,
        &Options {
            relay_port: Some(hold.port),
            ..DEFAULT
        },
    );
    tokio::time::timeout(Duration::from_secs(60), hold.held.notified())
        .await
        .unwrap_or_else(|_| panic!("startup never listened: {}", running.log()));
    let sent = running.send_terminate();
    running.wait_for_log("shutting down").await;
    hold.release.notify_one();
    let (status, _) = running.wait_for_exit(sent, DEADLINE + Duration::from_secs(20));
    assert_eq!(status.code(), Some(0), "{}", running.log());
    let log = running.log();
    assert!(!log.contains("serving the API"), "{log}");
    assert!(!log.contains("pubky-dispatch started"), "{log}");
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
            ..DEFAULT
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
fn test_shutdown_relay_counts_listen_split_across_reads_and_not_unlisten() {
    let query = b"Q\0\0\0\x1fLISTEN \"changes\"\0";
    assert_eq!(listens_in(query, 0), 1);
    // Split across two reads, with the last 7 bytes of the first kept: counted once.
    let (first, second) = query.split_at(9);
    assert_eq!(listens_in(first, 0), 0);
    let kept = &first[first.len() - 7..];
    let joined = [kept, second].concat();
    assert_eq!(listens_in(&joined, kept.len()), 1);
    // Counted with the first read, not again with the bytes kept from it.
    assert_eq!(listens_in(b"\x1fLISTEN", 7), 0);
    assert_eq!(listens_in(b"Q\0\0\0\x0eUNLISTEN *\0", 0), 0);
}

#[test]
fn test_shutdown_child_database_url_names_the_test_database() {
    for base in [
        "postgres://user:secret@db:5432/main",
        "postgres://user:secret@db:5432/main?dbname=other",
        "postgres://user@db/main?sslmode=disable&dbname=other&application_name=tests",
        "postgres://db?dbname=other",
        "postgres://db/main?db%6Eame=other",
        "postgres://localhost#local",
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
