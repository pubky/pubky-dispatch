//! The `pubky-dispatch` binary: runs the Pubky Dispatch service.

use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use clap::{Parser, Subcommand};
use pubky_dispatch::{
    admin::{self, AdminState},
    changes::ChangeListener,
    check_marks::{self, CheckOptions},
    config::Config,
    http,
    keys::{FileKeyStore, KeyStoreReadiness},
    limits::fixed,
    marks::MarkStoreReadiness,
    retire::{self, RetireOptions},
    service::Service,
    store::{DatabaseConfig, Store},
    telemetry,
    time::{SystemClock, TrustedTime, roughtime::RoughtimeSource},
};

/// Inbox and coordination service for Pubky identities.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// The configuration file. Without one, every setting takes its default.
    #[arg(long, short, env = "PUBKY_DISPATCH_CONFIG", global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the service (the default).
    Run,
    /// Check the configuration, and print it with every default written out.
    CheckConfig,
    /// Judge every account against its mark, and every mark without an account, reading only:
    /// prints JSON lines, and exits 2 when an account needs attention.
    CheckMarks {
        /// Read this database instead of the configured one, against the same key store.
        /// Prefer the variable when the URL holds a password: a command line is visible to
        /// other users of the host.
        #[arg(long, env = "PUBKY_DISPATCH_REPLICA_URL", hide_env_values = true)]
        replica: Option<String>,
        /// Report every account, not only those that need attention.
        #[arg(long)]
        all: bool,
    },
    /// Retire a generation of an identity, one-way, once no state at or past its mark can
    /// be brought back: its notice then says the loss is permanent. Only a failing account
    /// this service serves, or a lost identity, at a generation above 0; refused while the
    /// service runs on the key store. Prints a JSON line.
    Retire {
        /// The identity's Pubky ID.
        identity: String,
        /// Generation to retire for this identity. Use the generation selected by the account verdict.
        generation: u64,
    },
    /// Change the service key: make the next key and keep the current one as an earlier
    /// key, which answers the accounts that still name it. Refused while the service runs
    /// on the key store; run it again after a failure to finish the change. Prints a JSON
    /// line with the new key.
    ChangeServiceKey,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config = match &cli.config {
        Some(path) => Config::load(path),
        None => Ok(Config::default()),
    };
    let config = match config {
        Ok(config) => config,
        Err(error) => {
            eprintln!("pubky-dispatch: {error}");
            return ExitCode::FAILURE;
        }
    };
    match cli.command.unwrap_or(Command::Run) {
        Command::CheckConfig => match config.to_toml() {
            Ok(text) => {
                print!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("pubky-dispatch: writing the configuration: {error}");
                ExitCode::FAILURE
            }
        },
        Command::CheckMarks { replica, all } => {
            check_marks_command(&config, replica.as_deref(), all)
        }
        Command::Retire {
            identity,
            generation,
        } => retire_command(&config, &identity, generation),
        Command::ChangeServiceKey => change_service_key_command(&config),
        Command::Run => run(config),
    }
}

fn change_service_key_command(config: &Config) -> ExitCode {
    use std::io::Write;
    let changed = (|| -> Result<[u8; 32], Box<dyn std::error::Error>> {
        let key_dir = config
            .keys
            .path
            .clone()
            .ok_or("no key store: set keys.path")?;
        change_service_key(&key_dir)
    })();
    match changed {
        Ok(key) => {
            let line = format!(
                "{}\n",
                serde_json::json!({ "service_key": hex::encode(key) })
            );
            print!("{line}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "pubky-dispatch: change-service-key: {error}"
            );
            ExitCode::FAILURE
        }
    }
}

/// Change the key of the key store at `key_dir`, under its lock; the new public key. A
/// directory that doesn't exist is refused before the lock, which would make it.
fn change_service_key(key_dir: &std::path::Path) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if !key_dir.is_dir() {
        return Err(format!("no key store at {}", key_dir.display()).into());
    }
    let lock = FileKeyStore::lock_dir(key_dir)?;
    Ok(FileKeyStore::change_key(key_dir, &lock)?)
}

fn retire_command(config: &Config, identity: &str, generation: u64) -> ExitCode {
    use std::io::Write;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "pubky-dispatch: retire: starting the runtime: {error}"
            );
            return ExitCode::FAILURE;
        }
    };
    let retired = RetireOptions::from_config(config, identity, generation)
        .and_then(|options| runtime.block_on(retire::run(&options)))
        .and_then(|retired| retired.to_json_line());
    match retired {
        Ok(line) => {
            print!("{line}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "pubky-dispatch: retire: {error}");
            ExitCode::FAILURE
        }
    }
}

fn check_marks_command(config: &Config, replica: Option<&str>, all: bool) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("pubky-dispatch: check-marks: starting the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let report = CheckOptions::from_config(config, replica, all)
        .and_then(|options| runtime.block_on(check_marks::run(&options)))
        .and_then(|report| Ok((report.to_json_lines()?, report.needs_attention())));
    match report {
        Ok((text, attention)) => {
            print!("{text}");
            if attention {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("pubky-dispatch: check-marks: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(config: Config) -> ExitCode {
    if let Err(error) = telemetry::init_logs(&config.log) {
        eprintln!("pubky-dispatch: {error}");
        return ExitCode::FAILURE;
    }
    let deadline = ShutdownDeadline::new(graceful_shutdown_wait(&config.database));
    // Ctrl-C or SIGTERM starts the deadline, then stops every listener and the time sampler.
    // A thread of its own hears it, so a stalled service runtime can't keep the deadline from
    // starting; it listens before the service starts, so a stop during startup is bounded too.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    if let Err(error) = watch_stop_signal(deadline.clone(), stop) {
        tracing::error!(%error, "listening for the stop signal");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "starting the runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(serve(config, stopped));
    // The service stopped, on the signal or on an error: what is left, the runtime's
    // teardown and the last log lines included, is bounded too.
    deadline.start();
    if let Err(error) = &result {
        tracing::error!(error = %error, "the service stopped");
    }
    drop(runtime);
    let code = match result {
        Ok(()) => {
            tracing::info!("pubky-dispatch stopped");
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    };
    if !deadline.finish() {
        // The deadline passed first: its thread is ending the process, with
        // SHUTDOWN_TIMED_OUT_EXIT, and this one doesn't race it to another status.
        loop {
            std::thread::park();
        }
    }
    code
}

/// The exit status of a process whose stop outlasted its [`ShutdownDeadline`].
const SHUTDOWN_TIMED_OUT_EXIT: i32 = 1;

/// How long a timed-out stop waits for its log line before it exits: a full output pipe that
/// nobody reads can block the write.
const TIMED_OUT_LOG_WAIT: Duration = Duration::from_secs(1);

/// The states of a [`ShutdownDeadline`]: each of the last two is final.
const RUNNING: u8 = 0;
const FINISHED: u8 = 1;
const EXPIRED: u8 = 2;

/// The bound on stopping: from the stop signal, or from the service ending without one, the
/// process exits within `wait`, with [`SHUTDOWN_TIMED_OUT_EXIT`] if it is still running then.
/// A thread of its own enforces it, so no stalled connection, startup step, database call,
/// runtime teardown or blocked log write holds the process past it. Whichever comes first,
/// the deadline passing or [`ShutdownDeadline::finish`], decides the exit status.
#[derive(Clone)]
struct ShutdownDeadline {
    wait: Duration,
    started: Arc<std::sync::Once>,
    state: Arc<AtomicU8>,
}

impl ShutdownDeadline {
    fn new(wait: Duration) -> Self {
        Self {
            wait,
            started: Arc::new(std::sync::Once::new()),
            state: Arc::new(AtomicU8::new(RUNNING)),
        }
    }

    /// Start the deadline, once: a later call leaves it where the first one set it.
    fn start(&self) {
        let wait = self.wait;
        let state = self.state.clone();
        self.started.call_once(|| {
            let expire = state.clone();
            let watchdog = std::thread::Builder::new()
                .name("shutdown-deadline".into())
                .spawn(move || {
                    std::thread::sleep(wait);
                    if expire
                        .compare_exchange(RUNNING, EXPIRED, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        exit_timed_out(wait)
                    }
                });
            // Without its thread the deadline can't hold: stop now rather than unbounded.
            if watchdog.is_err()
                && state
                    .compare_exchange(RUNNING, EXPIRED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                exit_timed_out(Duration::ZERO);
            }
        });
    }

    /// Mark the stop finished, and disarm the deadline: true when it hadn't passed. When it
    /// had, the process is ending with [`SHUTDOWN_TIMED_OUT_EXIT`], and stays on that.
    fn finish(&self) -> bool {
        self.state
            .compare_exchange(RUNNING, FINISHED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Exit with [`SHUTDOWN_TIMED_OUT_EXIT`]. The warning is written from a thread of its own and
/// waited for at most [`TIMED_OUT_LOG_WAIT`], so a log write that blocks doesn't hold the exit.
fn exit_timed_out(wait: Duration) -> ! {
    let (logged, wait_logged) = std::sync::mpsc::channel();
    let logger = std::thread::Builder::new().spawn(move || {
        tracing::warn!(?wait, "graceful shutdown timed out; forcing exit");
        let _ = logged.send(());
    });
    if logger.is_ok() {
        let _ = wait_logged.recv_timeout(TIMED_OUT_LOG_WAIT);
    }
    std::process::exit(SHUTDOWN_TIMED_OUT_EXIT);
}

/// Listen for Ctrl-C and, on Unix, SIGTERM on a thread of its own, with a small runtime of
/// its own: on the first, start `deadline`, then send the stop. Returns once the listeners
/// are in place, so a signal from then on is heard, or with why they couldn't be.
fn watch_stop_signal(
    deadline: ShutdownDeadline,
    stop: tokio::sync::watch::Sender<bool>,
) -> Result<(), String> {
    let (listening, wait_listening) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("shutdown-signal".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = listening.send(Err(format!("starting its runtime: {error}")));
                    return;
                }
            };
            let signal = {
                let _entered = runtime.enter();
                StopSignal::listen()
            };
            let signal = match signal {
                Ok(signal) => signal,
                Err(error) => {
                    let _ = listening.send(Err(error.to_string()));
                    return;
                }
            };
            let _ = listening.send(Ok(()));
            runtime.block_on(signal.received());
            deadline.start();
            let _ = stop.send(true);
            tracing::info!("shutting down");
        })
        .map_err(|error| format!("starting its thread: {error}"))?;
    wait_listening
        .recv()
        .map_err(|_| "its thread ended".to_string())?
}

/// Ctrl-C and, on Unix, SIGTERM, listened for from [`StopSignal::listen`] on.
struct StopSignal {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl StopSignal {
    /// Start listening; in a runtime's context.
    fn listen() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(not(unix))]
        Ok(Self {})
    }

    /// Resolves on the first of them.
    async fn received(mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
        #[cfg(not(unix))]
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn graceful_shutdown_wait(database: &DatabaseConfig) -> Duration {
    Duration::from_secs(fixed::FEED_MAX_WAIT_S + 5)
        + Duration::from_millis(database.lock_timeout_ms).saturating_mul(4)
        + Duration::from_millis(database.acquire_timeout_ms).saturating_mul(6)
}

async fn serve(
    config: Config,
    stopped: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let metrics = telemetry::init_metrics()?;
    let time = Arc::new(TrustedTime::new(
        config.trusted_time.clone(),
        Arc::new(SystemClock),
    ));
    let source = RoughtimeSource::new(&config.trusted_time.roughtime)
        .map_err(|(name, reason)| format!("trusted_time.{name}: {reason}"))?;
    if !config.trusted_time.required {
        tracing::warn!("trusted time is not required: the wall clock is taken as trusted");
    } else if let Some(source) = source {
        let mut stopped = stopped.clone();
        tokio::spawn(time.clone().run_sampler(Arc::new(source), async move {
            let _ = stopped.wait_for(|stop| *stop).await;
        }));
        tracing::info!(
            servers = config.trusted_time.roughtime.servers.len(),
            "sampling trusted time from roughtime"
        );
    } else {
        tracing::warn!(
            "no time source is configured: the service has no trusted time, and refuses every \
             request"
        );
    }
    time.record_gauges();

    let key_dir = config
        .keys
        .path
        .clone()
        .ok_or("no key store: set keys.path")?;
    // One process serves a key store and a database (docs/configuration.md, "Topology"):
    // a second one refuses to start here, before it opens the key store, migrates or
    // serves anything.
    let _key_dir_lock = FileKeyStore::lock_dir(&key_dir)?;
    let keys = FileKeyStore::open(&key_dir)?;
    let marks = pubky_dispatch::marks::MarkStore::open(&key_dir)?;
    let marks_readiness = MarkStoreReadiness(marks.clone());
    let store = Store::connect(&config.database).await?;
    let instance = store.lock_for_service().await?;
    if config.database.migrate_on_start {
        store.migrate().await?;
        tracing::info!("database schema up to date");
    }
    // Migrated here or not, the database must have this build's schema before anything is
    // served from it.
    store.check_schema().await?;
    // A stop during startup ends it before a listener binds.
    if *stopped.borrow() {
        instance.shutdown().await;
        store.close().await;
        return Ok(());
    }

    let until_stopped = |mut stopped: tokio::sync::watch::Receiver<bool>| async move {
        let _ = stopped.wait_for(|stop| *stop).await;
    };

    let shutdown: futures_util::future::BoxFuture<'static, ()>;
    // The database is ready when the pools the requests use are.
    let readiness;
    let api = match config.server.origin.clone() {
        Some(origin) => {
            // Push keys left owed, by a key store failure or a crash, go first (Dispatch wire
            // 8.1), then accounts a restored database brought back after their erasure and
            // the erasures' leftover marks (Dispatch wire 7.3, Table 1), before the API
            // listener takes a request.
            let service = Arc::new(
                Service::new(
                    origin.clone(),
                    instance,
                    Arc::new(keys.clone()),
                    marks,
                    time.clone(),
                    config.limits.clone(),
                )
                .with_push(config.push.enabled)
                .with_push_concurrency(config.push.concurrency)
                .with_backup_retention_days(config.keys.backup_retention_days)
                .started()
                .await,
            );
            // A stop during the startup passes ends startup here, before it opens another
            // connection.
            if *stopped.borrow() {
                service.shutdown().await;
                store.close().await;
                return Ok(());
            }
            // Changes made by any instance wake the feed reads waiting here.
            let changes = ChangeListener::connect(&store).await?;
            // A stop during the listener's connection ends startup before the API listener
            // binds.
            if *stopped.borrow() {
                drop(changes);
                service.shutdown().await;
                store.close().await;
                return Ok(());
            }
            // Webhooks queued by any instance are sent by one of them (Dispatch wire 8.2).
            if config.push.enabled {
                tokio::spawn(
                    service
                        .clone()
                        .deliver_pushes_until(until_stopped(stopped.clone())),
                );
            }
            tokio::spawn(changes.run(service.changes(), until_stopped(stopped.clone())));
            let router = http::router(service.clone(), config.server.proxy.clone());
            let listener = tokio::net::TcpListener::bind(config.server.listen).await?;
            tracing::info!(api = %listener.local_addr()?, %origin, "serving the API");
            readiness = service.readiness();
            shutdown = Box::pin(async move { service.shutdown().await });
            Some(tokio::spawn(http::serve(
                listener,
                router,
                until_stopped(stopped.clone()),
            )))
        }
        None => {
            instance.set_up_marks(&marks).await;
            readiness = instance.readiness();
            shutdown = Box::pin(async move { instance.shutdown().await });
            tracing::warn!("no server.origin: the API listener is off");
            None
        }
    };

    let admin_state = AdminState::new(time, Some(metrics))
        .with_check(Arc::new(readiness))
        .with_check(Arc::new(KeyStoreReadiness(keys.clone())))
        .with_check(Arc::new(marks_readiness));
    let admin = admin::router(admin_state);
    // A stop that came while the API listener bound leaves the admin listener unbound; the
    // API listener stops on it by itself.
    if !*stopped.borrow() {
        let listener = tokio::net::TcpListener::bind(config.admin.listen).await?;
        tracing::info!(
            admin = %listener.local_addr()?,
            version = env!("CARGO_PKG_VERSION"),
            "pubky-dispatch started"
        );
        axum::serve(listener, admin)
            .with_graceful_shutdown(until_stopped(stopped.clone()))
            .await?;
    }
    if let Some(api) = api {
        api.await??;
    }
    drop(stopped);
    // Both listeners have stopped and their requests have ended: what they started ends
    // too, with the lock confirmed, then the keeper stops, before the pools close.
    shutdown.await;
    store.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Set in a child run of one of these tests: the child does the stalled part.
    const STALLED_CHILD: &str = "PUBKY_DISPATCH_TEST_STALLED_CHILD";
    /// Set in a child run of the timeout-harness test: the child parks without a deadline.
    const PARKED_CHILD: &str = "PUBKY_DISPATCH_TEST_PARKED_CHILD";
    const CHILD_WAIT: Duration = Duration::from_secs(10);

    fn run_child_with_timeout(test: &str, marker: &str, wait: Duration) -> std::process::Output {
        let mut child =
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", &format!("tests::{test}")])
                .env(marker, "1")
                .env(telemetry::LOG_FILTER_ENV, "info")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("child");
        let deadline = std::time::Instant::now() + wait;
        loop {
            if child.try_wait().expect("child status").is_some() {
                return child.wait_with_output().expect("child output");
            }
            if std::time::Instant::now() >= deadline {
                child.kill().expect("kill timed-out child");
                let output = child.wait_with_output().expect("reap timed-out child");
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                panic!("child {test} exceeded {wait:?}: {stdout} {stderr}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Run `test` again in a child process with [`STALLED_CHILD`] set, and check that it was
    /// ended by the deadline: the timed-out status, without the test finishing.
    fn assert_child_timed_out(test: &str) {
        let output = run_child_with_timeout(test, STALLED_CHILD, CHILD_WAIT);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("running 1 test"), "{stdout} {stderr}");
        assert!(!stdout.contains("test result"), "{stdout} {stderr}");
        assert_eq!(
            output.status.code(),
            Some(SHUTDOWN_TIMED_OUT_EXIT),
            "{stdout} {stderr}"
        );
    }

    /// Never returns: the stalled part of a child.
    fn stall() -> ! {
        loop {
            std::thread::park();
        }
    }

    #[test]
    fn test_change_service_key_refuses_a_key_store_that_does_not_exist() {
        // A mistyped `keys.path` makes no directory: the change is refused, and nothing is
        // left behind.
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("keys");
        let refused = change_service_key(&missing).expect_err("refused");
        assert!(refused.to_string().contains("no key store"), "{refused}");
        assert!(!missing.exists());
        // An existing store changes its key.
        drop(FileKeyStore::open(dir.path()).expect("the key store"));
        let view = || pubky_dispatch::keys::KeyStoreView::open(dir.path()).expect("the view");
        let outgoing = view().service_key().expect("read");
        let incoming = change_service_key(dir.path()).expect("changed");
        assert_ne!(Some(incoming), outgoing);
        assert_eq!(view().service_key().expect("read"), Some(incoming));
    }

    #[test]
    fn test_graceful_shutdown_wait_defaults() {
        assert_eq!(
            graceful_shutdown_wait(&DatabaseConfig::default()),
            Duration::from_secs(100)
        );
    }

    #[test]
    fn test_graceful_shutdown_wait_uses_database_timeouts() {
        let database = DatabaseConfig {
            lock_timeout_ms: 1_000,
            acquire_timeout_ms: 2_000,
            ..DatabaseConfig::default()
        };
        assert_eq!(graceful_shutdown_wait(&database), Duration::from_secs(46));
    }

    #[test]
    fn test_shutdown_deadline_ends_a_stalled_process() {
        const TEST: &str = "test_shutdown_deadline_ends_a_stalled_process";
        if std::env::var_os(STALLED_CHILD).is_some() {
            ShutdownDeadline::new(Duration::from_millis(50)).start();
            stall();
        }
        assert_child_timed_out(TEST);
    }

    #[test]
    fn test_shutdown_deadline_exits_while_a_log_write_blocks() {
        // The child logs to stdout as the service does, and holds stdout, as a write blocked
        // on a full pipe holds it: the timed-out exit doesn't wait for its own log line.
        const TEST: &str = "test_shutdown_deadline_exits_while_a_log_write_blocks";
        if std::env::var_os(STALLED_CHILD).is_some() {
            telemetry::init_logs(&pubky_dispatch::config::LogConfig::default()).expect("logs");
            let _held = std::io::stdout().lock();
            ShutdownDeadline::new(Duration::from_millis(50)).start();
            stall();
        }
        assert_child_timed_out(TEST);
    }

    #[test]
    fn test_shutdown_deadline_starts_once() {
        // A second start doesn't move the deadline: it stays counted from the first.
        const TEST: &str = "test_shutdown_deadline_starts_once";
        if std::env::var_os(STALLED_CHILD).is_some() {
            let deadline = ShutdownDeadline::new(Duration::from_millis(300));
            deadline.start();
            std::thread::sleep(Duration::from_millis(200));
            deadline.start();
            // Past the first start's deadline, short of a second one's: the child ends here,
            // and passes, only if the second start moved it.
            std::thread::sleep(Duration::from_millis(250));
            return;
        }
        assert_child_timed_out(TEST);
    }

    #[test]
    fn test_shutdown_deadline_expiry_keeps_the_timed_out_status() {
        // The deadline passes while its warning waits on a held stdout; the stop then
        // finishes. The process still ends with the timed-out status: finishing late can't
        // turn it into a clean exit.
        const TEST: &str = "test_shutdown_deadline_expiry_keeps_the_timed_out_status";
        if std::env::var_os(STALLED_CHILD).is_some() {
            telemetry::init_logs(&pubky_dispatch::config::LogConfig::default()).expect("logs");
            let _held = std::io::stdout().lock();
            let deadline = ShutdownDeadline::new(Duration::from_millis(50));
            deadline.start();
            std::thread::sleep(Duration::from_millis(300));
            if deadline.finish() {
                std::process::exit(0);
            }
            stall();
        }
        assert_child_timed_out(TEST);
    }

    #[test]
    fn test_shutdown_deadline_finished_first_exits_cleanly() {
        // A stop that finishes before the deadline disarms it: the process outlives it, and
        // the test passes.
        const TEST: &str = "test_shutdown_deadline_finished_first_exits_cleanly";
        if std::env::var_os(STALLED_CHILD).is_some() {
            let deadline = ShutdownDeadline::new(Duration::from_millis(50));
            deadline.start();
            assert!(deadline.finish());
            std::thread::sleep(Duration::from_millis(300));
            return;
        }
        let output = run_child_with_timeout(TEST, STALLED_CHILD, CHILD_WAIT);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout} {stderr}");
        assert!(stdout.contains("test result: ok"), "{stdout} {stderr}");
    }

    #[test]
    fn test_child_wait_deadline_kills_parked_child() {
        const TEST: &str = "test_child_wait_deadline_kills_parked_child";
        if std::env::var_os(PARKED_CHILD).is_some() {
            let mut stderr = std::io::stderr();
            std::io::Write::write_all(&mut stderr, b"parked child ready\n")
                .expect("child diagnostic");
            stall();
        }
        let failure = std::panic::catch_unwind(|| {
            let _ = run_child_with_timeout(TEST, PARKED_CHILD, Duration::from_millis(500));
        })
        .expect_err("parked child timed out");
        let message = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&'static str>().copied())
            .expect("panic message");
        assert!(message.contains(TEST), "{message}");
        assert!(message.contains("parked child ready"), "{message}");
    }
}
