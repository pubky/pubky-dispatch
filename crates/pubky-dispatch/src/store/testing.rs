//! A fresh database per test.
//!
//! Tests that need PostgreSQL connect with `PUBKY_DISPATCH_TEST_DATABASE_URL`, a URL whose
//! user may create databases. Each test creates its own database, so tests run in parallel
//! without seeing each other. Without the variable such a test is skipped, unless
//! `PUBKY_DISPATCH_REQUIRE_DB` is set, as CI sets it: then a missing database fails the test.
//!
//! A test database is dropped by [`TestDatabase::drop_database`], or, when a test panics or
//! forgets to, when the [`TestDatabase`] is dropped. Neither waits more than 10 seconds: a
//! database not dropped by then is left for the sweep. Each name carries its creation time
//! (`dispatch_test_<unix seconds>_<random>`), and the first database a test process creates
//! sweeps away the ones left from earlier runs: older than [`STALE_AFTER_SECS`] with no
//! connection, so a parallel run's databases are never touched.
//!
//! Many test processes share one server. A process makes at most [`MAX_CREATING`] test
//! databases at once, and each step of making one (connecting, `CREATE DATABASE`, opening
//! its store, migrating) is tried again on its own, with a short capped back-off, when the
//! server answers that it has too many clients or that the template database is in use. A
//! test's own work is never tried again.
//!
//! What a test holds is bounded too. A test database's store opens a small pool
//! ([`test_config`]), and at most [`MAX_HOLDING`] tests of a process hold test databases at
//! once ([`HOLDING_ENV`] changes it): a test takes a slot with its first database, its
//! further databases share that slot, and it gives the slot back with its last. So one
//! process holds a bounded number of the server's connections whatever its test threads, and
//! several test runs can share one server.

use std::str::FromStr;

use sqlx::{Connection, Executor, PgConnection, postgres::PgConnectOptions};

use super::{DatabaseConfig, Store, StoreError};

/// The environment variable with the test server's URL.
pub const TEST_DATABASE_URL_ENV: &str = "PUBKY_DISPATCH_TEST_DATABASE_URL";

/// The environment variable that turns a skipped database test into a failure.
pub const REQUIRE_DB_ENV: &str = "PUBKY_DISPATCH_REQUIRE_DB";

/// How old a test database with no connection must be before a test run drops it.
pub const STALE_AFTER_SECS: u64 = 30 * 60;

/// Whether this process has swept stale test databases yet.
static SWEPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The most test databases one process makes at once. A creation briefly holds up to three
/// connections (the server's, the store's first and the one its migration runs on), so a
/// process's creations take at most 12 at a time, whatever its test threads.
pub const MAX_CREATING: usize = 4;

/// The creations in progress in this process ([`MAX_CREATING`]).
static CREATING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_CREATING);

/// The most tests of one process that hold test databases at once, unless [`HOLDING_ENV`]
/// says otherwise. With [`test_config`]'s pool, a test holds up to about seven of the
/// server's connections for each service it runs (the store's pool, a snapshot reader, the
/// change listener and its own), so a process holds a few dozen at most.
pub const MAX_HOLDING: usize = 6;

/// The environment variable that sets the most tests of one process holding test
/// databases at once ([`MAX_HOLDING`]): a whole number, at least 1.
pub const HOLDING_ENV: &str = "PUBKY_DISPATCH_TEST_DATABASES";

/// How long a test waits for a slot before it goes ahead without one, saying so. A test
/// whose databases are made on more than one thread could otherwise wait on a slot while
/// it holds another.
const HOLDING_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(120);

// A harness close can drop two databases in turn within its 30-second wait.
const DROP_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// The pool settings of a test database's store: a small pool, so a test holds few of the
/// server's connections. A test that needs more passes its own to [`test_database_with`].
pub fn test_config() -> DatabaseConfig {
    DatabaseConfig {
        max_connections: 4,
        snapshot_readers: 1,
        ..DatabaseConfig::default()
    }
}

/// The tests holding test databases at once: a slot per test thread, taken with its first
/// database and given back when the last one it made is dropped.
struct Holding {
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    by_thread: std::sync::Mutex<
        std::collections::HashMap<std::thread::ThreadId, std::sync::Weak<HoldingSlot>>,
    >,
}

/// One test's slot ([`Holding`]), shared by the databases it made.
#[derive(Debug)]
struct HoldingSlot {
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Holding {
    fn new(slots: usize) -> Self {
        Self {
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(slots)),
            by_thread: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The slot the test on `thread` holds already, if it does.
    fn held(&self, thread: std::thread::ThreadId) -> Option<std::sync::Arc<HoldingSlot>> {
        let mut by_thread = self.by_thread.lock().unwrap_or_else(|e| e.into_inner());
        by_thread.retain(|_, slot| slot.strong_count() > 0);
        by_thread.get(&thread).and_then(std::sync::Weak::upgrade)
    }

    fn record(
        &self,
        thread: std::thread::ThreadId,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> std::sync::Arc<HoldingSlot> {
        let slot = std::sync::Arc::new(HoldingSlot { _permit: permit });
        let mut by_thread = self.by_thread.lock().unwrap_or_else(|e| e.into_inner());
        by_thread.insert(thread, std::sync::Arc::downgrade(&slot));
        slot
    }

    /// The slot of the test on `thread`: the one it holds, or a free one, waited for while
    /// none is. A test holding a slot never waits for another.
    async fn take(&self, thread: std::thread::ThreadId) -> std::sync::Arc<HoldingSlot> {
        if let Some(slot) = self.held(thread) {
            return slot;
        }
        let permit = std::sync::Arc::clone(&self.slots).acquire_owned();
        match tokio::time::timeout(HOLDING_WAIT_MAX, permit).await {
            Ok(Ok(permit)) => self.record(thread, Some(permit)),
            _ => {
                eprintln!("a test went ahead without a test database slot");
                self.record(thread, None)
            }
        }
    }

    /// [`Holding::take`] without waiting: `None` while every slot is held by other tests.
    #[cfg(test)]
    fn try_take(&self, thread: std::thread::ThreadId) -> Option<std::sync::Arc<HoldingSlot>> {
        if let Some(slot) = self.held(thread) {
            return Some(slot);
        }
        let permit = std::sync::Arc::clone(&self.slots)
            .try_acquire_owned()
            .ok()?;
        Some(self.record(thread, Some(permit)))
    }
}

/// This process's tests holding test databases ([`MAX_HOLDING`], [`HOLDING_ENV`]).
static HOLDING: std::sync::LazyLock<Holding> = std::sync::LazyLock::new(|| {
    let slots = std::env::var(HOLDING_ENV)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|slots| *slots > 0)
        .unwrap_or(MAX_HOLDING);
    Holding::new(slots)
});

/// How many times one creation step or drop is tried while the server is busy, and the
/// longest wait between two tries.
const BUSY_TRIES: u32 = 12;
const BUSY_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// PostgreSQL's `too_many_connections` and `object_in_use`, the second for a database that
/// another session still has open: the template `CREATE DATABASE` copies, or a database
/// whose sessions a forced drop couldn't end in time.
const TOO_MANY_CONNECTIONS: &str = "53300";
const OBJECT_IN_USE: &str = "55006";

/// Whether `error` says the server is busy rather than that the step is wrong: a step that
/// failed so is tried again ([`MAX_CREATING`]).
fn server_busy(error: &StoreError) -> bool {
    let db = match error {
        StoreError::Database(sqlx::Error::Database(db))
        | StoreError::Migrate(sqlx::migrate::MigrateError::Execute(sqlx::Error::Database(db))) => {
            db
        }
        _ => return false,
    };
    matches!(
        db.code().as_deref(),
        Some(TOO_MANY_CONNECTIONS | OBJECT_IN_USE)
    )
}

/// Run one setup step or drop, trying it again while the server is busy (too many connections,
/// or an object in use), a limited number of times, waiting 50 ms at first and doubling the
/// wait up to two seconds.
pub async fn while_busy<T, F, Fut>(mut step: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, StoreError>>,
{
    let mut wait = std::time::Duration::from_millis(50);
    let mut tries = 1;
    loop {
        match step().await {
            Err(error) if server_busy(&error) && tries < BUSY_TRIES => {
                tries += 1;
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(BUSY_WAIT_MAX);
            }
            result => return result,
        }
    }
}

/// A database created for one test, migrated, with a [`Store`] on it. Dropped with it.
#[derive(Debug)]
pub struct TestDatabase {
    admin: PgConnectOptions,
    name: String,
    options: PgConnectOptions,
    store: Store,
    /// Set once [`TestDatabase::drop_database`] has dropped it or left it for the sweep.
    dropped: bool,
    /// The slot of the test that made it, shared with its other databases ([`MAX_HOLDING`]).
    _holding: std::sync::Arc<HoldingSlot>,
}

/// Close the pool with `close` and drop the database `name`, for at most [`DROP_WAIT_MAX`].
async fn drop_within_limit(
    admin: &PgConnectOptions,
    name: &str,
    close: impl Future<Output = ()>,
) -> Result<Result<(), StoreError>, tokio::time::error::Elapsed> {
    let statement = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
    tokio::time::timeout(DROP_WAIT_MAX, async {
        close.await;
        // A forced drop tells the other sessions to end and waits a few seconds for them. A
        // loaded server can take longer to end them, and answers that the database is in use.
        while_busy(|| async {
            let mut conn = PgConnection::connect_with(admin)
                .await
                .map_err(StoreError::Database)?;
            conn.execute(statement.as_str())
                .await
                .map_err(StoreError::Database)?;
            Ok(())
        })
        .await
    })
    .await
}

impl Drop for TestDatabase {
    /// Drop the database when its test unwinds or didn't drop it, from a thread with a
    /// runtime of its own, since `drop` can't wait on the test's.
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        let admin = self.admin.clone();
        let name = self.name.clone();
        let dropped = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            // No wait for the pool: the test's runtime may have stopped.
            runtime.block_on(drop_within_limit(&admin, &name, std::future::ready(())))??;
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        })
        .join();
        if !matches!(dropped, Ok(Ok(()))) {
            eprintln!("a test database wasn't dropped: {}", self.name);
        }
    }
}

/// The creation time a test database's name carries, in Unix seconds.
fn created_secs(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("dispatch_test_")?;
    let (secs, random) = rest.split_once('_')?;
    (random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| secs.parse().ok())
        .flatten()
}

/// Drop the test databases left from earlier runs: older than [`STALE_AFTER_SECS`] by
/// their names, with no connection. A database a run is using has connections; one being
/// created is new. Errors are reported, not raised: a sweep never fails a test.
async fn sweep_stale(admin: &PgConnectOptions) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let result = async {
        let mut conn = PgConnection::connect_with(admin).await?;
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT d.datname FROM pg_database d WHERE d.datname LIKE 'dispatch\\_test\\_%' \
             AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.datname = d.datname)",
        )
        .fetch_all(&mut conn)
        .await?;
        for name in names {
            let stale = created_secs(&name)
                .is_some_and(|created| now.saturating_sub(created) > STALE_AFTER_SECS);
            if stale {
                // Without FORCE: a run that connected meanwhile keeps its database.
                let _ = conn
                    .execute(format!("DROP DATABASE IF EXISTS {name}").as_str())
                    .await;
            }
        }
        conn.close().await?;
        Ok::<(), sqlx::Error>(())
    }
    .await;
    if let Err(error) = result {
        eprintln!("sweeping stale test databases: {error}");
    }
}

/// The SHA-384 the migrator recorded for `migrations/0001_schema.sql` as it was before
/// `accounts.sequence_from` and `claim_entries.generation` were added to it in place, so a
/// database that build created is refused ([`TestDatabase::make_earlier_schema`]).
pub const EARLIER_SCHEMA_CHECKSUM: &str = "bdef7d012e0aaab0fa1506878202a299d19585aaf2e8b8f31dd8059686339a2e88670efa3efff19693885a75de5590d2";

/// Why a test database couldn't be made.
#[derive(Debug, thiserror::Error)]
pub enum TestDatabaseError {
    /// `PUBKY_DISPATCH_TEST_DATABASE_URL` isn't set, and `PUBKY_DISPATCH_REQUIRE_DB` isn't
    /// either: the test is skipped.
    #[error("{TEST_DATABASE_URL_ENV} is not set")]
    Skipped,
    /// `PUBKY_DISPATCH_REQUIRE_DB` is set, and `PUBKY_DISPATCH_TEST_DATABASE_URL` isn't.
    #[error("{REQUIRE_DB_ENV} is set, but {TEST_DATABASE_URL_ENV} is not")]
    Required,
    /// The server refused.
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn test_database_url() -> Result<String, TestDatabaseError> {
    match std::env::var(TEST_DATABASE_URL_ENV) {
        Ok(url) if !url.is_empty() => Ok(url),
        _ if std::env::var_os(REQUIRE_DB_ENV).is_some() => Err(TestDatabaseError::Required),
        _ => Err(TestDatabaseError::Skipped),
    }
}

impl TestDatabase {
    /// Create a database with `config`'s pool settings, and migrate it.
    pub async fn create(config: &DatabaseConfig) -> Result<Self, TestDatabaseError> {
        let url = test_database_url()?;
        let admin = PgConnectOptions::from_str(&url).map_err(StoreError::Database)?;
        if !SWEPT.swap(true, std::sync::atomic::Ordering::SeqCst) {
            sweep_stale(&admin).await;
        }
        Self::create_on(admin, config, None)
            .await
            .map_err(Into::into)
    }

    /// Copy this test's stopped database and reopen its store with the given pool settings.
    /// Both databases are independently owned and removed by their usual cleanup.
    pub async fn snapshot(&mut self, config: &DatabaseConfig) -> Result<Self, StoreError> {
        self.store.close().await;
        let copy = async {
            // A stopped listener returns its connection to its private pool asynchronously.
            // Disconnect the sessions of this isolated test database before using it as a template.
            sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1",
            )
            .bind(&self.name)
            .execute(&mut self.admin().await?)
            .await?;
            Self::create_on(self.admin.clone(), config, Some(&self.name)).await
        }
        .await;
        self.store = Store::connect_with(self.store_options(), config).await?;
        copy
    }

    async fn create_on(
        admin: PgConnectOptions,
        config: &DatabaseConfig,
        template: Option<&str>,
    ) -> Result<Self, StoreError> {
        // Taken before the creation's own bound, and held while the test holds the database.
        let holding = HOLDING.take(std::thread::current().id()).await;
        // Held until the database is made and migrated; the test itself runs without it.
        let _creating = CREATING
            .acquire()
            .await
            .map_err(|_| StoreError::Corrupt("the creation bound was closed"))?;
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix)
            .map_err(|_| StoreError::Corrupt("no randomness for a database name"))?;
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let name = format!("dispatch_test_{created}_{}", hex::encode(suffix));
        let mut create = format!("CREATE DATABASE {name}");
        if let Some(template) = template {
            // Both names were generated above for a test database.
            create.push_str(" TEMPLATE ");
            create.push_str(template);
        }
        // A busy answer comes before the database exists: from the connection, or from
        // `CREATE DATABASE` refusing while the template is in use. Either is tried again.
        while_busy(|| async {
            let mut conn = PgConnection::connect_with(&admin)
                .await
                .map_err(StoreError::Database)?;
            conn.execute(create.as_str())
                .await
                .map_err(StoreError::Database)?;
            conn.close().await.map_err(StoreError::Database)
        })
        .await?;
        let options = admin.clone().database(&name);
        let store = while_busy(|| Store::connect_with(options.clone(), config)).await?;
        while_busy(|| store.migrate()).await?;
        // A test's own connections write an account's state directly, as a restore or a
        // fault would: they carry the identity lock's mark for their whole session, which
        // the schema's count trigger requires of every such write. The store's don't.
        let options = options.options([("dispatch.locked", "on")]);
        Ok(Self {
            admin,
            name,
            options,
            store,
            dropped: false,
            _holding: holding,
        })
    }

    /// The store on the test database.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Wait until `n` requests or sessions wait for a lock: for an identity's turn in this
    /// store, or for any lock in the database.
    ///
    /// # Panics
    ///
    /// When fewer do for 10 seconds, or the database can't be asked. For tests only.
    #[allow(clippy::expect_used, clippy::panic)]
    pub async fn until_waiting(&self, n: i64) {
        let mut watcher = PgConnection::connect_with(&self.options)
            .await
            .expect("connect");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let sessions: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&mut watcher)
            .await
            .expect("activity");
            let turns = i64::try_from(self.store.turns.waiting()).unwrap_or(i64::MAX);
            let waiting = sessions.saturating_add(turns);
            if waiting >= n {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{waiting} waiting for a lock, not {n}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        watcher.close().await.expect("close");
    }

    /// The disposable store without a lock, for tests that simulate concurrent service runs.
    pub fn service_store(&self) -> super::ServiceStore {
        let mut store = self.store.clone();
        store.stopping = tokio::sync::watch::Sender::new(false);
        super::ServiceStore {
            store,
            keeper: None,
        }
    }

    /// Options to open more connections to the test database, which may write an account's
    /// state directly: outside the service's lock, and counted toward nothing.
    pub fn options(&self) -> &PgConnectOptions {
        &self.options
    }

    /// Make this database one the build before the sequence across generations created: its
    /// one recorded migration is that build's schema file, by the checksum the migrator
    /// recorded for it, and it has neither `accounts.sequence_from` nor
    /// `claim_entries.generation`, which this build's file added in place.
    pub async fn make_earlier_schema(&self) -> Result<(), sqlx::Error> {
        let mut conn = sqlx::PgConnection::connect_with(&self.options).await?;
        for statement in [
            "ALTER TABLE accounts DROP COLUMN sequence_from CASCADE",
            "ALTER TABLE claim_entries DROP COLUMN generation CASCADE",
        ] {
            sqlx::query(statement).execute(&mut conn).await?;
        }
        sqlx::query("UPDATE _sqlx_migrations SET checksum = decode($1, 'hex') WHERE version = 1")
            .bind(EARLIER_SCHEMA_CHECKSUM)
            .execute(&mut conn)
            .await?;
        conn.close().await
    }

    /// The test database's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Options to open a connection to the test database as the service's store does, which
    /// may write an account's state only under an identity's lock.
    pub fn store_options(&self) -> PgConnectOptions {
        self.admin.clone().database(&self.name)
    }

    /// Open a connection to the server that may manage the test database.
    pub async fn admin(&self) -> Result<PgConnection, StoreError> {
        Ok(PgConnection::connect_with(&self.admin).await?)
    }

    /// Delete account `id`'s shared record at `key`, as a faulty service that lost it would:
    /// reads answer `404` and listings leave it out (Dispatch spec 10.3.1 "Absence"). Written
    /// directly, outside the service's lock, so it moves no count. Whether there was one.
    pub async fn drop_record(&self, id: &str, key: &[u8; 32]) -> Result<bool, StoreError> {
        let mut conn = PgConnection::connect_with(&self.options).await?;
        let dropped = sqlx::query("DELETE FROM shared_records WHERE account_id = $1 AND key = $2")
            .bind(id)
            .bind(key.as_slice())
            .execute(&mut conn)
            .await?;
        let _ = conn.close().await;
        Ok(dropped.rows_affected() == 1)
    }

    /// Give out account `id`'s next `seq` without a chain item, as an inbox entry takes
    /// one (Dispatch spec 6.3), and commit.
    pub async fn give_out_seq(&self, id: &str) -> Result<u64, StoreError> {
        let mut txn = self
            .store
            .begin(id)
            .await?
            .ok_or(StoreError::Corrupt("no such account"))?;
        let seq = txn.next_seq()?;
        txn.commit().await?;
        Ok(seq)
    }

    /// Make the next read after the lock on this database wait, once its request has
    /// committed, until the pause's `resume` is notified: for a test that writes in between.
    ///
    /// # Panics
    ///
    /// When another test thread poisoned the slot. For tests only.
    pub fn pause_next_snapshot_read(&self) -> SnapshotPause {
        let pause = SnapshotPause::default();
        #[allow(clippy::expect_used)]
        let mut slot = self.store.snapshot_pause.lock().expect("pause slot");
        *slot = Some(pause.clone());
        pause
    }

    /// How many reads after the lock of account `id` hold or wait for its turn
    /// ([`Store::begin_reading`]). For tests only.
    pub fn queued_reads(&self, id: &str) -> usize {
        super::snapshot::queued(&self.store.reading, id)
    }

    /// Close the store and drop the database, leaving it for the sweep on timeout.
    pub async fn drop_database(mut self) -> Result<(), StoreError> {
        match drop_within_limit(&self.admin, &self.name, self.store.close()).await {
            Ok(result) => result?,
            Err(_) => eprintln!("leaving test database {} for sweep_stale", self.name),
        }
        self.dropped = true;
        Ok(())
    }
}

/// Where the next read after the lock waits ([`TestDatabase::pause_next_snapshot_read`]):
/// it notifies `reached` once its request has committed, and reads once `resume` is
/// notified.
#[derive(Clone, Debug, Default)]
pub struct SnapshotPause {
    /// Notified when the read is about to start, its request committed.
    pub reached: std::sync::Arc<tokio::sync::Notify>,
    /// Notify it to let the read go on.
    pub resume: std::sync::Arc<tokio::sync::Notify>,
}

/// Create a test database with [`test_config`]'s pool, or `None` when the test is to be
/// skipped.
///
/// # Panics
///
/// When the database can't be made, or is required and not configured. For tests only.
pub async fn test_database() -> Option<TestDatabase> {
    test_database_with(&test_config()).await
}

/// [`test_database`] with `config`'s pool settings.
///
/// # Panics
///
/// As [`test_database`]. For tests only.
pub async fn test_database_with(config: &DatabaseConfig) -> Option<TestDatabase> {
    match TestDatabase::create(config).await {
        Ok(db) => Some(db),
        Err(TestDatabaseError::Skipped) => {
            eprintln!("skipped: set {TEST_DATABASE_URL_ENV} to run this test against PostgreSQL");
            None
        }
        #[allow(clippy::panic)]
        Err(error) => panic!("test database: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_testing_names_carry_their_creation_time() {
        assert_eq!(
            created_secs("dispatch_test_1700000000_0123456789abcdef"),
            Some(1_700_000_000)
        );
        // An old-style name, without a time, is never swept: its age can't be told.
        assert_eq!(created_secs("dispatch_test_0123456789abcdef"), None);
        assert_eq!(created_secs("other_1700000000_0123456789abcdef"), None);
    }

    /// A server error with a given SQLSTATE, as PostgreSQL answers one.
    #[derive(Debug)]
    struct ServerError(&'static str);

    impl std::fmt::Display for ServerError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "server error {}", self.0)
        }
    }

    impl std::error::Error for ServerError {}

    impl sqlx::error::DatabaseError for ServerError {
        fn message(&self) -> &str {
            "server error"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn answered(code: &'static str) -> StoreError {
        StoreError::Database(sqlx::Error::Database(Box::new(ServerError(code))))
    }

    /// A step that answers `answers` in turn, then succeeds; how many times it ran.
    async fn run_step(answers: Vec<StoreError>) -> (Result<(), StoreError>, usize) {
        let answers = std::sync::Mutex::new(answers.into_iter());
        let runs = std::sync::atomic::AtomicUsize::new(0);
        let result = while_busy(|| async {
            runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            #[allow(clippy::unwrap_used)]
            let next = answers.lock().unwrap().next();
            next.map_or(Ok(()), Err)
        })
        .await;
        (result, runs.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn test_testing_holding_bounds_the_tests_holding_databases() {
        let threads: Vec<_> = (0..3)
            .map(|_| {
                std::thread::spawn(|| std::thread::current().id())
                    .join()
                    .unwrap()
            })
            .collect();
        let holding = Holding::new(2);
        let first = holding.try_take(threads[0]).expect("a free slot");
        let second = holding.try_take(threads[1]).expect("a free slot");
        // Every slot held by another test: a third test waits.
        assert!(holding.try_take(threads[2]).is_none());
        // A test's further databases share its slot and take no other.
        let again = holding.try_take(threads[0]).expect("its own slot");
        assert!(std::sync::Arc::ptr_eq(&first, &again));
        assert_eq!(holding.slots.available_permits(), 0);
        // The slot goes back with the test's last database, not its first.
        drop(first);
        assert!(holding.try_take(threads[2]).is_none());
        drop(again);
        let third = holding.try_take(threads[2]).expect("the slot given back");
        drop((second, third));
        assert_eq!(holding.slots.available_permits(), 2);
    }

    #[test]
    fn test_testing_test_pool_is_small_and_valid() {
        let config = test_config();
        assert!(config.validate().is_ok());
        assert_eq!(config.max_connections, 4);
        assert_eq!(config.snapshot_readers, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_testing_busy_server_steps_are_tried_again() {
        let (result, runs) = run_step(vec![
            answered(TOO_MANY_CONNECTIONS),
            answered(OBJECT_IN_USE),
        ])
        .await;
        assert!(result.is_ok());
        assert_eq!(runs, 3);
        // In a migration too.
        let migrating = StoreError::Migrate(sqlx::migrate::MigrateError::Execute(
            sqlx::Error::Database(Box::new(ServerError(TOO_MANY_CONNECTIONS))),
        ));
        let (result, runs) = run_step(vec![migrating]).await;
        assert!(result.is_ok());
        assert_eq!(runs, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn test_testing_other_failures_are_not_tried_again() {
        // A duplicate name, a syntax error and a refused login are the step's own.
        for code in ["42P04", "42601", "28P01"] {
            let (result, runs) = run_step(vec![answered(code)]).await;
            assert!(matches!(result, Err(StoreError::Database(_))), "{code}");
            assert_eq!(runs, 1, "{code}");
        }
        let (result, runs) = run_step(vec![StoreError::Corrupt("not the server")]).await;
        assert!(result.is_err());
        assert_eq!(runs, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_testing_busy_tries_stop_at_their_bound() {
        let started = tokio::time::Instant::now();
        let busy = (0..BUSY_TRIES + 3)
            .map(|_| answered(TOO_MANY_CONNECTIONS))
            .collect();
        let (result, runs) = run_step(busy).await;
        assert!(result.is_err_and(|error| server_busy(&error)));
        assert_eq!(runs, BUSY_TRIES as usize);
        // 50 ms doubling to 2 s between the tries: under 20 s in all.
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[tokio::test(start_paused = true)]
    async fn test_testing_drop_bounds_the_pool_close() {
        let started = tokio::time::Instant::now();
        let admin = PgConnectOptions::new();
        let cleanup = drop_within_limit(&admin, "test", std::future::pending());
        let result = tokio::time::timeout(DROP_WAIT_MAX * 2, cleanup)
            .await
            .expect("cleanup waited for the pool past its limit");
        assert!(result.is_err());
        assert!(started.elapsed() >= DROP_WAIT_MAX);
    }

    #[tokio::test]
    async fn test_testing_creation_waits_for_a_free_slot() {
        match test_database_url() {
            Ok(_) => {}
            Err(TestDatabaseError::Skipped) => return,
            Err(error) => panic!("test database: {error}"),
        }
        // Every slot taken: a creation waits, and goes on once one is free. The test's own
        // work never holds a slot, or it couldn't make its database at all.
        #[allow(clippy::unwrap_used)]
        let held = CREATING.acquire_many(MAX_CREATING as u32).await.unwrap();
        let creating = test_database();
        tokio::pin!(creating);
        // Long enough for an unbounded creation to finish on a local server.
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut creating)
                .await
                .is_err(),
            "a creation ran with every slot taken"
        );
        drop(held);
        let db = creating.await.expect("database created once slot freed");
        let _ = db.drop_database().await;
    }

    async fn exists(conn: &mut PgConnection, name: &str) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(conn)
            .await
            .expect("database list")
    }

    #[tokio::test]
    async fn test_testing_drops_a_database_its_test_left() {
        let Some(db) = test_database().await else {
            return;
        };
        let name = db.name().to_string();
        let mut admin = db.admin().await.expect("admin connection");
        // As when a test panics before drop_database.
        drop(db);
        assert!(!exists(&mut admin, &name).await, "{name} was left behind");
    }

    #[tokio::test]
    async fn test_testing_sweeps_only_stale_unconnected_databases() {
        let Some(db) = test_database().await else {
            return;
        };
        let mut admin = db.admin().await.expect("admin connection");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let stale = format!(
            "dispatch_test_{}_00000000000000aa",
            now - STALE_AFTER_SECS - 60
        );
        let recent = format!("dispatch_test_{now}_00000000000000bb");
        let in_use = format!(
            "dispatch_test_{}_00000000000000cc",
            now - STALE_AFTER_SECS - 60
        );
        for name in [&stale, &recent, &in_use] {
            admin
                .execute(format!("CREATE DATABASE {name}").as_str())
                .await
                .expect("create");
        }
        // A stale name with a session still connected, as a long test's own database.
        let connected = PgConnection::connect_with(&db.admin.clone().database(&in_use))
            .await
            .expect("connect");
        sweep_stale(&db.admin).await;
        assert!(
            !exists(&mut admin, &stale).await,
            "the stale one is dropped"
        );
        assert!(exists(&mut admin, &recent).await, "a recent one is kept");
        assert!(
            exists(&mut admin, &in_use).await,
            "a connected one is kept, however old"
        );
        assert!(exists(&mut admin, db.name()).await);
        connected.close().await.expect("close");
        for name in [&recent, &in_use] {
            admin
                .execute(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)").as_str())
                .await
                .expect("drop");
        }
        db.drop_database().await.expect("drop");
    }
}
