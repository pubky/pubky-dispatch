//! Whose turn it is to lock an identity. The requests of one identity run one at a time
//! under its advisory lock ([`super::Store::lock_identity`]); they wait for each other here,
//! before they take a connection, so however many requests one identity gets, they hold a
//! connection or two of the pool every other identity shares.
//!
//! The turns are this process's own and only order its requests: the advisory lock guards the
//! identity's state, and is taken by whoever has the turn.

use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use sqlx::{PgConnection, Postgres, Transaction};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::StoreError;

/// The turns of each identity with a request that holds or waits for one. An identity is
/// listed no longer than that.
#[derive(Clone, Debug, Default)]
pub(super) struct Turns(Arc<Mutex<HashMap<String, Queue>>>);

/// An identity's one permit, and how many requests hold it or wait for it.
#[derive(Debug)]
struct Queue {
    permit: Arc<Semaphore>,
    requests: usize,
}

impl Turns {
    /// The queues. A panic while the lock was held leaves the map as it was, every change to
    /// it being one step, so a poisoned lock is taken as it is.
    fn queues(&self) -> MutexGuard<'_, HashMap<String, Queue>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for `identity`'s turn, in order, at most `timeout`: [`StoreError::LockTimeout`]
    /// after it, as for a busy identity's lock. A caller dropped meanwhile leaves the queue.
    pub(super) async fn wait(&self, identity: &str, timeout: Duration) -> Result<Turn, StoreError> {
        let permit = {
            let mut queues = self.queues();
            let queue = queues.entry(identity.to_string()).or_insert_with(|| Queue {
                permit: Arc::new(Semaphore::new(1)),
                requests: 0,
            });
            queue.requests += 1;
            queue.permit.clone()
        };
        let place = Place {
            turns: self.clone(),
            identity: identity.to_string(),
        };
        let permit = tokio::time::timeout(timeout, permit.acquire_owned())
            .await
            .map_err(|_| StoreError::LockTimeout)?
            .map_err(|_| StoreError::Corrupt("a closed queue of turns"))?;
        Ok(Turn {
            _permit: permit,
            _place: place,
        })
    }

    /// How many requests wait for a turn another holds, for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn waiting(&self) -> usize {
        self.queues().values().map(|queue| queue.requests - 1).sum()
    }

    /// How many requests hold or wait for `identity`'s turn.
    #[cfg(test)]
    fn requests(&self, identity: &str) -> usize {
        self.queues()
            .get(identity)
            .map_or(0, |queue| queue.requests)
    }
}

/// A request's place in its identity's queue, given back when it is dropped.
#[derive(Debug)]
struct Place {
    turns: Turns,
    identity: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut queues = self.turns.queues();
        if let Some(queue) = queues.get_mut(&self.identity) {
            queue.requests -= 1;
            if queue.requests == 0 {
                queues.remove(&self.identity);
            }
        }
    }
}

/// An identity's turn, passed on to the next request in the queue when it is dropped.
#[derive(Debug)]
pub(super) struct Turn {
    _permit: OwnedSemaphorePermit,
    _place: Place,
}

/// A transaction that holds an identity's lock, and the identity's turn until it ends.
#[derive(Debug)]
pub(crate) struct LockedTx {
    pub(super) tx: Transaction<'static, Postgres>,
    // After `tx`, so a transaction dropped starts to roll back before the turn passes on.
    pub(super) _turn: Turn,
}

impl LockedTx {
    /// Commit, then pass the identity's turn on.
    pub(crate) async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }
}

impl Deref for LockedTx {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.tx
    }
}

impl DerefMut for LockedTx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.tx
    }
}

#[cfg(test)]
mod tests {
    use sqlx::Connection;

    use super::*;
    use crate::store::{
        DatabaseConfig, identity_lock_key,
        testing::{TestDatabase, test_database_with},
    };

    const LONG: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn test_turns_of_an_identity_pass_in_order_and_leave_nothing() {
        let turns = Turns::default();
        let first = turns.wait("alice", LONG).await.expect("first");
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for n in [1, 2] {
            let (queue, order) = (turns.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let turn = queue.wait("alice", LONG).await.expect("turn");
                order.lock().expect("order").push(n);
                drop(turn);
            }));
            while turns.requests("alice") <= n {
                tokio::task::yield_now().await;
            }
        }
        // Another identity's turn doesn't wait for alice's.
        drop(turns.wait("bob", LONG).await.expect("bob"));
        assert!(order.lock().expect("order").is_empty());
        drop(first);
        for task in waiting {
            task.await.expect("waited");
        }
        assert_eq!(*order.lock().expect("order"), [1, 2]);
        assert!(turns.queues().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn test_turns_that_time_out_or_are_dropped_leave_the_queue() {
        let turns = Turns::default();
        let held = turns.wait("alice", LONG).await.expect("held");
        let late = turns.wait("alice", Duration::from_millis(50)).await;
        assert!(matches!(late, Err(StoreError::LockTimeout)), "{late:?}");
        assert_eq!(turns.requests("alice"), 1);
        // A caller dropped while it waits.
        let waiting = turns.wait("alice", LONG);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), waiting)
                .await
                .is_err()
        );
        assert_eq!(turns.requests("alice"), 1);
        drop(held);
        assert!(turns.queues().is_empty());
        drop(turns.wait("alice", LONG).await.expect("free again"));
        assert!(turns.queues().is_empty());
    }

    /// A store with two connections, whose requests wait `lock_timeout_ms` for a lock.
    async fn database(lock_timeout_ms: u64) -> Option<TestDatabase> {
        test_database_with(&DatabaseConfig {
            max_connections: 2,
            acquire_timeout_ms: 2_000,
            lock_timeout_ms,
            ..DatabaseConfig::default()
        })
        .await
    }

    /// A session of its own that holds `identity`'s lock, as another process's request does.
    async fn holder(db: &TestDatabase, identity: &str) -> PgConnection {
        let mut session = PgConnection::connect_with(db.options())
            .await
            .expect("session");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(identity_lock_key(identity))
            .execute(&mut session)
            .await
            .expect("lock");
        session
    }

    #[tokio::test]
    async fn test_turns_leave_the_pool_to_other_identities() {
        let Some(db) = database(30_000).await else {
            return;
        };
        let store = db.store();
        let held = store.lock_identity("alice").await.expect("alice's lock");
        let waiting: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.lock_identity("alice").await.map(drop) })
            })
            .collect();
        db.until_waiting(1).await;
        // One of the two connections is alice's; the other is free for everybody else.
        for _ in 0..3 {
            let other = store.lock_identity("bob").await;
            assert!(other.is_ok(), "{:?}", other.err());
        }
        drop(held);
        for task in waiting {
            task.await.expect("task").expect("alice's turn");
        }
        assert!(store.turns.queues().is_empty());
        db.drop_database().await.expect("drop");
    }

    #[tokio::test]
    async fn test_turns_of_dropped_callers_hold_one_connection() {
        let Some(db) = database(30_000).await else {
            return;
        };
        let store = db.store();
        let mut elsewhere = holder(&db, "alice").await;
        // Each caller goes while it waits.
        for _ in 0..4 {
            let gone =
                tokio::time::timeout(Duration::from_millis(200), store.lock_identity("alice"))
                    .await;
            assert!(gone.is_err(), "alice's lock is held elsewhere");
        }
        let other = store.lock_identity("bob").await;
        assert!(other.is_ok(), "{:?}", other.err());
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
        )
        .fetch_one(&mut elsewhere)
        .await
        .expect("waiting sessions");
        assert_eq!(waiting, 1);
        drop(other);
        elsewhere.close().await.expect("close");
        store.lock_identity("alice").await.expect("free again");
        db.drop_database().await.expect("drop");
    }

    #[tokio::test]
    async fn test_turns_and_the_lock_share_one_timeout() {
        let Some(db) = database(1_000).await else {
            return;
        };
        let store = db.store();
        let held = store.lock_identity("alice").await.expect("alice's lock");
        let mut session = PgConnection::connect_with(db.options())
            .await
            .expect("session");
        let elsewhere = tokio::spawn(async move {
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(identity_lock_key("alice"))
                .execute(&mut session)
                .await
                .expect("lock");
            session
        });
        let started = tokio::time::Instant::now();
        let waiting = {
            let store = store.clone();
            tokio::spawn(async move {
                let from = tokio::time::Instant::now();
                let error = store.lock_identity("alice").await.err();
                (error, from.elapsed())
            })
        };
        // One request waits for the turn, the other session for the advisory lock.
        db.until_waiting(2).await;
        tokio::time::sleep(Duration::from_millis(600).saturating_sub(started.elapsed())).await;
        drop(held);
        let (error, waited) = waiting.await.expect("task");
        assert!(matches!(error, Some(StoreError::LockTimeout)), "{error:?}");
        assert!(waited < Duration::from_millis(1_400), "{waited:?}");
        elsewhere
            .await
            .expect("the other session")
            .close()
            .await
            .expect("close");

        // A transaction that has the lock waits the whole timeout for later ones.
        let mut lock = store.lock_identity("alice").await.expect("free again");
        let timeout: String = sqlx::query_scalar("SHOW lock_timeout")
            .fetch_one(lock.conn())
            .await
            .expect("lock_timeout");
        assert_eq!(timeout, "1s");
        drop(lock);
        db.drop_database().await.expect("drop");
    }
}
