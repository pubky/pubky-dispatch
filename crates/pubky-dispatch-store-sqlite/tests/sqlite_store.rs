//! Integration and security contract tests for `pubky-dispatch-store-sqlite`.

use std::fs::OpenOptions;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pubky_dispatch_client::store::{
    AcquireOutcome, CommitOutcome, KeyValue, MAX_VALUE_BYTES, StateStore, StoreError, StoreHandle,
    StoreOwner, WriteBatch,
};
use pubky_dispatch_store_sqlite::{SqliteStore, SqliteStoreConfig, SqliteStoreError, StoreKey};
use rusqlite::{Connection, params};

fn fixed_key(byte: u8) -> StoreKey {
    StoreKey::from_bytes([byte; 32])
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn test_sqlite_store_put_get_overwrite_delete_and_delete_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(1)).unwrap();

    assert_eq!(store.get("ns-a", b"k1").unwrap(), None);

    let mut batch = WriteBatch::new();
    batch.put("ns-a", b"a/1", b"v1").unwrap();
    batch.put("ns-a", b"a/2", b"v2").unwrap();
    batch.put("ns-a", b"b/1", b"v3").unwrap();
    batch.put("ns-a", vec![0xFF, 0x01], b"high1").unwrap();
    batch.put("ns-a", vec![0xFF, 0xFF, 0x02], b"high2").unwrap();
    batch.put("ns-b", b"a/1", b"other-ns").unwrap();
    store.commit(batch).unwrap();

    assert_eq!(store.get("ns-a", b"a/1").unwrap(), Some(b"v1".to_vec()));
    assert_eq!(
        store.get("ns-b", b"a/1").unwrap(),
        Some(b"other-ns".to_vec())
    );

    // Overwrite + single delete + prefix delete (including 0xFF prefix edge case) in one batch.
    let mut batch2 = WriteBatch::new();
    batch2.put("ns-a", b"b/1", b"v3-updated").unwrap();
    batch2.delete("ns-a", b"a/1").unwrap();
    batch2.delete_prefix("ns-a", b"a/").unwrap();
    batch2.delete_prefix("ns-a", vec![0xFF, 0xFF]).unwrap();
    store.commit(batch2).unwrap();

    assert_eq!(store.get("ns-a", b"a/1").unwrap(), None);
    assert_eq!(store.get("ns-a", b"a/2").unwrap(), None);
    assert_eq!(
        store.get("ns-a", b"b/1").unwrap(),
        Some(b"v3-updated".to_vec())
    );
    assert_eq!(
        store.get("ns-a", &[0xFF, 0x01]).unwrap(),
        Some(b"high1".to_vec())
    );
    assert_eq!(store.get("ns-a", &[0xFF, 0xFF, 0x02]).unwrap(), None);
    // Other namespace untouched.
    assert_eq!(
        store.get("ns-b", b"a/1").unwrap(),
        Some(b"other-ns".to_vec())
    );

    // Empty delete_prefix clears the entire namespace only.
    let mut clear = WriteBatch::new();
    clear.delete_prefix("ns-a", b"").unwrap();
    store.commit(clear).unwrap();
    assert!(store.scan("ns-a", b"", None, 100).unwrap().is_empty());
    assert_eq!(
        store.get("ns-b", b"a/1").unwrap(),
        Some(b"other-ns".to_vec())
    );
}

#[test]
fn test_sqlite_store_scan_ordering_prefix_after_and_limit() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(2)).unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns", vec![0x00], b"zero").unwrap();
    batch.put("ns", b"p/01", b"one").unwrap();
    batch.put("ns", b"p/02", b"two").unwrap();
    batch.put("ns", b"p/03", b"three").unwrap();
    batch.put("ns", b"q/01", b"q").unwrap();
    batch.put("ns", vec![0xFF, 0x01], b"ff1").unwrap();
    batch.put("ns", vec![0xFF, 0x02], b"ff2").unwrap();
    store.commit(batch).unwrap();

    assert!(store.scan("ns", b"", None, 0).unwrap().is_empty());

    let page1 = store.scan("ns", b"p/", None, 2).unwrap();
    assert_eq!(
        page1,
        vec![
            (b"p/01".to_vec(), b"one".to_vec()),
            (b"p/02".to_vec(), b"two".to_vec()),
        ]
    );
    let page2 = store.scan("ns", b"p/", Some(b"p/02"), 2).unwrap();
    assert_eq!(page2, vec![(b"p/03".to_vec(), b"three".to_vec())]);

    // `after` strictly before `prefix` still returns entries matching `prefix`.
    let from_before = store.scan("ns", b"p/", Some(b"a"), 10).unwrap();
    assert_eq!(from_before.len(), 3);

    // All-0xFF prefix scan.
    let high = store.scan("ns", &[0xFF], None, 10).unwrap();
    assert_eq!(
        high,
        vec![
            (vec![0xFF, 0x01], b"ff1".to_vec()),
            (vec![0xFF, 0x02], b"ff2".to_vec()),
        ]
    );
    let high_after = store.scan("ns", &[0xFF], Some(&[0xFF, 0x01]), 10).unwrap();
    assert_eq!(high_after, vec![(vec![0xFF, 0x02], b"ff2".to_vec())]);
}

#[test]
fn test_sqlite_store_reopen_persists_and_wrong_key_fails() {
    let dir = tempfile::tempdir().unwrap();
    let ns = "signer/secret-identity-name";
    let secret = b"top-secret-signer-state-payload-9999";

    {
        let store = SqliteStore::open(dir.path(), fixed_key(7)).unwrap();
        let mut batch = WriteBatch::new();
        batch.put(ns, b"state", secret).unwrap();
        store.commit(batch).unwrap();
    }

    let err = SqliteStore::open(dir.path(), fixed_key(8)).unwrap_err();
    assert!(matches!(err, SqliteStoreError::WrongKeyOrCorrupt));

    let reopened = SqliteStore::open(dir.path(), fixed_key(7)).unwrap();
    assert_eq!(reopened.get(ns, b"state").unwrap(), Some(secret.to_vec()));
}

#[test]
fn test_sqlite_store_encrypts_keys_values_and_namespaces_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let ns = "client/unique-namespace-marker-xyz";
    let kept_key = b"lc/kept/peer-pubkey-unique-marker-777";
    let deny_key = b"lc/deny/blocked-peer-unique-marker-888";
    let secret = b"unique-plaintext-secret-value-abcdef0123456789";

    let store = SqliteStore::open(dir.path(), fixed_key(9)).unwrap();
    let mut batch = WriteBatch::new();
    // Empty-valued contact and blocklist keys must not leak their key bytes on disk either.
    batch.put(ns, kept_key.as_slice(), b"".as_slice()).unwrap();
    batch.put(ns, deny_key.as_slice(), b"".as_slice()).unwrap();
    batch
        .put(ns, b"attempt/secret-attempt-id-999", secret)
        .unwrap();
    store.commit(batch).unwrap();

    // Verify scan & get round-trip the empty-valued keys cleanly.
    assert_eq!(store.get(ns, kept_key).unwrap(), Some(Vec::new()));
    assert_eq!(store.scan(ns, b"lc/", None, 10).unwrap().len(), 2);

    let forbidden: &[&[u8]] = &[
        secret,
        ns.as_bytes(),
        b"peer-pubkey-unique-marker-777",
        b"blocked-peer-unique-marker-888",
        b"secret-attempt-id-999",
        b"lc/kept/",
        b"lc/deny/",
    ];
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            for needle in forbidden {
                assert!(
                    !contains_subslice(&bytes, needle),
                    "plaintext {:?} leaked in {}",
                    String::from_utf8_lossy(needle),
                    path.display()
                );
            }
        }
    }
    for entry in std::fs::read_dir(dir.path().join("locks")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains("unique-namespace-marker-xyz"), "{name}");
    }
}

#[test]
fn test_sqlite_store_tampered_or_transplanted_value_and_key_return_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(11)).unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns1", b"k1", b"alpha").unwrap();
    batch.put("ns1", b"k2", b"beta").unwrap();
    store.commit(batch).unwrap();

    let conn = Connection::open(dir.path().join("store.sqlite")).unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = {
        let mut stmt = conn
            .prepare("SELECT kid, v_enc FROM entry_values ORDER BY kid")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(rows.len(), 2);

    // Transplant valid value ciphertext from row 0 into row 1 -> AAD mismatch -> Corrupt.
    conn.execute(
        "UPDATE entry_values SET v_enc = ?1 WHERE kid = ?2",
        params![rows[0].1, rows[1].0],
    )
    .unwrap();
    let r1 = store.get("ns1", b"k1");
    let r2 = store.get("ns1", b"k2");
    assert_ne!(
        r1.is_err(),
        r2.is_err(),
        "exactly one transplanted row must fail: r1={r1:?}, r2={r2:?}"
    );
    match (r1, r2) {
        (Err(StoreError::Corrupt), Ok(Some(val))) => assert_eq!(val, b"beta"),
        (Ok(Some(val)), Err(StoreError::Corrupt)) => assert_eq!(val, b"alpha"),
        (other1, other2) => {
            panic!("unexpected transplant outcome: r1={other1:?}, r2={other2:?}")
        }
    }

    // Bit-flip key ciphertext in entry_keys -> scan must return StoreError::Corrupt.
    let mut bad_key: Vec<u8> = conn
        .query_row(
            "SELECT k_enc FROM entry_keys WHERE kid = ?1",
            params![rows[0].0],
            |r| r.get(0),
        )
        .unwrap();
    let last = bad_key.len() - 1;
    bad_key[last] ^= 0x01;
    conn.execute(
        "UPDATE entry_keys SET k_enc = ?1 WHERE kid = ?2",
        params![bad_key, rows[0].0],
    )
    .unwrap();
    assert!(matches!(
        store.scan("ns1", b"", None, 10),
        Err(StoreError::Corrupt)
    ));
}

#[test]
fn test_sqlite_store_delete_and_overwrite_scrubbing_retries_after_concurrent_reader() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(12)).unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns", b"ephemeral", [0xAB; 4096]).unwrap();
    batch.put("ns", b"state", [0xCD; 4096]).unwrap();
    store.commit(batch).unwrap();

    let conn = Connection::open(dir.path().join("store.sqlite")).unwrap();
    let blobs: Vec<Vec<u8>> = {
        let mut stmt = conn.prepare("SELECT v_enc FROM entry_values").unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let markers: Vec<Vec<u8>> = blobs.iter().map(|b| b[32..96].to_vec()).collect();
    assert_eq!(markers.len(), 2);

    // Hold a concurrent snapshot reader open while deleting `ephemeral` and overwriting `state`.
    conn.execute_batch("BEGIN").unwrap();
    let _: i64 = conn
        .query_row("SELECT count(*) FROM entry_values", [], |r| r.get(0))
        .unwrap();

    let started = Instant::now();
    let mut mutate = WriteBatch::new();
    mutate.delete("ns", b"ephemeral").unwrap();
    mutate.put("ns", b"state", [0xEF; 4096]).unwrap();
    store.commit(mutate).unwrap();

    // While the reader holds its snapshot, both the commit's post-write checkpoint and explicit
    // checkpoint() return immediately without stalling for busy_timeout (5 s).
    assert!(!store.checkpoint().unwrap());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "busy checkpoint stalled for {:?}",
        started.elapsed()
    );

    // Release the snapshot reader.
    conn.execute_batch("COMMIT").unwrap();
    drop(conn);

    // A later unrelated put retries the pending WAL truncate automatically.
    let mut later = WriteBatch::new();
    later.put("ns", b"unrelated", b"ok").unwrap();
    store.commit(later).unwrap();

    // Explicit checkpoint also reports clean truncation (Ok(true)).
    assert!(store.checkpoint().unwrap());

    let db_bytes = std::fs::read(dir.path().join("store.sqlite")).unwrap();
    let wal_path = dir.path().join("store.sqlite-wal");
    let wal_bytes = if wal_path.exists() {
        std::fs::read(&wal_path).unwrap()
    } else {
        Vec::new()
    };
    for marker in &markers {
        assert!(!contains_subslice(&db_bytes, marker));
        assert!(!contains_subslice(&wal_bytes, marker));
    }
}

#[test]
fn test_sqlite_store_checkpoint_reports_locked_database_as_not_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(13)).unwrap();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();

    let mut cfg = SqliteStoreConfig::default();
    cfg.busy_timeout = Duration::ZERO;
    cfg.lock_timeout = Duration::ZERO;
    let opened = SqliteStore::open_existing_with_config(dir.path(), fixed_key(13), cfg).unwrap();

    // Another connection takes the database in exclusive locking mode after the open, so the
    // checkpoint's own connection finds it locked.
    let holder = Connection::open(dir.path().join("store.sqlite")).unwrap();
    holder
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; SELECT count(*) FROM meta;")
        .unwrap();
    let started = Instant::now();
    assert!(!opened.checkpoint().unwrap());
    assert!(started.elapsed() < Duration::from_secs(1));
    // The default store answers at once too, not after its busy timeout.
    let started = Instant::now();
    assert!(!store.checkpoint().unwrap());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the checkpoint waited {:?}",
        started.elapsed()
    );

    drop(holder);
    assert!(opened.checkpoint().unwrap());
}

#[test]
fn test_sqlite_store_size_bounds_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(14)).unwrap();

    // WriteBatch itself enforces MAX_VALUE_BYTES and MAX_BATCH_BYTES; verify store handles a
    // full MAX_VALUE_BYTES entry cleanly and rejects oversized batches if constructed.
    let max_val = usize::try_from(MAX_VALUE_BYTES).unwrap();
    let mut batch = WriteBatch::new();
    assert!(batch.put("ns", b"big", vec![0x11; max_val + 1]).is_err());
    batch.put("ns", b"big", vec![0x11; max_val]).unwrap();
    // Adding a second MAX_VALUE_BYTES write exceeds MAX_BATCH_BYTES.
    assert!(batch.put("ns", b"big2", vec![0x22; max_val]).is_err());
    store.commit(batch).unwrap();
    assert_eq!(store.get("ns", b"big").unwrap().unwrap().len(), max_val);
}

#[tokio::test]
async fn test_sqlite_store_works_with_store_handle_and_owned_store_handle() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteStore::open(dir.path(), fixed_key(15)).unwrap());
    let handle = StoreHandle::new(store.clone());

    let mut owned = handle.acquire("client/test-app").await.unwrap();
    let mut batch = WriteBatch::new();
    batch.put("client/test-app", b"cursor", b"42").unwrap();
    owned.commit(batch).await.unwrap();

    let busy = handle.acquire("client/test-app").await;
    assert!(matches!(busy, Err(StoreError::InUse)));

    let mut raw = WriteBatch::new();
    raw.put("client/test-app", b"cursor", b"99").unwrap();
    assert!(matches!(store.commit(raw), Err(StoreError::InUse)));
    assert_eq!(owned.get(b"cursor").await.unwrap(), Some(b"42".to_vec()));

    drop(owned);
    let mut owned2 = handle.acquire("client/test-app").await.unwrap();
    let mut batch2 = WriteBatch::new();
    batch2.put("client/test-app", b"cursor", b"43").unwrap();
    owned2.commit(batch2).await.unwrap();
    assert_eq!(owned2.get(b"cursor").await.unwrap(), Some(b"43".to_vec()));
}

#[tokio::test]
async fn test_sqlite_store_commit_if_not_owner_and_foreign_namespace() {
    struct SpyStore {
        inner: Arc<SqliteStore>,
        captured: Arc<Mutex<Vec<StoreOwner>>>,
    }
    impl StateStore for SpyStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.get(ns, key)
        }
        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<KeyValue>, StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }
        fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
            self.inner.commit(batch)
        }
        fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
            self.captured.lock().unwrap().push(owner);
            self.inner.acquire(ns, owner)
        }
        fn commit_if(
            &self,
            ns: &str,
            owner: StoreOwner,
            batch: WriteBatch,
        ) -> Result<CommitOutcome, StoreError> {
            self.inner.commit_if(ns, owner, batch)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let inner = Arc::new(SqliteStore::open(dir.path(), fixed_key(16)).unwrap());
    let captured = Arc::new(Mutex::new(Vec::new()));
    let spy = Arc::new(SpyStore {
        inner: inner.clone(),
        captured: captured.clone(),
    });
    let handle = StoreHandle::new(spy);

    let owned1 = handle.acquire("ns1").await.unwrap();
    let owned2 = handle.acquire("ns2").await.unwrap();
    let (owner1, owner2) = {
        let list = captured.lock().unwrap();
        (list[0], list[1])
    };

    // Wrong owner for ns1 returns CommitOutcome::NotOwner and applies nothing.
    let mut wrong_batch = WriteBatch::new();
    wrong_batch.put("ns1", b"k", b"v").unwrap();
    assert_eq!(
        inner.commit_if("ns1", owner2, wrong_batch).unwrap(),
        CommitOutcome::NotOwner
    );
    assert_eq!(inner.get("ns1", b"k").unwrap(), None);

    // Foreign namespace batch is rejected before applying anything.
    let mut foreign = WriteBatch::new();
    foreign.put("ns2", b"k", b"v").unwrap();
    assert!(inner.commit_if("ns1", owner1, foreign).is_err());

    // Dropping owned1 makes owner1 stale -> NotOwner.
    drop(owned1);
    let mut stale = WriteBatch::new();
    stale.put("ns1", b"k", b"v").unwrap();
    assert_eq!(
        inner.commit_if("ns1", owner1, stale).unwrap(),
        CommitOutcome::NotOwner
    );
    drop(owned2);
}

#[test]
fn test_sqlite_store_commits_while_reader_holds_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(17)).unwrap();

    let reader = Connection::open(dir.path().join("store.sqlite")).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let before: i64 = reader
        .query_row("SELECT count(*) FROM entry_values", [], |r| r.get(0))
        .unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();

    let during: i64 = reader
        .query_row("SELECT count(*) FROM entry_values", [], |r| r.get(0))
        .unwrap();
    assert_eq!(during, before);
    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(store.get("ns", b"k").unwrap(), Some(b"v".to_vec()));
}

#[test]
fn test_sqlite_store_key_as_bytes_and_debug_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let persisted = *key.as_bytes();
    let key_dbg = format!("{key:?}");
    assert_eq!(key_dbg, "StoreKey(..)");

    let store = SqliteStore::open(dir.path(), key).unwrap();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();
    let store_dbg = format!("{store:?}");
    assert!(store_dbg.contains("SqliteStore"));
    assert!(!store_dbg.to_lowercase().contains(&hex::encode(persisted)));
    assert!(!store_dbg.contains(&format!("{persisted:?}")));
    drop(store);

    // Reopen using the persisted bytes obtained via `as_bytes()`.
    let reloaded = SqliteStore::open(dir.path(), StoreKey::from_bytes(persisted)).unwrap();
    assert_eq!(reloaded.get("ns", b"k").unwrap(), Some(b"v".to_vec()));
}

#[test]
fn test_sqlite_store_blocking_lock_respects_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = SqliteStoreConfig::default();
    cfg.lock_timeout = Duration::from_millis(60);
    let store = SqliteStore::open_with_config(dir.path(), fixed_key(19), cfg).unwrap();

    // Hold `transaction.lock` externally to simulate a stalled unowned commit.
    let tx_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.path().join("locks").join("transaction.lock"))
        .unwrap();
    tx_lock.lock().unwrap();

    let start = Instant::now();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    let err = store.commit(batch).unwrap_err();
    assert!(matches!(err, StoreError::Unavailable));
    assert!(start.elapsed() >= Duration::from_millis(50));
    assert!(start.elapsed() < Duration::from_secs(2));

    tx_lock.unlock().unwrap();
}

#[test]
fn test_sqlite_store_fences_second_process_and_symlink_alias() {
    const CHILD_DIR_ENV: &str = "PUBKY_DISPATCH_SQLITE_LOCK_CHILD_DIR";
    let ns = "signer/cross-process-ns";

    let make_owner = |store: &Arc<SqliteStore>| {
        let handle = StoreHandle::new(store.clone());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async { handle.acquire(ns).await })
    };

    if let Some(child_dir) = std::env::var_os(CHILD_DIR_ENV) {
        let second = Arc::new(SqliteStore::open(Path::new(&child_dir), fixed_key(21)).unwrap());
        assert!(matches!(make_owner(&second), Err(StoreError::InUse)));
        let mut raw = WriteBatch::new();
        raw.put(ns, b"k", b"from-child").unwrap();
        assert!(matches!(second.commit(raw), Err(StoreError::InUse)));
        assert_eq!(second.get(ns, b"k").unwrap(), Some(b"from-parent".to_vec()));
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let real_dir = root.path().join("store");
    std::fs::create_dir(&real_dir).unwrap();
    #[cfg(unix)]
    let alias_dir = {
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&real_dir, &alias).unwrap();
        alias
    };
    #[cfg(not(unix))]
    let alias_dir = real_dir.clone();

    let parent = Arc::new(SqliteStore::open(&real_dir, fixed_key(21)).unwrap());
    let mut owned = make_owner(&parent).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut batch = WriteBatch::new();
        batch.put(ns, b"k", b"from-parent").unwrap();
        owned.commit(batch).await.unwrap();
    });

    let child = Command::new(std::env::current_exe().unwrap())
        .env(CHILD_DIR_ENV, &alias_dir)
        .args([
            "--exact",
            "test_sqlite_store_fences_second_process_and_symlink_alias",
        ])
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(
        String::from_utf8_lossy(&child.stdout).contains("1 passed; 0 failed"),
        "unexpected child output: {}",
        String::from_utf8_lossy(&child.stdout)
    );

    drop(owned);
    let reopened = Arc::new(SqliteStore::open(&alias_dir, fixed_key(21)).unwrap());
    assert_eq!(reopened.directory(), parent.directory());
    let mut owned2 = make_owner(&reopened).unwrap();
    rt.block_on(async {
        let mut batch = WriteBatch::new();
        batch.put(ns, b"k", b"after-release").unwrap();
        owned2.commit(batch).await.unwrap();
    });
    assert_eq!(
        parent.get(ns, b"k").unwrap(),
        Some(b"after-release".to_vec())
    );
}

#[cfg(unix)]
#[test]
fn test_sqlite_store_releases_lock_after_sigkill() {
    use std::io::{BufRead, BufReader, Write as _};

    const CHILD_SIGKILL_ENV: &str = "PUBKY_DISPATCH_SQLITE_SIGKILL_DIR";
    let ns = "signer/sigkill-ns";

    if let Some(child_dir) = std::env::var_os(CHILD_SIGKILL_ENV) {
        let store = Arc::new(SqliteStore::open(Path::new(&child_dir), fixed_key(23)).unwrap());
        let handle = StoreHandle::new(store);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let _owned = rt.block_on(async { handle.acquire(ns).await.unwrap() });
        println!("LOCKED");
        std::io::stdout().flush().unwrap();
        // Hold the lease until killed by parent with SIGKILL.
        std::thread::sleep(Duration::from_secs(60));
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let parent = Arc::new(SqliteStore::open(dir.path(), fixed_key(23)).unwrap());

    struct ChildGuard(Option<std::process::Child>);
    impl ChildGuard {
        fn kill_and_wait(&mut self) {
            if let Some(mut child) = self.0.take() {
                child.kill().unwrap();
                let _ = child.wait().unwrap();
            }
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut child = ChildGuard(Some(
        Command::new(std::env::current_exe().unwrap())
            .env(CHILD_SIGKILL_ENV, dir.path())
            .args([
                "--exact",
                "--nocapture",
                "test_sqlite_store_releases_lock_after_sigkill",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));

    let stdout = child.0.as_mut().unwrap().stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "child exited before acquiring lock");
        if line.trim() == "LOCKED" {
            break;
        }
    }

    let handle = StoreHandle::new(parent.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    // While child lives, acquisition is refused with InUse.
    assert!(matches!(
        rt.block_on(async { handle.acquire(ns).await }),
        Err(StoreError::InUse)
    ));

    // SIGKILL the child and wait for the OS to reap it and release flock.
    child.kill_and_wait();

    let mut owned = rt.block_on(async { handle.acquire(ns).await.unwrap() });
    rt.block_on(async {
        let mut batch = WriteBatch::new();
        batch.put(ns, b"recovered", b"yes").unwrap();
        owned.commit(batch).await.unwrap();
    });
    assert_eq!(parent.get(ns, b"recovered").unwrap(), Some(b"yes".to_vec()));
}

#[tokio::test]
async fn test_sqlite_store_dual_handles_fence_within_process() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(25)).unwrap();
    let second = SqliteStore::open(dir.path(), fixed_key(25)).unwrap();
    let handle1 = StoreHandle::new(Arc::new(store));
    let handle2 = StoreHandle::new(Arc::new(second));

    let mut lease1 = handle1.acquire("ns-shared").await.unwrap();
    assert!(matches!(
        handle2.acquire("ns-shared").await,
        Err(StoreError::InUse)
    ));
    let mut b = WriteBatch::new();
    b.put("ns-shared", b"x", b"1").unwrap();
    lease1.commit(b).await.unwrap();
    drop(lease1);

    let lease2 = handle2.acquire("ns-shared").await.unwrap();
    assert_eq!(lease2.get(b"x").await.unwrap(), Some(b"1".to_vec()));
}

#[test]
fn test_sqlite_store_key_validation_and_generate() {
    assert!(matches!(
        StoreKey::try_from_slice(&[0u8; 16]),
        Err(SqliteStoreError::InvalidKeyLength { len: 16 })
    ));
    let k1 = StoreKey::generate().unwrap();
    let k2 = StoreKey::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), k1).unwrap();
    assert_eq!(
        store.directory(),
        std::fs::canonicalize(dir.path()).unwrap()
    );
    assert!(matches!(
        SqliteStore::open(dir.path(), k2),
        Err(SqliteStoreError::WrongKeyOrCorrupt)
    ));
}

#[test]
fn test_sqlite_store_rejects_populated_db_without_header() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(30)).unwrap();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();
    drop(store);

    let conn = Connection::open(dir.path().join("store.sqlite")).unwrap();
    conn.execute("DELETE FROM meta", []).unwrap();
    drop(conn);

    assert!(matches!(
        SqliteStore::open(dir.path(), fixed_key(30)),
        Err(SqliteStoreError::WrongKeyOrCorrupt)
    ));
}

#[test]
fn test_sqlite_store_concurrent_open_on_fresh_dir() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let p = path.clone();
            std::thread::spawn(move || {
                let store = SqliteStore::open(&p, fixed_key(33)).unwrap();
                let mut batch = WriteBatch::new();
                batch
                    .put(
                        "ns",
                        format!("k{i}").into_bytes(),
                        format!("v{i}").into_bytes(),
                    )
                    .unwrap();
                store.commit(batch).unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let store = SqliteStore::open(&path, fixed_key(33)).unwrap();
    assert_eq!(store.scan("ns", b"k", None, 10).unwrap().len(), 4);
}

#[test]
fn test_sqlite_store_open_existing_does_not_mutate_missing_or_zero_byte_db() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent");
    assert!(matches!(
        SqliteStore::open_existing(&missing, fixed_key(40)),
        Err(SqliteStoreError::NotFound)
    ));
    assert!(!missing.exists());

    // A 0-byte store.sqlite left by a crashed first init is reported as NotFound and untouched.
    let zero_dir = dir.path().join("zero");
    std::fs::create_dir_all(zero_dir.join("locks")).unwrap();
    std::fs::write(zero_dir.join("store.sqlite"), b"").unwrap();
    assert!(matches!(
        SqliteStore::open_existing(&zero_dir, fixed_key(40)),
        Err(SqliteStoreError::NotFound)
    ));
    assert_eq!(
        std::fs::metadata(zero_dir.join("store.sqlite"))
            .unwrap()
            .len(),
        0
    );

    // Valid store opens cleanly; wrong key fails with WrongKeyOrCorrupt.
    let live_dir = dir.path().join("live");
    let store = SqliteStore::open(&live_dir, fixed_key(40)).unwrap();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();
    drop(store);

    let existing = SqliteStore::open_existing(&live_dir, fixed_key(40)).unwrap();
    assert_eq!(existing.get("ns", b"k").unwrap(), Some(b"v".to_vec()));
    assert!(matches!(
        SqliteStore::open_existing(&live_dir, fixed_key(41)),
        Err(SqliteStoreError::WrongKeyOrCorrupt)
    ));
}

#[test]
fn test_sqlite_store_open_existing_zero_timeout_returns_busy_when_locked() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(42)).unwrap();
    drop(store);

    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.path().join("locks").join("init.lock"))
        .unwrap();
    lock_file.try_lock().unwrap();

    let mut cfg = SqliteStoreConfig::default();
    cfg.busy_timeout = Duration::ZERO;
    cfg.lock_timeout = Duration::ZERO;
    let start = Instant::now();
    let res = SqliteStore::open_existing_with_config(dir.path(), fixed_key(42), cfg);
    assert!(matches!(res, Err(SqliteStoreError::Busy)));
    assert!(start.elapsed() < Duration::from_secs(1));

    lock_file.unlock().unwrap();
    assert!(SqliteStore::open_existing(dir.path(), fixed_key(42)).is_ok());
}

#[test]
fn test_sqlite_store_ops_after_db_unlink_fail_without_recreating_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(43)).unwrap();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();

    let db_path = dir.path().join("store.sqlite");
    let wal_path = dir.path().join("store.sqlite-wal");
    let shm_path = dir.path().join("store.sqlite-shm");
    std::fs::remove_file(&db_path).unwrap();
    let _ = std::fs::remove_file(&wal_path);
    let _ = std::fs::remove_file(&shm_path);

    let assert_absent = |op: &str| {
        assert!(
            !db_path.exists(),
            "{op} must not recreate missing store.sqlite"
        );
        assert!(
            !wal_path.exists(),
            "{op} must not recreate missing store.sqlite-wal"
        );
        assert!(
            !shm_path.exists(),
            "{op} must not recreate missing store.sqlite-shm"
        );
    };

    assert_eq!(store.get("ns", b"k"), Err(StoreError::Unavailable));
    assert_absent("get");

    assert_eq!(
        store.scan("ns", b"", None, 10),
        Err(StoreError::Unavailable)
    );
    assert_absent("scan");

    let mut batch = WriteBatch::new();
    batch.put("ns", b"k2", b"v2").unwrap();
    assert_eq!(store.commit(batch), Err(StoreError::Unavailable));
    assert_absent("commit");

    assert_eq!(store.checkpoint(), Err(StoreError::Unavailable));
    assert_absent("checkpoint");

    assert!(matches!(
        SqliteStore::open_existing(dir.path(), fixed_key(43)),
        Err(SqliteStoreError::NotFound)
    ));
    assert_absent("open_existing");
}

#[test]
fn test_sqlite_store_open_existing_refuses_non_wal_database() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(44)).unwrap();
    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();
    drop(store);

    let db_path = dir.path().join("store.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            .unwrap();
        assert!(mode.eq_ignore_ascii_case("delete"), "{mode}");
    }

    assert!(matches!(
        SqliteStore::open_existing(dir.path(), fixed_key(44)),
        Err(SqliteStoreError::WrongKeyOrCorrupt)
    ));

    // Verify open_existing did not mutate the database back into WAL mode.
    let conn = Connection::open(&db_path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert!(mode.eq_ignore_ascii_case("delete"), "{mode}");
}

#[cfg(unix)]
#[test]
fn test_sqlite_store_enforces_private_permissions_on_preexisting_dir() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let store_dir = root.path().join("preexisting");
    let locks_dir = store_dir.join("locks");
    std::fs::create_dir_all(&locks_dir).unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&locks_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let store = SqliteStore::open(&store_dir, fixed_key(45)).unwrap();
    let db_path = store_dir.join("store.sqlite");
    assert_eq!(
        std::fs::metadata(&store_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&locks_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(store);

    // Reopening also tightens permissions if they were loosened after initialization.
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&locks_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let _reopened = SqliteStore::open(&store_dir, fixed_key(45)).unwrap();
    assert_eq!(
        std::fs::metadata(&store_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&locks_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn test_sqlite_store_unowned_commit_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(46)).unwrap();

    let mut initial = WriteBatch::new();
    for i in 0..8u8 {
        initial
            .put("ns-a", format!("item/{i}").into_bytes(), vec![i; 64])
            .unwrap();
        initial
            .put("ns-b", format!("keep/{i}").into_bytes(), vec![i + 1; 32])
            .unwrap();
    }
    store.commit(initial).unwrap();

    let mut mutate = WriteBatch::new();
    mutate.put("ns-a", b"item/0", b"updated").unwrap();
    mutate.delete("ns-a", b"item/1").unwrap();
    mutate.delete("ns-a", b"item/2").unwrap();
    mutate.delete_prefix("ns-b", b"keep/").unwrap();
    mutate.put("ns-b", b"after", b"fresh").unwrap();
    store.commit(mutate).unwrap();

    assert_eq!(
        store.get("ns-a", b"item/0").unwrap(),
        Some(b"updated".to_vec())
    );
    assert_eq!(store.get("ns-a", b"item/1").unwrap(), None);
    assert_eq!(store.get("ns-a", b"item/2").unwrap(), None);
    assert_eq!(store.get("ns-a", b"item/3").unwrap(), Some(vec![3u8; 64]));
    assert_eq!(
        store.scan("ns-b", b"", None, 10).unwrap(),
        vec![(b"after".to_vec(), b"fresh".to_vec())]
    );
}
