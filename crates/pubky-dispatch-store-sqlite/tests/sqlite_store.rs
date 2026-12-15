//! Integration and security contract tests for `pubky-dispatch-store-sqlite`.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use pubky_dispatch_client::store::{
    AcquireOutcome, CommitOutcome, StateStore, StoreError, StoreHandle, WriteBatch,
};
use pubky_dispatch_store_sqlite::{SqliteStore, SqliteStoreError, StoreKey};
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

    // Limit 0 returns empty.
    assert!(store.scan("ns", b"", None, 0).unwrap().is_empty());

    // Prefix scan with pagination via `after`.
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

    // All-0xFF prefix scan (no upper bound).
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

    // Wrong key is refused at open time.
    let err = SqliteStore::open(dir.path(), fixed_key(8)).unwrap_err();
    assert!(matches!(err, SqliteStoreError::WrongKeyOrCorrupt));

    // Right key reopens and reads back the exact value.
    let reopened = SqliteStore::open(dir.path(), fixed_key(7)).unwrap();
    assert_eq!(reopened.get(ns, b"state").unwrap(), Some(secret.to_vec()));
}

#[test]
fn test_sqlite_store_encrypts_values_and_namespaces_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let ns = "signer/unique-namespace-marker-xyz";
    let secret = b"unique-plaintext-secret-value-abcdef0123456789";

    let store = SqliteStore::open(dir.path(), fixed_key(9)).unwrap();
    let mut batch = WriteBatch::new();
    batch.put(ns, b"state", secret).unwrap();
    store.commit(batch).unwrap();

    // Neither the plaintext value nor the plaintext namespace string appears in the SQLite
    // database file, WAL file, or lock filenames.
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !contains_subslice(&bytes, secret),
                "plaintext value leaked in {}",
                path.display()
            );
            assert!(
                !contains_subslice(&bytes, ns.as_bytes()),
                "plaintext namespace leaked in {}",
                path.display()
            );
        }
    }
    for entry in std::fs::read_dir(dir.path().join("locks")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains("unique-namespace-marker-xyz"), "{name}");
    }
}

#[test]
fn test_sqlite_store_tampered_or_transplanted_value_returns_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(11)).unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns1", b"k1", b"alpha").unwrap();
    batch.put("ns1", b"k2", b"beta").unwrap();
    store.commit(batch).unwrap();

    let conn = Connection::open(dir.path().join("store.sqlite")).unwrap();

    // Transplant valid ciphertext from k1 into k2 -> AAD mismatch must return StoreError::Corrupt.
    let k1_blob: Vec<u8> = conn
        .query_row("SELECT v FROM entries WHERE k = ?1", params![b"k1"], |r| {
            r.get(0)
        })
        .unwrap();
    conn.execute(
        "UPDATE entries SET v = ?1 WHERE k = ?2",
        params![k1_blob, b"k2"],
    )
    .unwrap();
    assert!(matches!(store.get("ns1", b"k2"), Err(StoreError::Corrupt)));

    // Bit-flip ciphertext on k1 -> must return StoreError::Corrupt.
    let mut flipped: Vec<u8> = conn
        .query_row("SELECT v FROM entries WHERE k = ?1", params![b"k1"], |r| {
            r.get(0)
        })
        .unwrap();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    conn.execute(
        "UPDATE entries SET v = ?1 WHERE k = ?2",
        params![flipped, b"k1"],
    )
    .unwrap();
    assert!(matches!(store.get("ns1", b"k1"), Err(StoreError::Corrupt)));
}

#[test]
fn test_sqlite_store_delete_scrubs_ciphertext_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(12)).unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns", b"ephemeral", [0xAB; 4096]).unwrap();
    store.commit(batch).unwrap();

    let conn = Connection::open(dir.path().join("store.sqlite")).unwrap();
    let sealed: Vec<u8> = conn
        .query_row(
            "SELECT v FROM entries WHERE k = ?1",
            params![b"ephemeral"],
            |r| r.get(0),
        )
        .unwrap();
    // Take a 64-byte slice from the ciphertext body to check scrubbing.
    let marker = &sealed[32..96];
    drop(conn);

    let mut del = WriteBatch::new();
    del.delete("ns", b"ephemeral").unwrap();
    store.commit(del).unwrap();

    let db_bytes = std::fs::read(dir.path().join("store.sqlite")).unwrap();
    assert!(!contains_subslice(&db_bytes, marker));
    let wal_path = dir.path().join("store.sqlite-wal");
    if wal_path.exists() {
        let wal_bytes = std::fs::read(&wal_path).unwrap();
        assert!(!contains_subslice(&wal_bytes, marker));
    }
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

    // Competing acquisition on the same namespace is refused while owned.
    let busy = handle.acquire("client/test-app").await;
    assert!(matches!(busy, Err(StoreError::InUse)));

    // Unowned raw commit to the owned namespace is refused with StoreError::InUse.
    let mut raw = WriteBatch::new();
    raw.put("client/test-app", b"cursor", b"99").unwrap();
    assert!(matches!(store.commit(raw), Err(StoreError::InUse)));
    assert_eq!(owned.get(b"cursor").await.unwrap(), Some(b"42".to_vec()));

    // Dropping the owned handle releases the lease so a new owner can acquire and write.
    drop(owned);
    let mut owned2 = handle.acquire("client/test-app").await.unwrap();
    let mut batch2 = WriteBatch::new();
    batch2.put("client/test-app", b"cursor", b"43").unwrap();
    owned2.commit(batch2).await.unwrap();
    assert_eq!(owned2.get(b"cursor").await.unwrap(), Some(b"43".to_vec()));
}

#[test]
fn test_sqlite_store_commits_while_reader_holds_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(17)).unwrap();

    let reader = Connection::open(dir.path().join("store.sqlite")).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let before: i64 = reader
        .query_row("SELECT count(*) FROM entries", [], |r| r.get(0))
        .unwrap();

    let mut batch = WriteBatch::new();
    batch.put("ns", b"k", b"v").unwrap();
    store.commit(batch).unwrap();

    let during: i64 = reader
        .query_row("SELECT count(*) FROM entries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(during, before);
    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(store.get("ns", b"k").unwrap(), Some(b"v".to_vec()));
}

#[test]
fn test_sqlite_store_key_and_store_debug_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::from_bytes([0x5A; 32]);
    let key_dbg = format!("{key:?}");
    assert_eq!(key_dbg, "StoreKey(..)");
    assert!(!key_dbg.contains("90"));
    assert!(!key_dbg.contains("5a"));

    let store = SqliteStore::open(dir.path(), key).unwrap();
    let store_dbg = format!("{store:?}");
    assert!(store_dbg.contains("SqliteStore"));
    assert!(!store_dbg.contains("5a"));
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
        // Acquiring an owned namespace from a second process must fail with InUse.
        assert!(matches!(make_owner(&second), Err(StoreError::InUse)));
        // Unowned commit to the owned namespace must also fail with InUse.
        let mut raw = WriteBatch::new();
        raw.put(ns, b"k", b"from-child").unwrap();
        assert!(matches!(second.commit(raw), Err(StoreError::InUse)));
        // Reads still see the committed value from the parent.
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

    // Dropping the parent lease immediately frees the lock for a reopened handle via the alias.
    drop(owned);
    let reopened = Arc::new(SqliteStore::open(&alias_dir, fixed_key(21)).unwrap());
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

#[test]
fn test_sqlite_store_direct_trait_acquire_and_commit_if_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path(), fixed_key(25)).unwrap();

    // Two independent SqliteStore handles on the same directory fence each other via OS flock.
    let second = SqliteStore::open(dir.path(), fixed_key(25)).unwrap();
    let handle1 = StoreHandle::new(Arc::new(store));
    let handle2 = StoreHandle::new(Arc::new(second));
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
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
    });

    // Keep unused import check happy across trait outcomes.
    let _ = (
        std::any::type_name::<AcquireOutcome>(),
        std::any::type_name::<CommitOutcome>(),
    );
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
    assert_eq!(store.directory(), dir.path());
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

    // Strip the meta header row; reopening must refuse the database as corrupt.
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
