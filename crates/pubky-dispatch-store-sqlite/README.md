# pubky-dispatch-store-sqlite

Optional encrypted SQLite implementation of `pubky_dispatch_client::store::StateStore` for native
and mobile Pubky Dispatch hosts with small namespaces, such as signers.

## Opening a store

- `SqliteStore::open(dir, key)` creates `dir`, the database and its key-check header when they
  are missing, and otherwise verifies `key` against the header. A key that does not match fails
  with `SqliteStoreError::WrongKeyOrCorrupt`.
- Use `SqliteStore::open_existing(dir, key)` when you expect a store to exist.
  It returns `SqliteStoreError::NotFound` if `dir`, its `locks` directory or the database is
  missing, or if the database file is empty. It creates none of them.
- The `_with_config` forms take a `SqliteStoreConfig` (`busy_timeout` and `lock_timeout`, both
  5 seconds by default, and `checkpoint_on_mutation`, on by default).
- A key comes from `StoreKey::generate()` for a new store, or from `StoreKey::from_bytes` or
  `StoreKey::try_from_slice` for the 32 bytes the host kept (see below).

## Scan cost

SQLite indexes keys by a digest, which hides their byte order. A point lookup uses that
index. Each call to `scan` with a positive limit opens every key in the namespace to select
one page in byte order, even when the prefix has no matches. It opens values only for the
returned rows. This exceeds the cost required by [`StateStore::scan`](../pubky-dispatch-client/src/store/mod.rs).
For a long history, use a store that can seek to the prefix or cursor and read just the
requested range.

## Guarantees provided

The store provides these guarantees (Dispatch spec 3.1):

- **Crash-atomic and durable commits:** every `commit` and `commit_if` runs inside a single
  `BEGIN IMMEDIATE` SQLite transaction with `PRAGMA journal_mode = WAL`,
  `PRAGMA synchronous = FULL`, `PRAGMA fullfsync = ON`, and `PRAGMA checkpoint_fullfsync = ON`
  (issuing `F_FULLFSYNC` on Apple platforms; no-op elsewhere). Commit errors map conservatively to
  `StoreError::Unknown`.
- **Authenticated encryption of keys, values, and namespaces at rest:**
  - Every entry's **key** (`entry_keys`) and **value** (`entry_values`) are sealed independently
    with XChaCha20-Poly1305 using fresh 24-byte random nonces and domain-separated BLAKE3 subkeys.
    Associated data binds format version, namespace, and key so ciphertext cannot be transplanted
    across entries or namespaces.
  - Namespace strings, SQLite lookup keys, and lock filenames are stored as keyed BLAKE3 digests
    rather than plaintext, so even empty-valued keys (such as peer or deny-list entries) leave no
    plaintext identifiers on disk.
  - Opening an existing store verifies a keyed header sentinel so a wrong key fails immediately.
- **Real deletion and WAL scrubbing:** enables `PRAGMA secure_delete = ON` and
  `PRAGMA temp_store = MEMORY`, runs `PRAGMA wal_checkpoint(TRUNCATE)` after deletes and
  overwrites, tracks a retry flag when a concurrent reader reports `busy = 1`, retries on later
  commits, and exposes `SqliteStore::checkpoint()` for explicit scrubbing at shutdown or
  hand-over.
- **Cross-process exclusive namespace ownership:** acquires per-namespace OS file locks
  (`std::fs::File::try_lock`) in `<dir>/locks/` without ever replacing live lock inodes, holds
  the lease through `commit_if`, fences unowned `commit` calls with `StoreError::InUse`, bounds
  short-lived serialization locks with `SqliteStoreConfig::lock_timeout`, and explicitly unlocks
  on `StoreLease` drop.

## What the host still supplies

- **Key management:** generate (`StoreKey::generate()`) or supply a 32-byte `StoreKey` kept in
  device-bound, non-backed-up secure storage (for example iOS Keychain
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or Android Keystore). Use
  `StoreKey::as_bytes()` to persist a newly generated key.
- **Backup exclusion:** exclude the store directory from OS and cloud backups (for example
  `NSURLIsExcludedFromBackupKey` on iOS and `noBackupFilesDir` / `android:allowBackup="false"`
  on Android).
- **iOS App Group containers (`0xdead10cc`):** drop all open `StoreLease` / `OwnedStoreHandle`
  instances (shut down open signers and clients) before app suspension so iOS does not terminate
  the app for holding file locks inside a shared container while suspended.
- **iOS static libraries:** bundling `libsqlite3-sys` into a staticlib linked alongside Apple's
  system `libsqlite3` can collide on C symbols unless SQLite symbols are hidden in the archive.
