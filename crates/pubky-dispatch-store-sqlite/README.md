# pubky-dispatch-store-sqlite

Optional encrypted SQLite implementation of `pubky_dispatch_client::store::StateStore` for native
and mobile Pubky Dispatch hosts (both client apps and signer apps).

## Guarantees provided

This crate implements the `StateStore` contract (Dispatch spec 3.1):

- **Crash-atomic and durable commits:** every `commit` and `commit_if` runs inside a single
  `BEGIN IMMEDIATE` SQLite transaction with `PRAGMA journal_mode = WAL` and
  `PRAGMA synchronous = FULL`. Commit errors are mapped conservatively to `StoreError::Unknown`.
- **Authenticated encryption at rest:** every stored value is encrypted with
  XChaCha20-Poly1305 using a fresh 24-byte random nonce per write, with AAD binding the format
  version, namespace, and key so values cannot be swapped across keys or namespaces. Namespace
  names are stored in SQLite and lock filenames as keyed BLAKE3 digests rather than plaintext.
  Opening an existing store verifies a keyed header sentinel so a wrong key fails immediately.
- **Real deletion:** enables `PRAGMA secure_delete = ON` and `PRAGMA temp_store = MEMORY`, and
  truncates the WAL (`PRAGMA wal_checkpoint(TRUNCATE)`) after batches containing deletes so
  deleted ciphertext is scrubbed from disk.
- **Cross-process exclusive namespace ownership:** acquires per-namespace OS file locks
  (`std::fs::File::try_lock`) in `<dir>/locks/` without ever replacing live lock inodes, holds
  the lease through `commit_if`, fences unowned `commit` calls with `StoreError::InUse`, and
  explicitly unlocks on `StoreLease` drop.

## What the host still supplies

- **Key management:** generate and store the 32-byte `StoreKey` in device-bound, non-backed-up
  secure storage (for example iOS Keychain `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or
  Android Keystore).
- **Backup exclusion:** exclude the store directory from OS and cloud backups (for example
  `NSURLIsExcludedFromBackupKey` on iOS and `noBackupFilesDir` / `android:allowBackup="false"`
  on Android).

## Scope and key metadata note

Value bytes and namespace identifiers are protected cryptographically on disk. Entry key bytes
remain indexed in the SQLite B-tree so `StateStore::scan` executes ordered prefix scans without
decrypting the full namespace. Hosts that also want key lengths and key bytes hidden at the page
level can layer filesystem or full-database encryption underneath.
