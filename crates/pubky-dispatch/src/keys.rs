//! The service key and the push keys (Dispatch spec 6.5, Dispatch wire 7.1, 8.1).
//!
//! The service signs with its current key, the service key, for every answer it can't tie to
//! an account and every account whose newest `identity.json` names it (Dispatch wire 7.1,
//! 7.3). After the operator changes the service key, the store keeps each earlier key, which
//! answers the accounts that haven't moved to the new one yet (Dispatch spec 12.5). The key
//! store holds them and the push keys that sign webhooks (Dispatch wire 8.1). The mark store lies beside it, in the same
//! directory: the per-account marks, the retirements and the erasures' records
//! ([`crate::marks`]).
//!
//! [`KeyStore`] is the interface, ready for an HSM or a KMS. [`FileKeyStore`] keeps the keys
//! in files on a disk of their own, written and synced before an answer goes out. Secret keys
//! never leave the key store: callers get public keys and signatures.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    future::Future,
    io::{Read, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
};

use ed25519_dalek::SigningKey;
use parking_lot::Mutex;
use pubky_dispatch_core::{
    chain::{ChainTip, SignedHead},
    signing::Signs,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The longest identity a file of the mark store names, in characters.
const MAX_IDENTITY_LEN: usize = 64;

/// The service key's file under the store's directory: its 32-byte secret seed.
const SERVICE_KEY_FILE: &str = "service-key";

/// The next service key's file, while a key change is under way ([`FileKeyStore::change_key`]).
const NEXT_KEY_FILE: &str = "next-service-key";

/// [`KeyStoreError::ChangeUnfinished`] while `root` holds a next key, whatever kind of entry
/// it is; a read of the directory that fails is that failure, never a settled store.
fn change_settled(root: &Path) -> Result<(), KeyStoreError> {
    match fs::symlink_metadata(root.join(NEXT_KEY_FILE)) {
        Ok(_) => Err(KeyStoreError::ChangeUnfinished),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// The directory of the earlier service keys, each in a file named by its public key in hex.
const EARLIER_DIR: &str = "earlier";

/// The key store settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeysConfig {
    /// The directory of the file key store. Required to run the service. Put it on a disk
    /// that database backups don't cover, and back up the service key on its own.
    pub path: Option<PathBuf>,
    /// How many days the operator keeps database backups: the mark store keeps each
    /// erasure's record that long, so a database restored from any kept backup erases the account
    /// again (Dispatch spec 6.5). Unset, the store keeps every erasure's record for good.
    pub backup_retention_days: Option<u64>,
}

/// The readiness check of the file key store: its directories are there and readable.
#[derive(Clone, Debug)]
pub struct KeyStoreReadiness(pub FileKeyStore);

impl crate::admin::ReadinessCheck for KeyStoreReadiness {
    fn name(&self) -> &str {
        "keys"
    }

    fn check(&self) -> crate::admin::CheckFuture<'_> {
        let root = self.0.root().to_path_buf();
        Box::pin(async move {
            for dir in DIRS {
                fs::read_dir(root.join(dir))
                    .map_err(|_| format!("the key store's {dir} directory isn't readable"))?;
            }
            Ok(())
        })
    }
}

/// The ID of one push key: 32 lowercase hex digits, chosen at random.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyId(String);

impl KeyId {
    /// Parse a key ID.
    pub fn parse(text: &str) -> Result<Self, KeyStoreError> {
        if text.len() == 32
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(text.to_string()))
        } else {
            Err(KeyStoreError::InvalidId)
        }
    }

    /// The ID as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A new random ID, for a key whose deletion is owed before it exists
    /// ([`KeyStore::generate_as`]).
    pub fn random() -> Result<Self, KeyStoreError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| KeyStoreError::Random)?;
        Ok(Self(hex::encode(raw)))
    }
}

impl TryFrom<String> for KeyId {
    type Error = KeyStoreError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<KeyId> for String {
    fn from(id: KeyId) -> Self {
        id.0
    }
}

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A newly generated push key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceKey {
    /// Its ID in the key store.
    pub id: KeyId,
    /// Its Ed25519 public key.
    pub public: [u8; 32],
}

/// What a key store can fail at.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// No key with this ID.
    #[error("no such key")]
    NotFound,
    /// Another process holds the key store's directory ([`FileKeyStore::lock_dir`]).
    #[error("the key store at {0} is in use by another process")]
    InUse(String),
    /// A key ID or identity that isn't well formed.
    #[error("invalid key ID or identity")]
    InvalidId,
    /// Stored key material that doesn't decode.
    #[error("corrupt key store entry: {0}")]
    Corrupt(String),
    /// The storage failed.
    #[error("key store storage: {0}")]
    Io(#[from] std::io::Error),
    /// No randomness for a new key.
    #[error("no randomness for a new key")]
    Random,
    /// A service key change was left unfinished ([`FileKeyStore::change_key`]).
    #[error("a service key change is unfinished: run change-service-key again")]
    ChangeUnfinished,
}

/// A future returned by a [`KeyStore`] method.
pub type KeyFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeyStoreError>> + Send + 'a>>;

/// Holds the service key and the push keys.
///
/// Every write is durable when its future resolves. A write runs to its end, in order with
/// the store's other writes, even if its caller stops waiting.
pub trait KeyStore: Send + Sync {
    /// The current service key's signer: the key the service's enrollments answer and every
    /// answer it can't tie to an account is signed with (Dispatch wire 7.1).
    fn current(&self) -> ServiceSigner;

    /// The signer of the service key whose public key is `public`, if the store holds it,
    /// the current key or an earlier one: the key an account is answered with (Dispatch wire
    /// 7.3, Table 2).
    fn signer_for(&self, public: &[u8; 32]) -> Option<ServiceSigner>;

    /// Generate a new push key under `id`, an ID the caller chose ([`KeyId::random`]), so the
    /// caller can owe its deletion durably before it exists (Dispatch wire 8.1). An `id`
    /// already in use is refused.
    fn generate_as<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, ServiceKey>;

    /// The public key of push key `id`.
    fn public_key<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, [u8; 32]>;

    /// A signer for push key `id`, which signs webhooks (Dispatch wire 8.2).
    fn signer<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, ServiceSigner>;

    /// Delete push key `id`, for good.
    fn delete<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, ()>;
}

/// A key's signer: it signs `lp(label, fields...)` under a Dispatch label, for the core's
/// signing functions (Dispatch wire 2.1). The secret key stays inside it.
#[derive(Clone)]
pub struct ServiceSigner(Arc<dyn Signs + Send + Sync>);

impl ServiceSigner {
    /// A signer over `key`, for a key store that holds keys in memory or behind its own
    /// signing interface, such as an HSM's.
    pub fn new(key: Arc<dyn Signs + Send + Sync>) -> Self {
        Self(key)
    }
}

impl std::fmt::Debug for ServiceSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceSigner")
            .field("public", &hex::encode(self.0.public_key()))
            .finish_non_exhaustive()
    }
}

impl Signs for ServiceSigner {
    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    fn sign_fields(&self, label: &str, fields: &[&[u8]]) -> [u8; 64] {
        self.0.sign_fields(label, fields)
    }
}

/// Sign the head at `tip` for `identity` (Dispatch wire 6.7). The caller signs only under the
/// account's lock, with the key and under the verdict the request judged there (Dispatch wire
/// 7.3 step 10, Table 2); the mark moves once the head's state is durable
/// ([`crate::marks::MarkStore::advance`]).
pub fn sign_head(signer: &ServiceSigner, identity: &[u8; 32], tip: &ChainTip) -> SignedHead {
    SignedHead::sign(signer, identity, tip)
}

/// Sign a checkpoint at `at`, a chain item at or before `head`'s in its current sequence, for
/// `identity` (Dispatch spec 6.5, 8.3; wire 7.4.4, 10.5): a head at an earlier `seq` of the
/// chain the account holds, not a state behind its mark. `at` names the generation its stub
/// was chained under, which is an earlier one of the sequence for a stub a key change in place
/// continued (Dispatch spec 12.5), so an app that continues from the checkpoint verifies the
/// kept stubs after it under their own generations; it is signed with the key the account is
/// answered with now. The caller signs one only while the verdict finds the account's state
/// at or past its mark (Dispatch wire 7.3 step 10). `None` for an `at` outside `head`'s chain
/// or sequence.
pub fn sign_checkpoint(
    signer: &ServiceSigner,
    identity: &[u8; 32],
    head: &crate::store::AccountHead,
    at: &ChainTip,
) -> Option<SignedHead> {
    let tip = head.chain_tip();
    if !head.in_sequence(at.generation) || at.seq > tip.seq {
        return None;
    }
    Some(SignedHead::sign(signer, identity, at))
}

/// A key store in files under one directory:
///
/// - `service-key`: the service key's 32-byte secret seed, made when the store is first
///   opened;
/// - `earlier/<public key in hex>`: each earlier service key's seed, kept after a key change
///   ([`FileKeyStore::change_key`]) for the accounts that still name it;
/// - `next-service-key`: the next service key's seed, while a key change is under way;
/// - `keys/<id>`: a push key's 32-byte secret seed;
/// - `accounts/`: the mark store: the marks, the retirements, the erasures' records and the
///   store's identity ([`crate::marks`]).
///
/// Every file is readable by the owner only, and written to a temporary file, synced,
/// renamed into place and its directory synced, so a crash leaves the old content or the new,
/// never a mix. A write that fails may have landed its rename without the directory sync, so
/// nothing the store reads from a file counts as written before a directory sync covers it:
/// a retry that finds its file in place repeats the sync before it reports success, writes
/// the file again or is refused, and the store syncs its directories when it opens, before it
/// reads them. Put the directory on a disk that database backups don't cover, and back up
/// the service keys on their own: losing one loses the key the clients pinned.
///
/// The store refuses to open while a key change is unfinished, or when an earlier key's file
/// doesn't read as the key its name says.
///
/// One process at a time may use a directory.
///
/// Opening the store first removes the temporary files a crash before their rename left
/// behind: only those its writer names, for a file it writes in that directory.
#[derive(Clone)]
pub struct FileKeyStore {
    inner: Arc<Inner>,
}

/// The store's directory, and how its files are written and synced.
struct Disk {
    root: PathBuf,
    /// Fails directory syncs and tracks what a crash would undo, for tests.
    #[cfg(test)]
    faults: Arc<Mutex<Faults>>,
}

struct Inner {
    disk: Disk,
    /// The service key, read or made at open.
    service: Arc<SigningKey>,
    /// The earlier service keys, by public key, read at open.
    earlier: HashMap<[u8; 32], Arc<SigningKey>>,
    keys: Mutex<HashMap<KeyId, Arc<SigningKey>>>,
    /// Held around every deletion, inside the blocking task
    /// that does it. A caller that stops waiting can't release it early: the task runs to its
    /// end, so writes land in the order they were checked.
    writes: Mutex<()>,
}

/// The directories under the store's root.
const DIRS: [&str; 2] = ["keys", EARLIER_DIR];

/// Whether a file name is one the store writes in a directory ([`KEY_FILES`]).
type IsKeyFile = fn(&str) -> bool;

/// The files the store writes, by their directory under the store's root (`""` for the root
/// itself). Opening the store removes the temporary files of these names a crash left behind
/// ([`temp_file_target`]), and leaves every other entry alone.
const KEY_FILES: [(&str, IsKeyFile); 3] = [
    ("", |name| name == SERVICE_KEY_FILE || name == NEXT_KEY_FILE),
    ("keys", |name| KeyId::parse(name).is_ok()),
    (EARLIER_DIR, is_earlier_key_name),
];

/// Whether `name` is an earlier service key file's: its public key in lowercase hex.
fn is_earlier_key_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Directory syncs that fail on request, and a model of a crash: every rename and removal
/// no directory sync covers yet, which a crash may undo.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Faults {
    /// How many of a directory's next syncs fail.
    failing: HashMap<PathBuf, usize>,
    /// A directory whose one sync fails after this many more succeed.
    delayed: HashMap<PathBuf, usize>,
    /// Each rename or removal not yet covered by a sync of its directory, with the content
    /// the file had before it, if it existed.
    unsynced: Vec<(PathBuf, Option<Vec<u8>>)>,
}

#[cfg(test)]
impl Faults {
    /// Fail the next `times` syncs of `dir`.
    pub(crate) fn fail_sync(&mut self, dir: &Path, times: usize) {
        self.failing.insert(dir.to_path_buf(), times);
    }

    /// Fail one sync of `dir`, after the next `skip` succeed.
    pub(crate) fn fail_sync_after(&mut self, dir: &Path, skip: usize) {
        self.delayed.insert(dir.to_path_buf(), skip);
    }

    /// Whether this sync of `dir` fails.
    pub(crate) fn fails(&mut self, dir: &Path) -> bool {
        if let Some(left) = self.delayed.get_mut(dir) {
            if *left == 0 {
                self.delayed.remove(dir);
                return true;
            }
            *left -= 1;
        }
        match self.failing.get_mut(dir) {
            Some(left) if *left > 0 => {
                *left -= 1;
                true
            }
            _ => false,
        }
    }

    /// A rename onto `path` or its removal landed: `before` is what the file held.
    pub(crate) fn changed(&mut self, path: &Path, before: Option<Vec<u8>>) {
        self.unsynced.push((path.to_path_buf(), before));
    }

    /// A sync of `dir` succeeded: a crash no longer undoes the changes in it.
    pub(crate) fn synced(&mut self, dir: &Path) {
        self.unsynced.retain(|(path, _)| path.parent() != Some(dir));
    }

    /// Crash: undo every change no directory sync covers, newest first.
    pub(crate) fn crash(&mut self) {
        while let Some((path, before)) = self.unsynced.pop() {
            match before {
                Some(bytes) => fs::write(&path, bytes).expect("restore"),
                None => fs::remove_file(&path).expect("remove"),
            }
        }
    }
}

impl std::fmt::Debug for FileKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeyStore")
            .field("root", &self.inner.disk.root)
            .finish_non_exhaustive()
    }
}

impl FileKeyStore {
    /// Open the key store at `root`, creating its directories, and the service key, if they
    /// don't exist.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        Self::start(Disk::new(root.into()), None)
    }

    /// Open the key store at `root` with the service key `seed` where it holds none yet, for
    /// tests that replay the vectors' fixed key.
    #[cfg(any(test, feature = "test-util"))]
    pub fn open_with_service_seed(
        root: impl Into<PathBuf>,
        seed: [u8; 32],
    ) -> Result<Self, KeyStoreError> {
        Self::start(Disk::new(root.into()), Some(seed))
    }

    /// Open the key store at `root` with `faults`, which outlive it: a test's next store on
    /// the same directory takes them over, as the next process takes over the disk.
    #[cfg(test)]
    fn open_with_faults(
        root: impl Into<PathBuf>,
        faults: Arc<Mutex<Faults>>,
    ) -> Result<Self, KeyStoreError> {
        let mut disk = Disk::new(root.into());
        disk.faults = faults;
        Self::start(disk, None)
    }

    fn start(disk: Disk, seed: Option<[u8; 32]>) -> Result<Self, KeyStoreError> {
        for dir in DIRS {
            create_private_dir(&disk.root.join(dir))?;
        }
        for (dir, is_key_file) in KEY_FILES {
            let dir = if dir.is_empty() {
                disk.root.clone()
            } else {
                disk.root.join(dir)
            };
            disk.remove_stale_temp_files(&dir, is_key_file)?;
        }
        // An earlier process may have landed a rename or a removal and stopped before its
        // directory sync, or failed it: the file is there to read, and a crash could still
        // undo it. Sync every directory before reading any key, so the service key is durable
        // before it is used.
        for dir in DIRS {
            disk.sync_dir(&disk.root.join(dir))?;
        }
        disk.sync_dir(&disk.root)?;
        change_settled(&disk.root)?;
        let earlier = read_earlier_keys(&disk.root)?
            .into_iter()
            .map(|(public, key)| (public, Arc::new(key)))
            .collect();
        let path = disk.root.join(SERVICE_KEY_FILE);
        let service = match read_seed_file(&path) {
            Ok(key) => key,
            Err(KeyStoreError::NotFound) => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                match seed {
                    Some(seed) => *fresh = seed,
                    None => getrandom::fill(fresh.as_mut()).map_err(|_| KeyStoreError::Random)?,
                }
                disk.write_atomic(&path, fresh.as_ref(), true)?;
                SigningKey::from_bytes(&fresh)
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                disk,
                service: Arc::new(service),
                earlier,
                keys: Mutex::new(HashMap::new()),
                writes: Mutex::new(()),
            }),
        })
    }

    /// The directory.
    pub fn root(&self) -> &Path {
        &self.inner.disk.root
    }

    /// Change the service key of the store at `root`, which `_lock` holds for this process,
    /// with the service stopped (`pubky-dispatch change-service-key`). Returns the new key's
    /// public key. The outgoing key is kept as an earlier key, and still answers every
    /// account that names it until a generation start there names the new one (Dispatch
    /// spec 12.5; Dispatch wire 7.3, Table 3).
    ///
    /// Every step is durable before the next, and the change survives a crash at any point:
    ///
    /// 1. the next key is written to `next-service-key`, unless an unfinished change left
    ///    one, which is taken;
    /// 2. the current key is written to `earlier/`;
    /// 3. `next-service-key` is renamed onto `service-key`.
    ///
    /// A crash before step 1 is durable changes nothing. From then until step 3 is durable,
    /// the store refuses to open, and running the change again finishes it with the same
    /// next key. After it, the change is done, and the new key is returned only then.
    pub fn change_key(
        root: impl AsRef<Path>,
        _lock: &KeyDirLock,
    ) -> Result<[u8; 32], KeyStoreError> {
        Self::change_key_on(&Disk::new(root.as_ref().to_path_buf()))
    }

    fn change_key_on(disk: &Disk) -> Result<[u8; 32], KeyStoreError> {
        let earlier_dir = disk.root.join(EARLIER_DIR);
        create_private_dir(&earlier_dir)?;
        // Whatever an earlier run landed counts once a sync covers it.
        disk.sync_dir(&earlier_dir)?;
        disk.sync_dir(&disk.root)?;
        let current_path = disk.root.join(SERVICE_KEY_FILE);
        let next_path = disk.root.join(NEXT_KEY_FILE);
        let current = read_seed_file(&current_path)?;
        let next = match read_seed_file(&next_path) {
            Ok(next) => next,
            Err(KeyStoreError::NotFound) => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                getrandom::fill(fresh.as_mut()).map_err(|_| KeyStoreError::Random)?;
                disk.write_atomic(&next_path, fresh.as_ref(), true)?;
                SigningKey::from_bytes(&fresh)
            }
            Err(error) => return Err(error),
        };
        let outgoing = current.verifying_key().to_bytes();
        let incoming = next.verifying_key().to_bytes();
        if incoming == outgoing {
            return Err(KeyStoreError::Corrupt(
                "the next key is the current one".into(),
            ));
        }
        let seed = Zeroizing::new(current.to_bytes());
        disk.write_atomic(
            &earlier_dir.join(hex::encode(outgoing)),
            seed.as_ref(),
            false,
        )?;
        disk.rename(&next_path, &current_path)?;
        disk.sync_dir(&disk.root)?;
        Ok(incoming)
    }

    /// Hold the directory `root` for this process alone, as long as the lock lives: an
    /// exclusive lock on its `lock` file, which the operating system releases when the
    /// process ends. The directory is created if it doesn't exist. The service's binary takes
    /// the lock at start, before it opens the store, so a second process on the same
    /// directory refuses to start having read and written nothing in it
    /// (docs/configuration.md, "Topology").
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::InUse`] while another process holds it; [`KeyStoreError::Io`] when
    /// the directory or the file can't be opened.
    pub fn lock_dir(root: impl AsRef<Path>) -> Result<KeyDirLock, KeyStoreError> {
        let root = root.as_ref();
        create_private_dir(root)?;
        let path = root.join("lock");
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(KeyDirLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => {
                Err(KeyStoreError::InUse(root.display().to_string()))
            }
            Err(fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

/// A key store directory held by this process alone ([`FileKeyStore::lock_dir`]); dropped,
/// the directory is free again.
#[derive(Debug)]
pub struct KeyDirLock {
    _file: File,
}

impl Disk {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            #[cfg(test)]
            faults: Arc::default(),
        }
    }

    /// Remove the temporary files directly in `dir` that a write of a file `is_key_file`
    /// names left behind, leaving every other entry alone. The caller syncs `dir`.
    fn remove_stale_temp_files(
        &self,
        dir: &Path,
        is_key_file: IsKeyFile,
    ) -> Result<(), KeyStoreError> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let stale = name
                .to_str()
                .and_then(temp_file_target)
                .is_some_and(is_key_file);
            if stale && entry.file_type()?.is_file() {
                self.remove_file(&entry.path())?;
            }
        }
        Ok(())
    }

    /// Sync `dir`, so a rename or a removal in it is durable.
    fn sync_dir(&self, dir: &Path) -> Result<(), KeyStoreError> {
        #[cfg(test)]
        if self.faults.lock().fails(dir) {
            return Err(std::io::Error::other("injected directory sync failure").into());
        }
        sync_dir(dir)?;
        #[cfg(test)]
        self.faults.lock().synced(dir);
        Ok(())
    }

    /// Write `bytes` to `path` atomically and durably: a temporary file in the same
    /// directory, synced, renamed into place, then the directory synced. `exclusive` refuses
    /// to replace an existing file. On a failure the rename may have landed without the
    /// directory sync: whoever then finds the file in place syncs the directory before
    /// counting it as written.
    fn write_atomic(
        &self,
        path: &Path,
        bytes: &[u8],
        exclusive: bool,
    ) -> Result<(), KeyStoreError> {
        let dir = path
            .parent()
            .ok_or_else(|| KeyStoreError::Io(std::io::Error::other("path without a directory")))?;
        #[cfg(test)]
        let before = fs::read(path).ok();
        rename_into_place(dir, path, bytes, exclusive)?;
        #[cfg(test)]
        self.faults.lock().changed(path, before);
        self.sync_dir(dir)
    }

    /// Rename `from` onto `to`, in the same directory. Durable once the directory is synced.
    fn rename(&self, from: &Path, to: &Path) -> Result<(), KeyStoreError> {
        #[cfg(test)]
        let (before_to, before_from) = (fs::read(to).ok(), fs::read(from).ok());
        fs::rename(from, to)?;
        #[cfg(test)]
        {
            let mut faults = self.faults.lock();
            faults.changed(from, before_from);
            faults.changed(to, before_to);
        }
        Ok(())
    }

    /// Remove the file at `path`, if it is there. The removal is durable once its directory
    /// is synced, which the caller does also when the file was already gone: an earlier
    /// removal may have landed without its sync.
    fn remove_file(&self, path: &Path) -> Result<(), KeyStoreError> {
        #[cfg(test)]
        let before = fs::read(path).ok();
        match fs::remove_file(path) {
            Ok(()) => {
                #[cfg(test)]
                self.faults.lock().changed(path, before);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

impl Inner {
    fn key_path(&self, id: &KeyId) -> PathBuf {
        self.disk.root.join("keys").join(id.as_str())
    }

    /// The push key `id`, from memory or from its file. The cache's lock is held from the
    /// miss through the read to the insert, so a deletion that lands meanwhile can't be undone
    /// in memory by a read of the file from before it.
    fn load_key(&self, id: &KeyId) -> Result<Arc<SigningKey>, KeyStoreError> {
        let mut keys = self.keys.lock();
        if let Some(key) = keys.get(id) {
            return Ok(key.clone());
        }
        let key = Arc::new(read_seed_file(&self.key_path(id))?);
        keys.insert(id.clone(), key.clone());
        Ok(key)
    }

    fn generate_as_sync(&self, id: KeyId) -> Result<ServiceKey, KeyStoreError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| KeyStoreError::Random)?;
        self.disk
            .write_atomic(&self.key_path(&id), seed.as_ref(), true)?;
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        self.keys.lock().insert(id.clone(), Arc::new(key));
        Ok(ServiceKey { id, public })
    }

    fn delete_sync(&self, id: &KeyId) -> Result<(), KeyStoreError> {
        let _writes = self.writes.lock();
        self.disk.remove_file(&self.key_path(id))?;
        self.disk.sync_dir(&self.disk.root.join("keys"))?;
        self.keys.lock().remove(id);
        Ok(())
    }
}

/// Run blocking file work off the async runtime.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, KeyStoreError> + Send + 'static,
) -> Result<T, KeyStoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| KeyStoreError::Io(std::io::Error::other(error.to_string())))?
}

impl KeyStore for FileKeyStore {
    fn current(&self) -> ServiceSigner {
        ServiceSigner(self.inner.service.clone() as Arc<dyn Signs + Send + Sync>)
    }

    fn signer_for(&self, public: &[u8; 32]) -> Option<ServiceSigner> {
        let current = self.current();
        if current.public_key() == *public {
            return Some(current);
        }
        let earlier = self.inner.earlier.get(public)?;
        Some(ServiceSigner(
            earlier.clone() as Arc<dyn Signs + Send + Sync>
        ))
    }

    fn generate_as<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, ServiceKey> {
        let store = self.inner.clone();
        let id = id.clone();
        Box::pin(blocking(move || store.generate_as_sync(id)))
    }

    fn public_key<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, [u8; 32]> {
        let store = self.inner.clone();
        let id = id.clone();
        Box::pin(blocking(move || {
            Ok(store.load_key(&id)?.verifying_key().to_bytes())
        }))
    }

    fn signer<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, ServiceSigner> {
        let store = self.inner.clone();
        let id = id.clone();
        Box::pin(async move {
            let key = blocking(move || store.load_key(&id)).await?;
            Ok(ServiceSigner(key as Arc<dyn Signs + Send + Sync>))
        })
    }

    fn delete<'a>(&'a self, id: &'a KeyId) -> KeyFuture<'a, ()> {
        let store = self.inner.clone();
        let id = id.clone();
        Box::pin(blocking(move || store.delete_sync(&id)))
    }
}

/// Whether `name` may name an identity in the mark store: a Pubky
/// ID's characters, at most [`MAX_IDENTITY_LEN`]. A write's temporary file, which starts
/// with a dot, never does.
pub(crate) fn is_ledger_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IDENTITY_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Whether `name` is a write's temporary file, as a crash before its rename leaves it.
pub(crate) fn is_temp_file(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(".tmp")
}

/// How many random bytes, in hex, a temporary file's name carries.
const TEMP_SUFFIX_LEN: usize = 8;

/// The name of the temporary file [`rename_into_place`] writes before renaming it to `name`:
/// `.<name>.<suffix in lowercase hex>.tmp`.
fn temp_file_name(name: &str, suffix: &[u8; TEMP_SUFFIX_LEN]) -> String {
    format!(".{name}.{}.tmp", hex::encode(suffix))
}

/// The file a temporary file named `name` was written for, if `name` has the form
/// [`temp_file_name`] gives.
fn temp_file_target(name: &str) -> Option<&str> {
    let (target, suffix) = name
        .strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')?;
    let hex = suffix.len() == 2 * TEMP_SUFFIX_LEN
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (hex && !target.is_empty()).then_some(target)
}

/// Create `dir` and its parents, readable by the owner only.
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write `bytes` to a temporary file in `dir`, sync it and rename it to `path`, a file in
/// `dir`, readable by the owner only. `exclusive` refuses to replace an existing file. The
/// rename isn't durable until `dir` is synced.
pub(crate) fn rename_into_place(
    dir: &Path,
    path: &Path,
    bytes: &[u8],
    exclusive: bool,
) -> Result<(), KeyStoreError> {
    if exclusive && path.exists() {
        return Err(KeyStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "key file exists",
        )));
    }
    let mut suffix = [0u8; TEMP_SUFFIX_LEN];
    getrandom::fill(&mut suffix).map_err(|_| KeyStoreError::Random)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(KeyStoreError::InvalidId)?;
    let temp = dir.join(temp_file_name(name, &suffix));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Sync a directory, so a rename or removal in it is durable.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Lowercase hex for 32-byte values in JSON.
pub(crate) mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Write `bytes` as lowercase hex.
    pub fn serialize<S: Serializer, const N: usize>(
        bytes: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    /// Read `N` bytes of lowercase hex.
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(D::Error::custom("uppercase hex"));
        }
        let mut bytes = [0u8; N];
        hex::decode_to_slice(text, &mut bytes).map_err(D::Error::custom)?;
        Ok(bytes)
    }
}

/// Read a key file at `path`: its 32-byte secret seed. [`KeyStoreError::NotFound`] when
/// there is no such file.
fn read_seed_file(path: &Path) -> Result<SigningKey, KeyStoreError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(KeyStoreError::NotFound);
        }
        Err(error) => return Err(error.into()),
    };
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut rest = [0u8; 1];
    file.read_exact(seed.as_mut())
        .map_err(|_| KeyStoreError::Corrupt(format!("key {name}: too short")))?;
    if file.read(&mut rest)? != 0 {
        return Err(KeyStoreError::Corrupt(format!("key {name}: too long")));
    }
    Ok(SigningKey::from_bytes(&seed))
}

/// The earlier service keys under `root`, by public key: every file of `earlier/` but a
/// write's temporary one is a seed whose public key its name gives, or the store doesn't
/// open.
fn read_earlier_keys(root: &Path) -> Result<Vec<([u8; 32], SigningKey)>, KeyStoreError> {
    let dir = root.join(EARLIER_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut keys = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| KeyStoreError::Corrupt("an earlier key's file name".into()))?;
        if is_temp_file(name) {
            continue;
        }
        let key = read_seed_file(&dir.join(name))?;
        let public = key.verifying_key().to_bytes();
        if name != hex::encode(public) {
            return Err(KeyStoreError::Corrupt(format!(
                "earlier key {name}: not the key its name gives"
            )));
        }
        keys.push((public, key));
    }
    keys.sort_by_key(|(public, _)| *public);
    Ok(keys)
}

/// A read-only view of a [`FileKeyStore`]'s directory, for an operator's check beside a
/// running service: it creates, writes, locks and caches nothing. It hands out the service
/// key's public key only: the seed is read to derive it and dropped. Like the store, it
/// refuses a directory a service key change left unfinished, whose current and earlier keys
/// aren't settled until the change runs again.
#[derive(Debug)]
pub struct KeyStoreView {
    root: PathBuf,
}

impl KeyStoreView {
    /// Open the view of the key store at `root`.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Io`] when its `keys` directory isn't there or doesn't read;
    /// [`KeyStoreError::ChangeUnfinished`] while a service key change is unfinished.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let root = root.into();
        fs::read_dir(root.join("keys")).map_err(|error| {
            KeyStoreError::Io(std::io::Error::new(
                error.kind(),
                format!("the key store's keys directory: {error}"),
            ))
        })?;
        let view = Self { root };
        view.settled()?;
        Ok(view)
    }

    /// [`KeyStoreError::ChangeUnfinished`] while a service key change is unfinished.
    fn settled(&self) -> Result<(), KeyStoreError> {
        change_settled(&self.root)
    }

    /// The directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The service key's public key; `None` when there is no service key file.
    ///
    /// # Errors
    ///
    /// The file doesn't read; [`KeyStoreError::ChangeUnfinished`] while a service key change
    /// is unfinished.
    pub fn service_key(&self) -> Result<Option<[u8; 32]>, KeyStoreError> {
        self.settled()?;
        match read_seed_file(&self.root.join(SERVICE_KEY_FILE)) {
            Ok(key) => Ok(Some(key.verifying_key().to_bytes())),
            Err(KeyStoreError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The earlier service keys' public keys, ascending.
    ///
    /// # Errors
    ///
    /// A file doesn't read; [`KeyStoreError::ChangeUnfinished`] while a service key change
    /// is unfinished.
    pub fn earlier_keys(&self) -> Result<Vec<[u8; 32]>, KeyStoreError> {
        self.settled()?;
        Ok(read_earlier_keys(&self.root)?
            .into_iter()
            .map(|(public, _)| public)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::{labels, sig};

    fn open() -> (tempfile::TempDir, FileKeyStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FileKeyStore::open(dir.path()).expect("open");
        (dir, store)
    }

    fn open_faulty() -> (tempfile::TempDir, FileKeyStore, Arc<Mutex<Faults>>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let faults = Arc::new(Mutex::new(Faults::default()));
        let store = FileKeyStore::open_with_faults(dir.path(), faults.clone()).expect("open");
        (dir, store, faults)
    }

    /// The machine crashes, losing what no directory sync covers, and a new process opens
    /// the store.
    fn crash_and_reopen(dir: &tempfile::TempDir, faults: &Arc<Mutex<Faults>>) -> FileKeyStore {
        faults.lock().crash();
        FileKeyStore::open_with_faults(dir.path(), faults.clone()).expect("reopen")
    }

    #[tokio::test]
    async fn test_key_store_service_key_signs_and_is_kept() {
        let (dir, store) = open();
        let signer = store.current();
        let public = signer.public_key();
        let fields: [&[u8]; 2] = [b"status", b"body"];
        let signature = signer.sign_fields(labels::sig::HTTP_RESPONSE, &fields);
        sig::verify(&public, labels::sig::HTTP_RESPONSE, &fields, &signature)
            .expect("verifies under its label");
        assert!(sig::verify(&public, labels::sig::HEAD, &fields, &signature).is_err());
        assert_eq!(
            store.signer_for(&public).map(|s| s.public_key()),
            Some(public)
        );
        assert!(store.signer_for(&[7; 32]).is_none());
        let store = FileKeyStore::open(dir.path()).expect("reopen");
        assert_eq!(store.current().public_key(), public);
    }

    #[tokio::test]
    async fn test_key_store_service_seed_is_taken_only_where_none_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FileKeyStore::open_with_service_seed(dir.path(), [3; 32]).expect("open");
        let fixed = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        assert_eq!(store.current().public_key(), fixed);
        let store = FileKeyStore::open_with_service_seed(dir.path(), [4; 32]).expect("reopen");
        assert_eq!(store.current().public_key(), fixed);
    }

    /// A temporary file the store's writer leaves for `name` in `dir`, as a crash between its
    /// sync and its rename leaves it.
    fn writer_temp(dir: &Path, name: &str, fill: u8) -> PathBuf {
        let temp = dir.join(temp_file_name(name, &[fill; TEMP_SUFFIX_LEN]));
        fs::write(&temp, [fill; 32]).expect("stale temporary file");
        temp
    }

    #[test]
    fn test_key_store_open_keeps_an_unfinished_change_and_earlier_keys() {
        // A store that changed its key once and stopped in a second change, with the
        // temporary files a crash leaves beside each: opening removes those, keeps the next
        // key and the earlier ones, and refuses until the change runs again; then it opens
        // with every key (Dispatch spec 12.5).
        let (dir, store, faults) = open_faulty();
        let first = store.current().public_key();
        drop(store);
        let second = change_with(&dir, &faults).expect("first change");
        let root = dir.path();
        let next = root.join(NEXT_KEY_FILE);
        fs::write(&next, [9u8; 32]).expect("the next key, written");
        let pending = read_seed_file(&next)
            .expect("next")
            .verifying_key()
            .to_bytes();
        let earlier = root.join(EARLIER_DIR);
        let first_file = earlier.join(hex::encode(first));
        let files = [
            (
                root.join(SERVICE_KEY_FILE),
                fs::read(root.join(SERVICE_KEY_FILE)).expect("service key"),
            ),
            (next.clone(), fs::read(&next).expect("next key")),
            (
                first_file.clone(),
                fs::read(&first_file).expect("earlier key"),
            ),
        ];
        let stale = [
            writer_temp(root, NEXT_KEY_FILE, 0xa1),
            writer_temp(&earlier, &hex::encode(second), 0xb2),
        ];
        let kept = [
            writer_temp(&earlier, &hex::encode(second).to_uppercase(), 0xc3),
            writer_temp(&earlier, NEXT_KEY_FILE, 0xd4),
        ];
        for _ in 0..2 {
            assert!(matches!(
                FileKeyStore::open(root),
                Err(KeyStoreError::ChangeUnfinished)
            ));
            for (path, bytes) in &files {
                assert_eq!(&fs::read(path).expect("kept"), bytes, "{path:?}");
            }
            for temp in &stale {
                assert!(!temp.exists(), "{temp:?}");
            }
            for path in &kept {
                assert!(path.exists(), "{path:?}");
            }
        }
        for path in &kept {
            fs::remove_file(path).expect("remove");
        }
        assert_eq!(change_with(&dir, &faults).expect("finished"), pending);
        let store = FileKeyStore::open(root).expect("open");
        assert_eq!(store.current().public_key(), pending);
        assert!(signs_with(&store, &first));
        assert!(signs_with(&store, &second));
    }

    #[tokio::test]
    async fn test_key_store_open_removes_only_the_writers_temp_files() {
        let (dir, store) = open();
        let service_public = store.current().public_key();
        let id = KeyId::random().expect("id");
        let push_public = store.generate_as(&id).await.expect("generate").public;
        let root = dir.path();
        let keys = root.join("keys");
        let stale = [
            writer_temp(root, SERVICE_KEY_FILE, 0xa1),
            writer_temp(&keys, id.as_str(), 0xb2),
            writer_temp(&keys, KeyId::random().expect("id").as_str(), 0xc3),
        ];
        // Temporary-looking files the writer never makes in that directory: another name, a
        // suffix that isn't its random hex, or a key file's name in the other directory.
        let kept = [
            writer_temp(root, "operator-notes", 0xd4),
            writer_temp(root, id.as_str(), 0xe5),
            writer_temp(&keys, SERVICE_KEY_FILE, 0xf6),
            writer_temp(&keys, "not-a-key-id", 0x17),
            root.join(".service-key.stale.tmp"),
            keys.join(format!(".{}.0123ABCD0123ABCD.tmp", id.as_str())),
            keys.join(format!(".{}.tmp", id.as_str())),
            root.join("service-key.0123456789abcdef.tmp"),
        ];
        for path in &kept[4..] {
            fs::write(path, b"keep").expect("kept file");
        }
        let staged = root.join(".accounts.0123456789abcdef.tmp");
        fs::create_dir(&staged).expect("mark store staging directory");
        let staged_file = staged.join("store-id");
        fs::write(&staged_file, b"staged").expect("staged file");
        let nested = keys.join(".keep");
        fs::create_dir(&nested).expect("directory");
        let nested_temp = writer_temp(&nested, id.as_str(), 0x28);
        drop(store);

        // The second open is idempotent, and neither touches keys, other files or directories.
        for _ in 0..2 {
            let store = FileKeyStore::open(root).expect("reopen");
            assert_eq!(store.current().public_key(), service_public);
            assert_eq!(store.public_key(&id).await.expect("push key"), push_public);
            for temp in &stale {
                assert!(!temp.exists(), "{temp:?}");
            }
            for path in &kept {
                assert!(path.exists(), "{path:?}");
            }
            assert_eq!(fs::read(&staged_file).expect("staged file"), b"staged");
            assert!(nested_temp.exists());
        }
    }

    #[test]
    fn test_key_store_temp_file_target_reads_only_the_writers_form() {
        let suffix = [0x5a; TEMP_SUFFIX_LEN];
        assert_eq!(
            temp_file_target(&temp_file_name(SERVICE_KEY_FILE, &suffix)),
            Some(SERVICE_KEY_FILE)
        );
        for name in [
            ".service-key.tmp",
            ".service-key.5a5a5a5a5a5a5a5a",
            "service-key.5a5a5a5a5a5a5a5a.tmp",
            ".service-key.5A5A5A5A5A5A5A5A.tmp",
            ".service-key.5a5a5a5a5a5a5a.tmp",
            "..5a5a5a5a5a5a5a5a.tmp",
        ] {
            assert_eq!(temp_file_target(name), None, "{name}");
        }
    }

    #[tokio::test]
    async fn test_key_store_open_temp_cleanup_retries_when_directory_sync_fails() {
        let (dir, store, faults) = open_faulty();
        let service_public = store.current().public_key();
        let id = KeyId::random().expect("id");
        let push_public = store.generate_as(&id).await.expect("generate").public;
        let keys = dir.path().join("keys");
        let root_temp = writer_temp(dir.path(), SERVICE_KEY_FILE, 0xa1);
        let push_temp = writer_temp(&keys, id.as_str(), 0xb2);
        drop(store);

        // A failed sync fails the open, and a crash then can bring back what it removed in a
        // directory no sync covered; the next open removes it again. `keys/` syncs first.
        let fail_open_and_crash = |failing: &Path| {
            faults.lock().fail_sync(failing, 1);
            assert!(matches!(
                FileKeyStore::open_with_faults(dir.path(), faults.clone()),
                Err(KeyStoreError::Io(_))
            ));
            faults.lock().crash();
        };
        fail_open_and_crash(&keys);
        assert!(root_temp.exists() && push_temp.exists());
        fail_open_and_crash(dir.path());
        assert!(root_temp.exists() && !push_temp.exists());

        let store = FileKeyStore::open_with_faults(dir.path(), faults.clone()).expect("reopen");
        assert!(!root_temp.exists() && !push_temp.exists());
        drop(store);
        // Once the open succeeds the removals are durable: a crash brings neither back.
        let store = crash_and_reopen(&dir, &faults);
        assert!(!root_temp.exists() && !push_temp.exists());
        assert_eq!(store.current().public_key(), service_public);
        assert_eq!(store.public_key(&id).await.expect("push key"), push_public);
    }

    #[tokio::test]
    async fn test_key_store_service_key_that_doesnt_read_refuses_to_open() {
        let (dir, store) = open();
        drop(store);
        fs::write(dir.path().join(SERVICE_KEY_FILE), [1u8; 31]).expect("corrupt");
        assert!(matches!(
            FileKeyStore::open(dir.path()),
            Err(KeyStoreError::Corrupt(_))
        ));
    }

    #[test]
    fn test_key_store_directory_is_held_by_one_lock_at_a_time() {
        // A second lock on a held directory is refused, as a second process's is; once the
        // first is dropped the directory is free again.
        let dir = tempfile::tempdir().expect("tempdir");
        let held = FileKeyStore::lock_dir(dir.path()).expect("lock");
        assert!(matches!(
            FileKeyStore::lock_dir(dir.path()),
            Err(KeyStoreError::InUse(_))
        ));
        drop(held);
        let _again = FileKeyStore::lock_dir(dir.path()).expect("free again");
        // A directory that isn't there yet is created and held.
        let new = dir.path().join("new");
        let _held = FileKeyStore::lock_dir(&new).expect("lock");
        assert!(new.join("lock").exists());
    }

    #[tokio::test]
    async fn test_key_store_generate_as_takes_the_id_once() {
        // A push key generated under an ID the caller chose, owed before it exists: signs,
        // and a second key under the same ID is refused.
        let (_dir, store) = open();
        let id = KeyId::random().expect("id");
        let key = store.generate_as(&id).await.expect("generate");
        assert_eq!(key.id, id);
        assert_eq!(store.public_key(&id).await.expect("public"), key.public);
        assert_eq!(
            store.signer(&id).await.expect("signer").public_key(),
            key.public
        );
        assert!(store.generate_as(&id).await.is_err());
        assert_eq!(store.public_key(&id).await.expect("public"), key.public);
        store.delete(&id).await.expect("delete");
        assert!(matches!(
            store.public_key(&id).await,
            Err(KeyStoreError::NotFound)
        ));
        // Deleting again is fine.
        store.delete(&id).await.expect("delete again");
    }

    #[tokio::test]
    async fn test_key_store_unknown_key_is_not_found() {
        let (_dir, store) = open();
        let id = KeyId::parse("00112233445566778899aabbccddeeff").expect("id");
        assert!(matches!(
            store.public_key(&id).await,
            Err(KeyStoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn test_key_store_detects_corrupt_key() {
        let (dir, store) = open();
        let id = KeyId::parse("00112233445566778899aabbccddeeff").expect("id");
        fs::write(dir.path().join("keys").join(id.as_str()), [1u8; 31]).expect("write");
        assert!(matches!(
            store.public_key(&id).await,
            Err(KeyStoreError::Corrupt(_))
        ));
    }

    #[tokio::test]
    async fn test_key_store_service_key_whose_root_sync_failed_is_synced_before_it_signs() {
        // An earlier open's rename of the service key landed and its root sync failed. The
        // next open finds the file and syncs the root before it uses the key, so a crash
        // can't drop the file and have another key take its place.
        let dir = tempfile::tempdir().expect("tempdir");
        let faults = Arc::new(Mutex::new(Faults::default()));
        let path = dir.path().join(SERVICE_KEY_FILE);
        fs::write(&path, [5u8; 32]).expect("landed");
        faults.lock().changed(&path, None);
        let store = FileKeyStore::open_with_faults(dir.path(), faults.clone()).expect("open");
        let first = store.current().public_key();
        let store = crash_and_reopen(&dir, &faults);
        assert_eq!(store.current().public_key(), first);
        // While the root's sync fails the key isn't used at all.
        faults.lock().fail_sync(dir.path(), 1);
        assert!(FileKeyStore::open_with_faults(dir.path(), faults.clone()).is_err());
    }

    #[tokio::test]
    async fn test_key_store_generate_as_refuses_the_id_of_an_unsynced_key() {
        // A key whose rename landed without the directory sync is never handed out: the
        // write is refused, and so is a retry under the same ID.
        let (dir, store, faults) = open_faulty();
        let id = KeyId::random().expect("id");
        faults.lock().fail_sync(&dir.path().join("keys"), 1);
        assert!(store.generate_as(&id).await.is_err());
        assert!(store.generate_as(&id).await.is_err());
    }

    #[tokio::test]
    async fn test_key_store_delete_retry_syncs_the_directory() {
        let (dir, store, faults) = open_faulty();
        let id = KeyId::random().expect("id");
        store.generate_as(&id).await.expect("generate");
        faults.lock().fail_sync(&dir.path().join("keys"), 1);
        assert!(store.delete(&id).await.is_err());
        store.delete(&id).await.expect("retry");
        let store = crash_and_reopen(&dir, &faults);
        assert!(matches!(
            store.public_key(&id).await,
            Err(KeyStoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn test_key_store_open_fails_when_a_directory_sync_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        for failing in [dir.path().to_path_buf(), dir.path().join("keys")] {
            let faults = Arc::new(Mutex::new(Faults::default()));
            faults.lock().fail_sync(&failing, 1);
            assert!(matches!(
                FileKeyStore::open_with_faults(dir.path(), faults),
                Err(KeyStoreError::Io(_))
            ));
        }
        FileKeyStore::open(dir.path()).expect("open");
    }

    #[tokio::test]
    async fn test_key_store_view_reads_what_the_store_wrote() {
        let (dir, store) = open();
        let view = KeyStoreView::open(dir.path()).expect("view");
        assert_eq!(
            view.service_key().expect("public"),
            Some(store.current().public_key())
        );
        fs::write(dir.path().join(SERVICE_KEY_FILE), [1u8; 31]).expect("write");
        assert!(matches!(view.service_key(), Err(KeyStoreError::Corrupt(_))));
    }

    #[test]
    fn test_key_store_view_refuses_an_unfinished_key_change() {
        // While a key change is unfinished the current and earlier keys aren't settled:
        // the view refuses, as the store does, and reads again once the change is done.
        let (dir, store) = open();
        drop(store);
        let view = KeyStoreView::open(dir.path()).expect("view");
        fs::write(dir.path().join(NEXT_KEY_FILE), [5u8; 32]).expect("next key");
        assert!(matches!(
            KeyStoreView::open(dir.path()),
            Err(KeyStoreError::ChangeUnfinished)
        ));
        assert!(matches!(
            view.service_key(),
            Err(KeyStoreError::ChangeUnfinished)
        ));
        assert!(matches!(
            view.earlier_keys(),
            Err(KeyStoreError::ChangeUnfinished)
        ));
        fs::remove_file(dir.path().join(NEXT_KEY_FILE)).expect("remove");
        assert!(view.service_key().expect("read").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn test_key_store_dangling_next_key_link_is_an_unfinished_change() {
        // A next key that is a link to nothing still marks the change unfinished: the store
        // and the view refuse, and settle once it is gone.
        let (dir, store) = open();
        drop(store);
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join(NEXT_KEY_FILE))
            .expect("link");
        assert!(matches!(
            FileKeyStore::open(dir.path()),
            Err(KeyStoreError::ChangeUnfinished)
        ));
        assert!(matches!(
            KeyStoreView::open(dir.path()),
            Err(KeyStoreError::ChangeUnfinished)
        ));
        fs::remove_file(dir.path().join(NEXT_KEY_FILE)).expect("remove");
        assert!(FileKeyStore::open(dir.path()).is_ok());
        assert!(KeyStoreView::open(dir.path()).is_ok());
    }

    #[test]
    fn test_key_store_view_open_refuses_a_missing_directory_and_creates_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("absent");
        assert!(matches!(
            KeyStoreView::open(&root),
            Err(KeyStoreError::Io(_))
        ));
        assert!(!root.exists());
        fs::create_dir_all(root.join("keys")).expect("keys");
        let view = KeyStoreView::open(&root).expect("view");
        assert_eq!(view.root(), root.as_path());
        assert_eq!(view.service_key().expect("read"), None);
        let listing: Vec<_> = fs::read_dir(&root)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(listing.len(), 1, "{listing:?}");
    }

    #[test]
    fn test_key_id_parsing() {
        assert!(KeyId::parse("00112233445566778899aabbccddeeff").is_ok());
        for bad in [
            "",
            "00112233445566778899AABBCCDDEEFF",
            "00112233445566778899aabbccddeef",
            "../112233445566778899aabbccddeeff",
        ] {
            assert!(KeyId::parse(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_key_store_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, store) = open();
        let id = KeyId::random().expect("id");
        store.generate_as(&id).await.expect("generate");
        for file in [
            dir.path().join("keys").join(id.as_str()),
            dir.path().join(SERVICE_KEY_FILE),
        ] {
            let mode = fs::metadata(file).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let mode = fs::metadata(dir.path().join("keys"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    /// The store at `dir`'s key change, on a disk with `faults`.
    fn change_with(
        dir: &tempfile::TempDir,
        faults: &Arc<Mutex<Faults>>,
    ) -> Result<[u8; 32], KeyStoreError> {
        let mut disk = Disk::new(dir.path().to_path_buf());
        disk.faults = faults.clone();
        FileKeyStore::change_key_on(&disk)
    }

    fn signs_with(store: &FileKeyStore, key: &[u8; 32]) -> bool {
        let fields: [&[u8]; 1] = [b"body"];
        store.signer_for(key).is_some_and(|signer| {
            let signature = signer.sign_fields(labels::sig::HTTP_RESPONSE, &fields);
            sig::verify(key, labels::sig::HTTP_RESPONSE, &fields, &signature).is_ok()
        })
    }

    #[test]
    fn test_key_store_change_key_keeps_every_earlier_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = FileKeyStore::open(dir.path())
            .expect("open")
            .current()
            .public_key();
        let lock = FileKeyStore::lock_dir(dir.path()).expect("lock");
        let second = FileKeyStore::change_key(dir.path(), &lock).expect("change");
        let third = FileKeyStore::change_key(dir.path(), &lock).expect("again");
        drop(lock);
        let store = FileKeyStore::open(dir.path()).expect("reopen");
        assert_eq!(store.current().public_key(), third);
        for key in [first, second, third] {
            assert!(signs_with(&store, &key));
        }
        assert!(store.signer_for(&[9; 32]).is_none());
        let view = KeyStoreView::open(dir.path()).expect("view");
        assert_eq!(view.service_key().expect("read"), Some(third));
        let mut earlier = vec![first, second];
        earlier.sort_unstable();
        assert_eq!(view.earlier_keys().expect("read"), earlier);
    }

    #[test]
    fn test_key_store_change_key_survives_a_crash_at_each_step() {
        let root = |dir: &tempfile::TempDir| dir.path().to_path_buf();
        let earlier = |dir: &tempfile::TempDir| dir.path().join(EARLIER_DIR);
        // Each step's sync fails and the machine crashes: the root's syncs are at the start,
        // after the next key's write and after the rename; the earlier keys' directory's at
        // the start and after the outgoing key's write.
        type Dir = fn(&tempfile::TempDir) -> PathBuf;
        let steps: [(Dir, usize, bool); 3] =
            [(root, 1, false), (earlier, 1, true), (root, 2, true)];
        for (failing, skip, next_kept) in steps {
            let (dir, store, faults) = open_faulty();
            let outgoing = store.current().public_key();
            drop(store);
            faults.lock().fail_sync_after(&failing(&dir), skip);
            assert!(change_with(&dir, &faults).is_err());
            faults.lock().crash();
            let next = dir.path().join(NEXT_KEY_FILE);
            assert_eq!(next.exists(), next_kept);
            if next_kept {
                // Unfinished: the store doesn't open until the change runs again, which
                // takes the same next key.
                let pending = read_seed_file(&next)
                    .expect("next")
                    .verifying_key()
                    .to_bytes();
                assert!(matches!(
                    FileKeyStore::open_with_faults(dir.path(), faults.clone()),
                    Err(KeyStoreError::ChangeUnfinished)
                ));
                assert_eq!(change_with(&dir, &faults).expect("finished"), pending);
            } else {
                // Nothing changed: the store opens with its key.
                let store = crash_and_reopen(&dir, &faults);
                assert_eq!(store.current().public_key(), outgoing);
                drop(store);
                change_with(&dir, &faults).expect("changed");
            }
            faults.lock().crash();
            let store = crash_and_reopen(&dir, &faults);
            assert_ne!(store.current().public_key(), outgoing);
            assert!(signs_with(&store, &outgoing));
            assert!(!dir.path().join(NEXT_KEY_FILE).exists());
        }
    }

    #[test]
    fn test_key_store_refuses_an_earlier_key_that_does_not_read() {
        let (dir, store) = open();
        let public = store.current().public_key();
        drop(store);
        let lock = FileKeyStore::lock_dir(dir.path()).expect("lock");
        FileKeyStore::change_key(dir.path(), &lock).expect("change");
        drop(lock);
        let file = dir.path().join(EARLIER_DIR).join(hex::encode(public));
        let seed = fs::read(&file).expect("seed");
        // Short, or under another key's name: the store refuses to open, and the error
        // carries no key material.
        fs::write(&file, &seed[..31]).expect("truncate");
        let error = FileKeyStore::open(dir.path()).expect_err("refused");
        assert!(matches!(error, KeyStoreError::Corrupt(_)));
        assert!(!error.to_string().contains(&hex::encode(&seed)));
        fs::write(&file, &seed).expect("restore");
        let other = dir.path().join(EARLIER_DIR).join(hex::encode([1u8; 32]));
        fs::rename(&file, &other).expect("rename");
        assert!(matches!(
            FileKeyStore::open(dir.path()),
            Err(KeyStoreError::Corrupt(_))
        ));
        fs::rename(&other, &file).expect("rename back");
        let store = FileKeyStore::open(dir.path()).expect("opens again");
        assert!(store.signer_for(&public).is_some());
    }
}
