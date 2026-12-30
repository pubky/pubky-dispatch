//! Fixtures shared by the signer's flow tests: an identity with its scripted Dispatch, its
//! Homeserver, a vault and a store, and a protocol with one neutral scope.

// Fixtures, where a failure is a test failure: the workspace's no-panic lints don't apply.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use pubky_dispatch_client::StoreError;
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::clock::TestClock;
use pubky_dispatch_client::store::{KeyValue, MemoryStore, StateStore, StoreHandle, WriteBatch};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault, ScriptedDispatch};
use pubky_dispatch_client::transport::{BoxFuture, MockTransport};
use pubky_dispatch_core::enc::{b64, unb64};
use pubky_dispatch_core::envelope::{Recipient, seal_framed};
use pubky_dispatch_core::keys::{AppKeys, HandoverKey, IdentityKey};
use pubky_dispatch_core::labels::sig;
use pubky_dispatch_core::records::{
    AppCert, AppRecord, AppRecordBody, AppRequest, AppRequestBody, AuthRequest, IDENTITY_PATH,
    IdentityBody, IdentityDoc, IdentityPolicy, Inbox, Limits, SIGNER_BACKUP_PATH, SignerBackup,
    SignerRecords, app_record_path,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::state::signer_namespace;
use pubky_dispatch_signer::{
    AddOutcome, Alert, AlertOccurrence, CertChange, GrantPath, HandoverKeyVault, Homeserver,
    IdentityKeyring, IdentitySecret, Protocol, Protocols, ScopeDef, SecretVault, Signer, SignerEnv,
    SignerError, SignerStatus, VaultError,
};
use serde_json::Value;

pub const SECRET: [u8; 32] = [11; 32];
pub const SERVICE_SECRET: [u8; 32] = [22; 32];
pub const START_MS: u64 = 1_767_225_600_000;

/// A vault holding one secret.
pub struct Vault(pub Mutex<Option<[u8; 32]>>);

impl SecretVault for Vault {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        Ok(self.0.lock().unwrap().map(IdentitySecret::from_bytes))
    }
    fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        let mut held = self.0.lock().unwrap();
        if held.is_some() {
            return Ok(AddOutcome::Occupied);
        }
        *held = Some(*secret.as_bytes());
        Ok(AddOutcome::Stored)
    }
    fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError> {
        let mut held = self.0.lock().unwrap();
        if held.as_ref() == Some(expected.as_bytes()) {
            *held = None;
        }
        Ok(())
    }
}

/// A new signer's vault of the one-time key it asks for a hand-over with.
#[derive(Default)]
pub struct OneTimeVault {
    pub key: Mutex<Option<HandoverKey>>,
    /// Deletions fail, as while the device is locked.
    pub failing_deletes: Mutex<bool>,
}

impl OneTimeVault {
    pub fn holding(key: HandoverKey) -> Arc<Self> {
        Arc::new(Self {
            key: Mutex::new(Some(key)),
            ..Self::default()
        })
    }

    pub fn is_empty(&self) -> bool {
        self.public().is_none()
    }

    /// The public key of the one-time key it holds.
    pub fn public(&self) -> Option<[u8; 32]> {
        self.key.lock().unwrap().as_ref().map(HandoverKey::public)
    }
}

impl HandoverKeyVault for OneTimeVault {
    fn load(&self) -> Result<Option<HandoverKey>, VaultError> {
        Ok(self.key.lock().unwrap().clone())
    }
    fn replace(&self, key: &HandoverKey) -> Result<(), VaultError> {
        *self.key.lock().unwrap() = Some(key.clone());
        Ok(())
    }
    fn delete(&self, expected: &HandoverKey) -> Result<(), VaultError> {
        if *self.failing_deletes.lock().unwrap() {
            return Err(VaultError("locked".into()));
        }
        let mut held = self.key.lock().unwrap();
        if held
            .as_ref()
            .is_some_and(|key| key.secret() == expected.secret())
        {
            *held = None;
        }
        Ok(())
    }
}

/// The one-time key the tests' new signers ask for a hand-over with.
pub fn one_time_key() -> HandoverKey {
    HandoverKey::from_secret([21; 32])
}

/// A new signer's vault holding the key that [`asks`] names.
pub fn one_time_vault() -> Arc<OneTimeVault> {
    OneTimeVault::holding(one_time_key())
}

/// The request with which the app of `keys` asks for the hand-over, naming the key that
/// [`one_time_vault`] holds.
pub fn asks(keys: &AppKeys) -> SignedDoc {
    asks_with(keys, one_time_key().public())
}

/// The request with which the app of `keys` asks for the hand-over to `handover_key`.
pub fn asks_with(keys: &AppKeys, handover_key: [u8; 32]) -> SignedDoc {
    let auth = AuthRequest {
        client_id: "app.example".into(),
        client_key: [8; 32],
        caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
        secret: [20; 32],
    };
    let mut body = AppRequestBody::new(keys, vec!["notes".into()], &auth);
    body.handover_key = Some(handover_key);
    AppRequest::sign(keys, body).unwrap().signed().clone()
}

/// The identity's Homeserver: its files, every write in order, and a switch to take it down.
#[derive(Default)]
pub struct TestHomeserver {
    pub files: Mutex<HashMap<String, Vec<u8>>>,
    pub writes: Mutex<Vec<(String, Vec<u8>)>>,
    pub down: Mutex<bool>,
    /// Writes fail while reads still answer.
    pub failing_puts: Mutex<bool>,
    /// Writes to this path fail while reads and other writes go through.
    pub failing_path: Mutex<Option<String>>,
    /// Writes to this path apply, and their answer is lost: the writer sees a failure.
    pub losing_path: Mutex<Option<String>>,
    /// Reads of this path fail while other reads and every write go through.
    pub failing_read_path: Mutex<Option<String>>,
    /// Deletions of these paths fail.
    pub failing_deletes: Mutex<BTreeSet<String>>,
    /// Every path a deletion was asked for, in order, failed or not.
    pub deletes: Mutex<Vec<String>>,
    /// Every path a read was asked for, in order, failed or not.
    pub gets: Mutex<Vec<String>>,
    /// Run once, right after this path is deleted: something that happens between two
    /// deletions, such as another install delivering.
    #[allow(clippy::type_complexity)]
    pub after_delete: Mutex<Option<(String, Box<dyn FnOnce() + Send>)>>,
    /// Run once, right after the given read of this path, counted from 1: something that
    /// happens between a check and the step after it.
    #[allow(clippy::type_complexity)]
    pub after_get: Mutex<Option<(String, usize, Box<dyn FnOnce() + Send>)>>,
    /// Run once, right after a successful write to this path: something that happens between
    /// a backup write and its post-write read-back.
    #[allow(clippy::type_complexity)]
    pub after_put: Mutex<Option<(String, Box<dyn FnOnce() + Send>)>>,
}

impl TestHomeserver {
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(path).cloned()
    }

    pub fn set(&self, path: &str, bytes: Vec<u8>) {
        self.files.lock().unwrap().insert(path.to_owned(), bytes);
    }

    /// The distinct bodies written at `path`.
    pub fn distinct_writes(&self, path: &str) -> usize {
        let writes = self.writes.lock().unwrap();
        let bodies: BTreeSet<&Vec<u8>> = writes
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, b)| b)
            .collect();
        bodies.len()
    }
}

impl Homeserver for TestHomeserver {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        self.gets.lock().unwrap().push(path.to_owned());
        let failing = self.failing_read_path.lock().unwrap().as_deref() == Some(path);
        let answer = if *self.down.lock().unwrap() || failing {
            Err(TransportError::Connect("down".into()))
        } else {
            Ok(self.file(path))
        };
        let hook = {
            let mut hook = self.after_get.lock().unwrap();
            match hook.as_mut() {
                Some((at, left, _)) if at == path => {
                    *left = left.saturating_sub(1);
                    if *left == 0 { hook.take() } else { None }
                }
                _ => None,
            }
        };
        if let Some((_, _, run)) = hook {
            run();
        }
        Box::pin(async move { answer })
    }
    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        let failing_path = self.failing_path.lock().unwrap().as_deref() == Some(path);
        let answer =
            if *self.down.lock().unwrap() || *self.failing_puts.lock().unwrap() || failing_path {
                Err(TransportError::Connect("down".into()))
            } else {
                self.writes
                    .lock()
                    .unwrap()
                    .push((path.to_owned(), bytes.clone()));
                self.set(path, bytes);
                let hook = {
                    let mut hook = self.after_put.lock().unwrap();
                    if hook.as_ref().is_some_and(|(at, _)| at == path) {
                        hook.take()
                    } else {
                        None
                    }
                };
                if let Some((_, run)) = hook {
                    run();
                }
                if self.losing_path.lock().unwrap().as_deref() == Some(path) {
                    Err(TransportError::Connect("answer lost".into()))
                } else {
                    Ok(())
                }
            };
        Box::pin(async move { answer })
    }
    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        self.deletes.lock().unwrap().push(path.to_owned());
        let failing_path = self.failing_path.lock().unwrap().as_deref() == Some(path)
            || self.failing_deletes.lock().unwrap().contains(path);
        let answer =
            if *self.down.lock().unwrap() || *self.failing_puts.lock().unwrap() || failing_path {
                Err(TransportError::Connect("down".into()))
            } else {
                self.files.lock().unwrap().remove(path);
                let hook = {
                    let mut hook = self.after_delete.lock().unwrap();
                    if hook.as_ref().is_some_and(|(at, _)| at == path) {
                        hook.take()
                    } else {
                        None
                    }
                };
                if let Some((_, run)) = hook {
                    run();
                }
                Ok(())
            };
        Box::pin(async move { answer })
    }
}

/// A store whose commits fail with `Unavailable`, applying nothing, while `failing` is set or
/// once the commits [`FlakyStore::fail_after`] allows went through.
pub struct FlakyStore {
    pub inner: Arc<MemoryStore>,
    pub failing: Mutex<bool>,
    /// How many reads from now the one that fails is; none fails at 0.
    pub failing_read: Mutex<usize>,
    pub commits_left: Mutex<Option<usize>>,
}

impl FlakyStore {
    pub fn new(inner: Arc<MemoryStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            failing: Mutex::new(false),
            failing_read: Mutex::new(0),
            commits_left: Mutex::new(None),
        })
    }

    pub fn fail(&self, failing: bool) {
        *self.failing.lock().unwrap() = failing;
    }

    /// Fail read number `nth` from now, counted from 1, and no other.
    pub fn fail_read(&self, nth: usize) {
        *self.failing_read.lock().unwrap() = nth;
    }

    /// Fail every owned commit after `commits` more; `None` fails none.
    pub fn fail_after(&self, commits: Option<usize>) {
        *self.commits_left.lock().unwrap() = commits;
    }
}

impl StateStore for FlakyStore {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let mut left = self.failing_read.lock().unwrap();
        if *left > 0 {
            *left -= 1;
            if *left == 0 {
                return Err(StoreError::Unavailable);
            }
        }
        drop(left);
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
        if *self.failing.lock().unwrap() {
            return Err(StoreError::Unavailable);
        }
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: pubky_dispatch_client::store::StoreOwner,
    ) -> Result<
        pubky_dispatch_client::store::AcquireOutcome,
        pubky_dispatch_client::store::StoreError,
    > {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: pubky_dispatch_client::store::StoreOwner,
        batch: pubky_dispatch_client::store::WriteBatch,
    ) -> Result<pubky_dispatch_client::store::CommitOutcome, pubky_dispatch_client::store::StoreError>
    {
        if *self.failing.lock().unwrap() {
            return Err(StoreError::Unavailable);
        }
        if let Some(left) = self.commits_left.lock().unwrap().as_mut() {
            *left = left.checked_sub(1).ok_or(StoreError::Unavailable)?;
        }
        self.inner.commit_if(ns, owner, batch)
    }
}

/// The path the test protocol adds to the grant of an app holding `notes_tags`.
pub const TAGS_PATH: &str = "/pub/notes/tags.json";

/// A protocol with neutral scopes: `notes`, with keys, needing `claims.read`, and `notes_tags`,
/// without keys, needing `lists.read` and adding [`TAGS_PATH`] to the app's grant.
pub struct Notes;

impl Protocol for Notes {
    fn name(&self) -> &str {
        "notes"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![
            ScopeDef::keyed("notes"),
            ScopeDef::keyed("notes_sync"),
            ScopeDef::unkeyed("notes_tags"),
        ]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
        let mut out = Vec::new();
        if scopes.contains(&"notes") {
            out.push(Permission::ClaimsRead);
        }
        if scopes.contains(&"notes_tags") {
            out.push(Permission::ListsRead);
        }
        out
    }
    fn grant_paths(&self, _: &[u8; 16], scopes: &[&str]) -> Vec<GrantPath> {
        if scopes.contains(&"notes_tags") {
            vec![GrantPath {
                path: TAGS_PATH.into(),
                purpose: "the public tag list".into(),
            }]
        } else {
            Vec::new()
        }
    }
}

/// The test protocol, whose `notes` scope gives `permissions`.
pub struct NotesGiving(pub Vec<Permission>);

impl Protocol for NotesGiving {
    fn name(&self) -> &str {
        Notes.name()
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        Notes.scopes()
    }
    fn check_scopes(&self, scopes: &[&str]) -> Result<(), String> {
        Notes.check_scopes(scopes)
    }
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
        if scopes.contains(&"notes") {
            self.0.clone()
        } else {
            Vec::new()
        }
    }
}

/// A second protocol, `chat`, with one keyed scope.
pub struct Chat;

impl Protocol for Chat {
    fn name(&self) -> &str {
        "chat"
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        vec![ScopeDef::keyed("chat")]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, _: &[&str]) -> Vec<Permission> {
        Vec::new()
    }
}

/// A signer for `world` on `store` whose protocols own `notes` and `chat`, enrolled.
pub async fn notes_and_chat(world: &World, store: Arc<MemoryStore>) -> Signer {
    let both = Protocols::new(vec![Arc::new(Notes), Arc::new(Chat)]).unwrap();
    let mut signer = Signer::create(
        world.env_with(store, both),
        world.keyring(),
        DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    signer.resume().await.unwrap();
    signer
}

/// One identity, its Dispatch, its Homeserver and an install's store.
pub struct World {
    pub key: IdentityKey,
    pub dispatch: Arc<ScriptedDispatch>,
    pub transport: Arc<MockTransport>,
    pub homeserver: Arc<TestHomeserver>,
    pub clock: Arc<TestClock>,
    pub vault: Arc<Vault>,
    /// The scope keys each app got with its approval, by App ID: what it holds before it
    /// fetches any bundle part (Dispatch wire 3.10).
    pub approval_keys: Mutex<HashMap<[u8; 16], pubky_dispatch_core::keys::ScopeKeys>>,
}

impl World {
    pub fn new() -> Self {
        Self::of(SECRET)
    }

    /// The world of the identity whose key is `secret`.
    pub fn of(secret: [u8; 32]) -> Self {
        let key = IdentityKey::from_secret(secret);
        let clock = Arc::new(TestClock::new(START_MS));
        let dispatch = ScriptedDispatch::unenrolled(&key, SERVICE_SECRET, Arc::clone(&clock));
        Self {
            transport: dispatch.transport(),
            dispatch,
            homeserver: Arc::new(TestHomeserver::default()),
            clock,
            vault: Arc::new(Vault(Mutex::new(Some(secret)))),
            approval_keys: Mutex::new(HashMap::new()),
            key,
        }
    }

    pub fn env(&self, store: Arc<dyn StateStore>) -> SignerEnv {
        self.env_with(store, Protocols::new(vec![Arc::new(Notes)]).unwrap())
    }

    /// The env, behind a transport that strips the signature from the Dispatch's `404` answers
    /// once it erased the account, as an intermediary answering for it would: a `404` the
    /// signer can't check (Dispatch wire 7.4.16 "The signer's `404`"). Returns that transport
    /// too, which sees every request.
    pub fn env_with_unsigned_404s(
        &self,
        store: Arc<dyn StateStore>,
    ) -> (SignerEnv, Arc<MockTransport>) {
        let dispatch = Arc::clone(&self.dispatch);
        let transport = Arc::new(MockTransport::with_handler(move |request| {
            let response = dispatch.handle(request)?;
            if response.status == 404 && dispatch.erased() {
                return Ok(pubky_dispatch_client::transport::Response {
                    status: 404,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                });
            }
            Ok(response)
        }));
        let mut env = self.env(store);
        env.transport = transport.clone();
        (env, transport)
    }

    /// The env with `protocols` registered in place of the test protocol.
    pub fn env_with(&self, store: Arc<dyn StateStore>, protocols: Protocols) -> SignerEnv {
        SignerEnv {
            store: StoreHandle::inline(store),
            clock: self.clock.clone(),
            transport: self.transport.clone(),
            homeserver: self.homeserver.clone(),
            protocols,
        }
    }

    pub fn keyring(&self) -> IdentityKeyring {
        IdentityKeyring::open(self.vault.clone()).unwrap()
    }

    /// A signer of this identity, enrolled and serving, with its store.
    pub async fn enrolled(&self) -> (Signer, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        let mut signer = Signer::create(self.env(store.clone()), self.keyring(), DISPATCH_ORIGIN)
            .await
            .unwrap();
        signer.resume().await.unwrap();
        (signer, store)
    }

    /// The real signer transport, optionally bound to an established account.
    pub fn signer_client(&self, created: Option<u64>) -> pubky_dispatch_client::DispatchClient {
        let client = pubky_dispatch_client::DispatchClient::new(
            DISPATCH_ORIGIN,
            self.key.public(),
            pubky_dispatch_client::Credentials::Signer {
                identity: self.key.public(),
                key: Arc::new(self.key.clone()),
            },
            Some(self.dispatch.service_key()),
            self.transport.clone(),
            self.clock.clone(),
        )
        .unwrap();
        match created {
            Some(created) => client.with_account_created(created).unwrap(),
            None => client,
        }
    }

    /// Erase through the authenticated endpoint, then create a distinct staged account.
    pub async fn create_after_erasure(&self) -> u64 {
        let created = self.dispatch.created();
        let following = self.dispatch.identity_doc().as_ref().map(IdentityDoc::hash);
        self.signer_client(Some(created))
            .erase(Some(created), following)
            .await
            .unwrap();
        self.clock.advance_ms(1000);
        let next = self.create_staged_account().await;
        assert!(next > created);
        next
    }

    /// Enroll an absent account without delivering its first identity document.
    pub async fn create_staged_account(&self) -> u64 {
        use pubky_dispatch_core::records::{Enrollment, EnrollmentBody, EnrollmentIntent};
        let client = self.signer_client(None);
        let observation = client.observe_account().await.unwrap();
        assert_eq!(observation.body().created, None);
        let enrollment = Enrollment::sign(
            &self.key,
            EnrollmentBody {
                identity: self.key.public(),
                origin: DISPATCH_ORIGIN.into(),
                nonce: [80; 16],
                intent: EnrollmentIntent::Create {
                    observation: observation.carried().clone(),
                },
                policy: IdentityPolicy::default(),
                identity_doc: None,
                revoked_apps: None,
            },
        )
        .unwrap();
        let answer = client.enroll(&enrollment).await.unwrap();
        assert!(self.dispatch.identity_doc().is_none());
        answer.created
    }

    /// The backup on the Homeserver, opened.
    pub fn backup(&self) -> SignerRecords {
        let bytes = self.homeserver.file(SIGNER_BACKUP_PATH).expect("a backup");
        let backup: SignerBackup = serde_json::from_slice(&bytes).unwrap();
        backup.open(&self.key).unwrap()
    }

    /// The `identity.json` the Homeserver publishes.
    pub fn published(&self) -> Option<IdentityDoc> {
        let bytes = self.homeserver.file(IDENTITY_PATH)?;
        let signed: SignedDoc = serde_json::from_slice(&bytes).unwrap();
        Some(IdentityDoc::verify(&signed, &self.key.public()).unwrap())
    }

    /// Bodies sent to this endpoint after the first `since` requests, in send order.
    fn request_bodies_since(&self, since: usize, method: &str, suffix: &str) -> Vec<Vec<u8>> {
        self.transport
            .requests()
            .into_iter()
            .skip(since)
            .filter(|r| r.method == method && r.path_and_query.ends_with(suffix))
            .map(|r| r.body)
            .collect()
    }

    /// Check how many attempts reached the endpoint and that retries kept the same bytes.
    #[track_caller]
    pub fn assert_request_attempts(&self, since: usize, method: &str, suffix: &str, count: usize) {
        let bodies = self.request_bodies_since(since, method, suffix);
        assert_eq!(bodies.len(), count, "{method} {suffix} attempts");
        for pair in bodies.windows(2) {
            assert_eq!(pair[0], pair[1], "{method} {suffix} retry body");
        }
    }

    /// The number of distinct request bodies, however often each was sent.
    pub fn distinct_requests(&self, method: &str, suffix: &str) -> usize {
        self.request_bodies_since(0, method, suffix)
            .into_iter()
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Every `identity.json` sent to the Dispatch, in order.
    pub fn sent_docs(&self) -> Vec<IdentityDoc> {
        self.transport
            .requests()
            .into_iter()
            .filter(|r| r.method == "PUT" && r.path_and_query.ends_with("/identity"))
            .map(|r| {
                let delivery = pubky_dispatch_core::http::IdentityDelivery::parse(&r.body).unwrap();
                IdentityDoc::verify(&delivery.identity, &self.key.public()).unwrap()
            })
            .collect()
    }

    /// Fails when two different documents were sent at one version: the identity key never
    /// signs equivocation (Dispatch spec 4.3, 13.2).
    pub fn assert_no_version_sent_twice(&self) {
        let mut seen: HashMap<u64, [u8; 32]> = HashMap::new();
        for doc in self.sent_docs() {
            let body = doc.body_hash();
            let first = *seen.entry(doc.version()).or_insert(body);
            assert_eq!(first, body, "two bodies sent at version {}", doc.version());
        }
    }

    /// A version after `doc` signed by another install, delivered to the Dispatch behind the
    /// signer's back.
    pub fn other_install_version(&self, doc: &IdentityDoc, install: [u8; 16]) -> IdentityDoc {
        let mut body = doc.body().clone();
        body.version += 1;
        body.signer = install;
        IdentityDoc::sign(&self.key, body).unwrap()
    }
}

/// An app asking for `scopes`, with the auth request its request binds.
pub struct App {
    pub keys: AppKeys,
    pub auth: AuthRequest,
    pub request: SignedDoc,
}

impl App {
    pub fn new(scopes: &[&str], caps: Option<String>, secret: [u8; 32]) -> Self {
        Self::with_keys(
            AppKeys::from_secrets([3; 32], [4; 32]),
            scopes,
            caps,
            secret,
        )
    }

    /// An app of the same keys that signed its request without checking `caps` first.
    pub fn unchecked(scopes: &[&str], caps: String, secret: [u8; 32]) -> Self {
        let mut app = Self::new(scopes, None, secret);
        app.auth.caps = caps;
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let body = AppRequestBody::new(&app.keys, scopes, &app.auth);
        let label = pubky_dispatch_core::labels::sig::APP_REQUEST;
        app.request = app.keys.sign_doc(label, &[], body.to_json().unwrap());
        app
    }

    /// An app with `keys` asking for `scopes`.
    pub fn with_keys(
        keys: AppKeys,
        scopes: &[&str],
        caps: Option<String>,
        secret: [u8; 32],
    ) -> Self {
        let record = format!("{}:rw", app_record_path(&keys.app_id_bytes()));
        let caps = caps.unwrap_or_else(|| {
            if scopes.contains(&"notes_tags") {
                format!("{record},{TAGS_PATH}:rw")
            } else {
                record
            }
        });
        let auth = AuthRequest {
            client_id: "app.example".into(),
            client_key: [8; 32],
            caps,
            secret,
        };
        let scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
        let request = AppRequest::sign(&keys, AppRequestBody::new(&keys, scopes, &auth))
            .unwrap()
            .signed()
            .clone();
        Self {
            keys,
            auth,
            request,
        }
    }

    /// The same app, with the same keys, asking anew as the client `client_id`.
    pub fn as_client(&self, client_id: &str, secret: [u8; 32]) -> Self {
        let asked = AppRequest::verify(&self.request).unwrap();
        let mut auth = self.auth.clone();
        auth.client_id = client_id.into();
        auth.secret = secret;
        let body = AppRequestBody::new(&self.keys, asked.body().scopes.clone(), &auth);
        let request = AppRequest::sign(&self.keys, body).unwrap().signed().clone();
        Self {
            keys: self.keys.clone(),
            auth,
            request,
        }
    }
}

impl World {
    /// Approve `app` with `signer`: review, approve and report the claim delivered. The app
    /// then joins ([`World::join`]).
    pub async fn approve(&self, signer: &mut Signer, app: &App) -> IdentityDoc {
        let review = signer.review(&app.request, &app.auth).unwrap();
        let approved = signer.approve(review).await.unwrap();
        signer.claim_delivered(&approved.request).await.unwrap();
        self.join(app, &approved);
        signer.identity_doc().unwrap().unwrap()
    }

    /// `app` joins as Dispatch spec 12.1 step 2 says: it reads its approval's claim and delivers
    /// its record with the certificate the approval names.
    pub fn join(
        &self,
        app: &App,
        approved: &pubky_dispatch_signer::ApprovedRequest,
    ) -> pubky_dispatch_core::records::AppCert {
        use pubky_dispatch_core::ops::OpKind;
        use pubky_dispatch_core::records::{AppRecord, AppRecordBody, Approval, ApprovalClaim};
        let identity = self.key.public();
        let claim = ApprovalClaim::from_plaintext(&approved.claim).unwrap();
        let json = claim.verify(&identity, &app.auth).unwrap();
        let request = AppRequest::verify(&app.request).unwrap();
        let read = Approval::read(
            json,
            &request,
            &identity,
            &app.keys.bundle_secret(),
            // Every test scope has keys but `notes_tags`.
            &|scope: &str| scope != "notes_tags",
        )
        .unwrap();
        self.approval_keys
            .lock()
            .unwrap()
            .insert(app.keys.app_id_bytes(), read.keys.clone());
        let record = AppRecord::sign(
            &app.keys,
            AppRecordBody::new(&read.cert, Vec::new(), START_MS),
        )
        .unwrap();
        self.dispatch
            .app_op(
                &app.keys,
                OpKind::AppPut {
                    record: record.signed().clone(),
                },
            )
            .unwrap();
        read.cert
    }
}

/// The secret of the key [`other_key_at`] signs with.
pub const OTHER_KEY: [u8; 32] = [82; 32];

/// The world's service, with the successful answers at the paths ending in one of `paths`,
/// an enrollment's or an account discovery's, signed with [`OTHER_KEY`], and naming it where
/// `named`, as a service changing its key does (Dispatch spec 12.5, Dispatch wire 7.4.1).
pub fn other_key_at(
    world: &World,
    paths: &'static [&'static str],
    named: bool,
) -> Arc<MockTransport> {
    use pubky_dispatch_client::client::SentRequest;
    use pubky_dispatch_core::enc::b64;
    use pubky_dispatch_core::http::{ResponseParts, header, sign_response};

    let dispatch = world.dispatch.clone();
    let key = IdentityKey::from_secret(OTHER_KEY);
    Arc::new(MockTransport::with_handler(move |request| {
        let mut response = dispatch.handle(request)?;
        let signed_here = paths
            .iter()
            .any(|path| request.path_and_query.ends_with(path));
        if !signed_here || response.status != 200 {
            return Ok(response);
        }
        if named {
            let mut answer: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            answer["service_key"] = b64(&key.public()).into();
            response.body = serde_json::to_vec(&answer).unwrap();
        }
        let signature = sign_response(
            &key,
            &ResponseParts {
                status: response.status,
                request: SentRequest::of(request).received(true),
                server_time: response.header(header::SERVER_TIME).unwrap(),
                head: None,
                body: &response.body,
            },
        );
        let signed = response
            .headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case(header::SERVICE_SIGNATURE))
            .unwrap();
        signed.value = b64(&signature);
        Ok(response)
    }))
}

/// The occurrence of `alert` the signer holds, as a host that showed it clears it; for an
/// alert not held, a number no occurrence has, whose clear changes nothing.
pub fn occurrence(signer: &Signer, alert: &Alert) -> AlertOccurrence {
    signer
        .alert_occurrences()
        .into_iter()
        .find(|held| &held.alert == alert)
        .unwrap_or(AlertOccurrence {
            number: u64::MAX,
            alert: alert.clone(),
        })
}

/// `app` publishes its record, carrying `cert`, on the Homeserver (Dispatch spec 4.2).
pub fn publish_record(world: &World, app: &App, cert: &AppCert) {
    let record =
        AppRecord::sign(&app.keys, AppRecordBody::new(cert, Vec::new(), START_MS)).unwrap();
    world.homeserver.set(
        &app_record_path(&app.keys.app_id_bytes()),
        serde_json::to_vec(record.signed()).unwrap(),
    );
}

/// No source but the signer's own records and backups shows `app`'s certificate: its record
/// isn't on the Homeserver, and the service shows none for it (Dispatch wire 7.4.12
/// `listed_cert`).
pub fn withhold_certificate(world: &World, app: [u8; 16]) {
    let mut files = world.homeserver.files.lock().unwrap();
    files.remove(&app_record_path(&app));
    drop(files);
    world.dispatch.show_listed_cert(app, Value::Null);
}

/// An app holding `notes`, approved and joined, its record published, with its certificate.
pub async fn joined(world: &World, signer: &mut Signer, seed: u8) -> (App, AppCert) {
    let app = App::with_keys(
        AppKeys::from_secrets([seed; 32], [seed.wrapping_add(1); 32]),
        &["notes", "notes_sync"],
        None,
        [seed; 32],
    );
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let cert = world.join(&app, &approved);
    publish_record(world, &app, &cert);
    (app, cert)
}

/// The version `signer` delivered last names it, at the Dispatch and on the Homeserver, and
/// it signs on: a later ordinary version is delivered and published.
pub async fn signs_on(world: &World, signer: &mut Signer) {
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.body().signer, signer.install_id());
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        doc.signed()
    );
    assert_eq!(signer.status(), SignerStatus::Signing);
    let later = signer.set_record_max_age(Some(3_600)).await.unwrap();
    assert_eq!(later.version(), doc.version() + 1);
    assert_eq!(world.published().unwrap().signed(), later.signed());
    assert_eq!(world.backup().identity_doc().signed(), later.signed());
}

/// A service whose successful enrollment answers are signed with a different key, named in
/// them only for a rotation (Dispatch wire 7.4.1). The account remains served under the
/// previous key meanwhile (Dispatch spec 12.5, Dispatch wire 3.7).
pub fn other_enrollment_key(world: &World, name_key: bool) -> Arc<MockTransport> {
    use pubky_dispatch_client::client::SentRequest;
    use pubky_dispatch_core::http::{ResponseParts, header, sign_response};
    use pubky_dispatch_core::records::EnrollmentAnswer;

    let dispatch = world.dispatch.clone();
    let current = IdentityKey::from_secret([82; 32]);
    Arc::new(MockTransport::with_handler(move |request| {
        let mut response = dispatch.handle(request)?;
        if request.path_and_query != "/v1/enroll" || response.status != 200 {
            return Ok(response);
        }
        if name_key {
            let mut answer = EnrollmentAnswer::from_json(&response.body).unwrap();
            answer.service_key = current.public();
            response.body = answer.to_json().unwrap();
        }
        let signature = sign_response(
            &current,
            &ResponseParts {
                status: response.status,
                request: SentRequest::of(request).received(true),
                server_time: response.header(header::SERVER_TIME).unwrap(),
                head: None,
                body: &response.body,
            },
        );
        let signed = response
            .headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case(header::SERVICE_SIGNATURE))
            .unwrap();
        signed.value = b64(&signature);
        Ok(response)
    }))
}

/// The signer backup of the account created at `created`, holding `doc` and `revoked`.
pub fn backup_of(world: &World, doc: &IdentityDoc, created: u64, revoked: &[[u8; 16]]) -> Vec<u8> {
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        created,
        revoked,
        &[],
        Limits::default(),
        &[],
        None,
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

/// The signer backup of `doc`, built on `prev`, with the certificates and the account of the one
/// on the Homeserver.
pub fn backup_on(world: &World, doc: &IdentityDoc, prev: &IdentityDoc) -> Vec<u8> {
    let held = world.backup();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        held.account_created(),
        &[],
        held.certs(),
        Limits::default(),
        &[],
        Some(prev.hash()),
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

/// `json` sealed and signed as the signer backup, whatever it holds.
pub fn sealed_backup(world: &World, json: &[u8], suite: Option<u8>) -> Vec<u8> {
    let identity = world.key.public();
    let recipient = Recipient::new(world.key.backup_public());
    let mut envelope = seal_framed(&identity, &recipient, json).unwrap();
    if let Some(suite) = suite {
        envelope[5] = suite;
    }
    let count = 1u32.to_be_bytes();
    let sig = world
        .key
        .sign(sig::SIGNER_BACKUP, &[&identity, &count, &envelope]);
    serde_json::to_vec(&SignerBackup::from_parts(vec![envelope], sig)).unwrap()
}

/// The namespace that holds the records of the world's identity.
pub fn namespace(world: &World) -> String {
    signer_namespace(&world.key.public())
}

/// The signer's records in `store`, byte for byte.
pub fn snapshot(world: &World, store: &MemoryStore) -> Vec<KeyValue> {
    store.scan(&namespace(world), b"", None, 10).unwrap()
}

/// Put `records` in `store`. Every caller drops the signer and its credentials first.
pub fn replace(world: &World, store: &MemoryStore, records: &[KeyValue]) {
    let ns = namespace(world);
    let mut batch = WriteBatch::new();
    batch.delete(&ns, b"state").unwrap();
    batch.delete(&ns, b"flow").unwrap();
    for (key, value) in records {
        batch.put(&ns, key.clone(), value.clone()).unwrap();
    }
    store.commit(batch).unwrap();
}

/// Have the records `store` holds show that this install signed `doc` itself, on `prev`, and
/// that it is the newest version accepted, as for one a test signs and delivers in its place.
pub fn hold_as_own(world: &World, store: &MemoryStore, doc: &IdentityDoc, prev: Option<[u8; 32]>) {
    let records = change(&snapshot(world, store), b"state", |state| {
        state["newest"]["doc"] = serde_json::to_value(doc.signed()).unwrap();
        state["newest"]["prev"] = serde_json::to_value(prev).unwrap();
        state["signed_through"] = doc.version().into();
        state["epoch_through"] = doc.data_epoch().into();
    });
    replace(world, store, &records);
}

/// `records` with the JSON value at `key` edited.
pub fn change(records: &[KeyValue], key: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<KeyValue> {
    let mut records = records.to_vec();
    let (_, bytes) = records.iter_mut().find(|(at, _)| at == key).unwrap();
    let mut value: Value = serde_json::from_slice(bytes).unwrap();
    edit(&mut value);
    *bytes = serde_json::to_vec(&value).unwrap();
    records
}

/// Break the signature of the signed document `value`.
pub fn break_signature(value: &mut Value) {
    let signature = value.get_mut("sig").unwrap();
    let mut bytes = unb64(signature.as_str().unwrap()).unwrap();
    bytes[0] ^= 1;
    *signature = Value::String(b64(&bytes));
}

/// A signer stopped while it renews an app's certificate, and its records.
pub async fn interrupted_renewal(world: &World) -> (Arc<MemoryStore>, Vec<KeyValue>) {
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    world.dispatch.fail_next(Fault::Unanswered {
        path: "/ops".into(),
        after: 0,
    });
    assert!(matches!(
        signer
            .renew(
                app.keys.app_id_bytes(),
                CertChange {
                    scopes: None,
                    expires_at: Some(START_MS + 400 * 86_400_000),
                }
            )
            .await,
        Err(SignerError::Dispatch(_))
    ));
    drop(signer);
    let original = snapshot(world, &store);
    (store, original)
}

/// `records` whose state no longer reads.
pub fn unreadable_state(records: &[KeyValue]) -> Vec<KeyValue> {
    let mut records = records.to_vec();
    records
        .iter_mut()
        .find(|(key, _)| key == b"state")
        .unwrap()
        .1 = b"{".to_vec();
    records
}

/// `records` whose first kept certificate no longer verifies.
pub fn damaged_certificate(records: &[KeyValue]) -> Vec<KeyValue> {
    change(records, b"state", |state| {
        break_signature(&mut state["certs"][0])
    })
}

/// The first version of another install, `signer`, naming the service at `origin` whose key
/// `secret` makes.
pub fn other_first_version(
    world: &World,
    signer: [u8; 16],
    origin: &str,
    secret: [u8; 32],
) -> IdentityDoc {
    let body = IdentityBody::first(
        world.key.public(),
        signer,
        Inbox::new(origin, IdentityKey::from_secret(secret).public()),
        IdentityPolicy::default(),
    );
    IdentityDoc::sign(&world.key, body).unwrap()
}

/// The first version `install` signed at the account created at `created`, with its backup on
/// the Homeserver.
pub fn first_version_backup(world: &World, install: [u8; 16], created: u64) -> IdentityDoc {
    let doc = other_first_version(world, install, DISPATCH_ORIGIN, SERVICE_SECRET);
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        created,
        &[],
        &[],
        Limits::default(),
        &[],
        None,
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    doc
}
