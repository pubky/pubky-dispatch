# `pubky-dispatch-signer`: design note

This note records the design of signer identity management. It refers to [Dispatch spec](../spec/spec.md) sections 2, 3, 4.3 and 12 and decision 24, and [Dispatch wire format](../spec/wire-format.md) sections 2, 3 and 7. For current host procedures, use the [signer host guide](signer-host-guide.md).

## 1. What the crate is

`pubky-dispatch-signer` manages one Pubky identity on the Dispatch. It holds the identity key through the host, approves apps, signs and versions `identity.json`, derives and seals key bundles, enrolls at a Dispatch, and runs the lifecycle flows of spec 12, among them the hand-over to another signer and the backup of its own records. Any app can be its identity's signer through it (decision 24); the first host is a wallet app acting as signer.

**It knows no protocol.** A protocol on the Dispatch (spec 1) tells it which scopes exist, which Dispatch permissions each needs and which have Shared Data Keys. The signer applies the Dispatch's generic rules on top of that (section 3).

**Dependencies:**
- `pubky-dispatch-core`: documents, signatures, derivations, envelopes, the scope rule and chain verification. It is pure, and time is passed in.
- `pubky-dispatch-client`: the Dispatch client (request signing, response and proof verification, batches), the `StateStore` trait and the clock.
- **The identity's Homeserver,** through a `Homeserver` trait (`get`, `put` and `delete` of the identity's own files) that the host implements on its Pubky session for the identity, as the client reads Homeserver files through `HomeserverReader`. The signer writes `identity.json` there, public, and the backup, under `/priv`, which the Homeserver serves only to the identity's sessions whose capabilities cover it; no app's grant covers either (spec 3.4). The host's session needs read and write capabilities on `/pub/pubky-dispatch/v1/`, for `identity.json` and the app records the signer deletes, and on `/priv/pubky-dispatch/v1/signer-backup.json`, for the backup.

So the direction is `pubky-dispatch-signer -> pubky-dispatch-client -> pubky-dispatch-core`. The bindings expose it alongside a protocol's SDK, which is how "the signer core ships in the SDK" holds.

**What it never does:** it never signs bytes a caller supplies (spec 13.2, wire 2.1). Every signature it makes with the identity key is over an input it builds itself, for one of these:
- an identity-key row of wire 2.3;
- the approval's companion claim (wire 3.10);
- one of Pubky's own formats for the same key.

## 2. The identity key interface

From the moment an install becomes the signer, keeping the key safe and backed up is its job (spec 12.8). The core's document builders all take its `IdentityKey`, a secret held in memory, and neither the Secure Enclave nor the Android Keystore supports Ed25519, so the key has to be in software while it signs. The interface has two layers.

### 2.1 `SecretVault` (host callback, what the host app implements)

```rust
pub trait SecretVault: Send + Sync {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError>;     // per operation, zeroized after
    fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError>; // store only into an empty vault
    fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError>;
}

pub enum AddOutcome { Stored, Occupied }
```

- **`add` never replaces a secret.** It stores one only when the vault holds none, and the check and the write are one atomic step for every caller sharing the vault: every handle, thread and process that reads or writes the same stored secret. Of two `add` calls on an empty vault, exactly one returns `Stored`; the other returns `Occupied` and the held secret is unchanged. So two identities created at once can't both succeed while one of their keys is lost.
  - **iOS:** `SecItemAdd` on one item with a fixed service, account and access group; `errSecDuplicateItem` is `Occupied`. Never `SecItemUpdate`, or a delete followed by an add.
  - **Android:** check and write under one lock every handle and process takes (a `FileChannel` lock on a lock file together with an in-process mutex), or write a temporary file and link it into place with a call that fails when the target exists (`Os.link`). A replacing rename doesn't qualify.
- **`delete` compares the stored bytes with `expected`.** The comparison and deletion must be atomic across all callers sharing the vault. If the slot is empty or holds a different secret, the call succeeds without writing.
- **No caller overwrites.** Creating an identity, taking over, restoring from the backup and receiving a hand-over all go through `add`. A received key that is already held, as after a retry, counts as stored; any other held secret is `Occupied`, and the host resolves it explicitly, for example by deleting an identity the user gave up. An install that isn't named but holds the key takes over without writing the vault.

- **`IdentitySecret`** is the 32-byte Ed25519 secret (seed). It zeroizes on drop and `Debug` never shows it; the host builds one from the bytes it keeps and reads them back with `as_bytes` to store them.
- **Synchronous:** Swift and Kotlin implement the three calls without async callbacks. After `add` returns `Stored`, `load` returns that secret, also after a crash; after an error the vault holds what it held before.
- **Where it lives:** on iOS, one keychain item of a `...ThisDeviceOnly` class. On Android, a Keystore-wrapped file excluded from backups (spec 3.1).
- **What the host code does:** Swift and Kotlin never sign, derive or parse anything. They move 32 opaque bytes.
- **Hosts that derive the key:** a host that already controls the key, for example one that derives it from a wallet seed, implements `load` as that derivation, and `add` answers `Occupied`. It implements `delete` by its own policy. For a derived key, `delete` can't make the key unrecoverable, and the host tells the user so at a hand-over (spec 12.8, "The limit").
- **Backups:** the identity key itself is the host's to back up. The signer's records are backed up by the crate, without the key (section 4.4).

### 2.2 `IdentityKeyring` (the crate's side)

```rust
impl IdentityKeyring {
    pub fn open(vault: Arc<dyn SecretVault>) -> Result<Self, KeyError>;    // an existing identity
    pub fn create(vault: Arc<dyn SecretVault>) -> Result<Self, KeyError>;  // a new one, the vault empty
    pub fn public_key(&self) -> [u8; 32];
    pub fn pubky_id(&self) -> String;
    pub fn backup_public(&self) -> Result<([u8; 32], [u8; 8]), KeyError>;  // backup key and kid

    pub(crate) fn install(vault, identity, secret) -> Result<Self, KeyError>; // a received key
    pub(crate) fn signing_key(&self, passed: GatePassed) -> Result<SigningKey, KeyError>; // the gate's alone
    pub(crate) fn request_signer(&self, ownership: StoreOwnership) -> Result<Arc<dyn SignsRequests + Send + Sync>, KeyError>; // Dispatch-Signature only
    pub(crate) fn open_backup(&self, backup: &SignerBackup) -> Result<Option<BackupView>, SignerError>;
    pub(crate) fn destroy(&self) -> Result<(), KeyError>;
}

impl SigningKey {                                   // made only by the signing gate
    pub(crate) fn signer(&self) -> Arc<dyn Signs + Send + Sync>;   // a signing client's credentials
    pub(crate) fn seal_backup(&self, doc, account_created, revoked, issued, limits, parts, clients, prev, picked) -> Result<SignerBackup, Error>;
}

pub enum ExportReason { HandOver { to_app: [u8; 16] } }
```

- **It holds no secret.** It holds the vault and the identity's public key. Each use loads the secret, checks that its public key is still this identity's, makes the core's `IdentityKey` for one operation and drops it, zeroized.
- **No signing in the public API, and none outside the gate.** Every signature over a document, certificate, approval, claim, key bundle, operation or backup is made with a `SigningKey`, which only the signing gate hands out (section 4.4). Clients of the Dispatch get a key that signs `Dispatch-Signature` only. The keyring's other uses are narrow calls that sign nothing: the backup key's derivation (spec 13.3) and opening a backup.
- **The secret leaves for one reason only,** named by `ExportReason`, and only sealed: in a hand-over to `to_app` (`SigningKey::seal_hand_over`, wire 3.12). The signer's backup (`SigningKey::seal_backup`, wire 3.13) holds no secret: a restore brings its own key.
- **Original account binding.** The authenticated backup and hand-over retain `account_created` with the exact identity document. The local newest version and pending delivery retain that account's origin, service key and creation. Restores and hand-over receivers use the carried binding before their first signer read and keep it through replay; discovering another account cannot replace it (account-binding Section 4).
- **Received keys:** `install` adds the secret of a hand-over to the vault only when it is the identity's key. A vault that already holds that same secret, as after a retry, is fine; another secret is `Occupied`.
- **`KeyError`** says which of these went wrong: the vault failed, it holds no secret, it already holds one, the secret isn't this identity's, the bytes aren't 32 long, or the random generator failed.

## 3. Protocols

Approval takes the protocol's scopes and permission table from the caller, as a description the host registers when it opens the signer. It isn't an argument to `approve`, because the signer needs the same knowledge long after an approval:
- renewing certificates at `run_due`;
- judging reductions and keyed-scope removals;
- making every app's bundle at each epoch rotation;
- checking a received hand-over or a restored backup.

```rust
/// What a protocol on the Dispatch tells the signer (spec 1).
pub trait Protocol: Send + Sync {
    /// For messages and errors only.
    fn name(&self) -> &str;
    /// The scope names it owns, each with whether it has Shared Data Keys
    /// (spec 3.3, 3.5). Read once, when the set is built. A sub-scope has keys
    /// exactly when its name does.
    fn scopes(&self) -> Vec<ScopeDef>;
    /// Its own rule on a requested set of its scopes, beyond the Dispatch's scope
    /// rule (wire 3.9 step 1), such as two scopes that never go together.
    fn check_scopes(&self, scopes: &[&str]) -> Result<(), String>;
    /// Its permission table (spec 3.2): the Dispatch permissions these scopes need.
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission>;
    /// Paths it adds to the grant of an app holding these scopes, each shown to
    /// the user for consent (wire 3.9 step 3). None by default.
    fn grant_paths(&self, app_id: &[u8; 16], scopes: &[&str]) -> Vec<GrantPath>;
    /// Its own rule on which of its grant paths one grant may cover, such as two
    /// that go only together (spec 3.4). Every set passes by default.
    fn check_grant_paths(&self, app_id: &[u8; 16], scopes: &[&str], allowed: &[&str]) -> Result<(), String>;
    /// Whether only one current app at a time may hold this scope of its own
    /// (spec 3.3). No scope is by default.
    fn one_app(&self, scope: &str) -> bool;
}
```

- **Several protocols:** the signer holds a `Protocols` set. Building it refuses an empty set, a malformed or repeated protocol name, a protocol that owns no scope, a scope name that breaks the scope rule or has a sub-scope, a scope whose root isn't the protocol's own (wire 3.1 Scope roots), and one name declared twice. An app may hold scopes of several protocols: each protocol sees only its own, the permissions are the union, written in the Dispatch's fixed order (wire 3.1), and the keyed scopes are those whose owner marks them.
- **What the set gives:** `terms(scopes)` checks a request and returns its permissions and keyed scopes; `knows_scope` and `has_keys` are the predicates the core's app request check and key bundle functions take; `grant_paths` gives the paths the protocols add, each with its purpose, and `check_grant_paths` each protocol's rule on those a grant would cover; `unowned` lists the scopes no registered protocol owns.
- **The Dispatch's own rules stay in the signer and the core:**
  - the scope rule and the 32-scope bound, and no name beside its own sub-scope;
  - a grant names the app's record, and beside it only the app's backup folder, the paths its protocols add and those it asks for itself: all of these outside the Dispatch's own folders, none covering another, so a declined one is off the grant. The core's `check_caps` checks this for the app, when it signs its request, and for the signer;
  - no grant covering `identity.json` or the signer's backup;
  - the app limit.
- **Scopes for one app at a time** (spec 3.3, wire 3.9 step 7): `review` refuses a request naming one that another listed app's certificate names, with `ScopeTaken`. `approve` reviews the request again before it signs, and `renew` makes the same check for new scopes. Nothing is stored for it: the check reads the newest `identity.json` and the certificates in the records.
- **Certificates of a later version:** a held certificate that names a Dispatch permission this version doesn't know, or holds `suite_keys`, was issued by a later version (wire 3.1, 3.8). `review` and `renew` refuse to renew that app with `WrittenByLaterVersion`, and the renewal past half its lifetime skips it, raising `RenewalSkipped`. Every other step takes the certificate as it is: only a renewal makes a certificate from one that was read, and the records, the backup and a hand-over carry the signed bytes.
- **Unknown scopes:** a scope no registered protocol owns is refused in a request (wire 3.9 step 1). A received hand-over or a restored backup whose certificates hold an unowned scope succeeds and surfaces those scopes in `AppSummary::unowned_scopes` so the host can tell the user which protocol support is missing. A certificate in the records that holds an unowned scope blocks only the steps that need that app's keys, instead of guessing (decision 2): a rotation gives that app no part and raises `RotationSkipped`, naming the app and the scopes, and its next bundle catches it up; the renewal past half its lifetime skips it, raising `RenewalSkipped`; a renewal may remove such a scope, which counts as keyed and so rotates, but may not keep it.

## 4. State

### 4.1 Durable records (`SignerRecords`)

| Item | Why | Spec |
|---|---|---|
| identity; current service (origin, service key, enrollment `limits`) | requests, app limit, import limit check | 4.3, wire 3.7 |
| install ID: 16 random bytes, picked when it first signs | the `signer` member of every version it signs | 4.3, wire 3.3 |
| high-water mark: generation, version, document hash, body hash | never adopt a lower copy or another body at a version; raise an alarm instead | 4.3, wire 3.3 |
| hash of the version signed last, kept once its delivery was refused for good | a restore keeps the install ID only for a version this install signed itself | 12.8 |
| the working `identity.json`: signed bytes, `prev`, delivered and published flags | sign once, deliver then publish, compare-and-swap | wire 2.1, 7.4.2 |
| certificates the newest document references (listed and `renewed`) | renewals, owed closings, hand-over and backup contents | 3.2, wire 3.12 |
| tombstones: every App ID revoked or seen departing, kept for good | refusing approvals; `revoked_apps` in every enrollment | 12.2, wire 3.7 |
| stored key bundle parts per app: range and certificate hash | where a rotation's catch-up starts, `bundle_parts` | wire 3.5 |
| client ID of each listed app's newest approved request, where known | a host finds the App IDs of one client, `clients` | wire 3.12 |
| the last backup: its signed bytes, the version it holds and its `prev` | sign once; rewriting after key bundle parts | wire 3.13 |
| `managed_by`: another install's ID, when a newer document names it | refuse every signing call, offer take-over. Beside `taking_over`: the take-over ended without winning, and only its deletion is left (`receive_hand_over`, section 5) | 4.3, wire 3.12 |
| settings: certificate lifetime, `record_max_age`, policy | | 3.2, 4.3 |
| the flow in progress (below) and its signed artifacts | crash recovery | |
| the previous service and its pointer window | offering erasure | 12.5, 12.7 |
| pending alerts | the user is told even after a restart | |
| approvals from sign-in links, each until its hour is over: the step it reached, with the link and the consent or the sealed claim that step needs | finishing or ending an interrupted approval, and never repeating a grant | wire 3.10.1 |

The list of apps isn't stored separately: it comes from the newest document and the referenced certificates.

### 4.2 Persistence

The signer uses the client's `StateStore` (atomic batches, durable writes) under its own namespace, `signer/<identity>`, so a host that is both an app and the signer has one store. The records and the flow in progress are two values there, always committed together. A third, the number of the highest version they signed, is written once only their deletion is left, and outlives them (Section 5, `receive_hand_over`). The identity key is never among them. Every network effect follows one rule:

1. Build and sign the artifact, and commit it together with the flow's next step in one atomic write.
2. Send those bytes, again and again until there is an answer. The Dispatch treats them as a retry.
3. Commit the outcome.

A crash anywhere resends the same bytes, so nothing is ever signed twice (wire 2.1 "Sign once"). Nothing in the spec fixes how a signer persists its records; this is the crate's own rule.

Every constructor acquires exclusive ownership before reading the state and flow. `OwnedStoreHandle` carries that guard, and each derived signing or request credential keeps it alive. The guard releases ownership only on its last drop or process death; metadata and any lock inode are separate from the records. The host must provide the actual cross-process exclusion; the trait cannot certify a dishonest adapter, and a process-local registry is insufficient.

Before a possibly committing await the signer marks its cached state unresolved. A blocking call is retained and drained after cancellation, and its worker holds the guard through actual completion even if the signer is dropped. An ambiguous result or failed reload permits no next effect; a successful reload uses the exact durable state and flow. Already-sent remote requests remain subject to the existing reconciliation rules: local ownership cannot retract them. The synchronous `approved` accessor refuses unresolved state; display snapshots remain cached observations.

Loading reads both local values before decoding them, so a host read failure stays a store error and a surviving flow is never mistaken for an empty install. Decoding failures name the local record and position, without quoting its content; write construction and invariant failures are distinct. Stored signed documents, certificates, enrollments, renewal operations and sealed outer signatures are checked at their local origin. Their failures are `StoredData`, not invalid network input. High-water reads and reference pruning propagate verification failures instead of treating a corrupt copy as absent. These checks do not authenticate every local field or a kept approval claim without its auth secret, nor classify wrong caller app keys as damaged storage.

Confirmed restoration over unusable records uses the same paired read under one retained owner, but keeps independent restrictions from each fully decoded current matching state and verified copy. Ordinary loading still requires a usable pair. The explicit entry accepts no caller-supplied diagnosis and never treats host, vault or caller-key errors, or a state of another format version, as reset authority. Intact flows and readable erasure, hand-over, take-over and alarm state remain binding, but for a take-over in `restore_own` and `take_over_signing` (section 5, `receive_hand_over`); verified marks and spent version/key-epoch floors, revocations and cleanup survive damage to an unrelated component. Lost evidence is not an absent mark.

The backup and remote-copy checks are shared with ordinary restoration. Only after they pass does one conditional write replace both local values, retaining a resumable own-version obligation and any exact backup-first flow. Unknown writes and cancellation reopen what actually committed; a successfully replaced usable pair cannot be replaced again through this entry. The first write replaces the complete candidate without deleting the old pair first (spec 12.8; wire 3.13).

### 4.3 Flows

At most one flow is in progress. A new one is refused until it ends, except its own abort or the explicit provider-loss declaration described below. A recovery enrollment first persists preparation, then its authenticated account observation and complete signed intent before sending. Account, mark and absent observations select Existing, Takeover and Create, respectively. Retries keep the exact signed bytes and observed target key, including after a bounded refusal run. Only an explicit distinct recovery authorization may retire an enrollment-only continuation with its outcome still unknown; it never declares non-commit or changes delivery or erasure uncertainty (account-binding Sections 1-3).

```text
Flow = Approve     { request_hash, cert, step }
     | Renew       { app, new_cert, reduction, rotates_epoch, step }
     | Revoke      { app, distrust_from, step }        // also completes a departure
     | Rotate      { epoch, step }                     // bare data-epoch rotation
     | KeyChange   { service_key, step }               // service key in place
     | Move        { next, freeze, manifest, transfer, step }
     | Loss        { next, step }
     | Erase       { unpublished }                     // the Homeserver's files, then the Dispatch
     | HandingOver { to_app, version, doc_hash, abort: Option<signed doc> }
     | TakingOver  { source: HandOver | Backup | NotNamed, version, step }
```

The block shows the flows as designed. The crate's own `Flow` (in [state.rs](../crates/pubky-dispatch-signer/src/state.rs)) is arranged differently: `Enroll`, `FirstAccountPresent`, `Recover`, `Renew`, `TakingOver`, `Erase`, `KeyRecover` and `Deliver`.

Each step is one idempotent call. A revocation, for example, runs these steps:
1. Keep the App ID as a tombstone and the revocation as asked for, in one commit.
2. Revoke at the Dispatch.
3. Store each remaining app's bundle for e+1, completing first an epoch a given-up rotation sent keys for.
4. Write the backup.
5. Deliver `identity.json` with the app in `removed` and `data_epoch` e+1.
6. Publish.
7. Delete the app's Homeserver record, and ask the user to revoke its grant (decision 4).

The rotation's batches and its delivery are one `Renew` flow; what is asked for and still owed (the revocation, the record deletion) is kept in the records, so `run_due` finishes it after a crash. A departure, or a revocation the Dispatch shows that the records don't, is completed by steps 3 to 7 at the next run.

While a revocation waits, `RevocationPending` says whether the Dispatch took it (`at_dispatch`). An alert raised with `at_dispatch: false` before the send isn't rewritten when a later send succeeds; the later state is what the next alert, or its absence once the app is removed, shows. `GrantRevocationOwed` is raised once for each owed record deletion, whether or not that deletion succeeds, and stays cleared once the user clears it.

### 4.4 Delivering a version, with the backup

Every new version takes the same path (spec 4.3, 12.8; wire 3.3, 3.13):

1. **Check this install may sign.** One gate decides it for every signed document, certificate, approval, claim, key bundle and operation: the identity key for signing is handed out only through it. It refuses while another install is named, while the records are behind this install's own newer version, and while an alarm is latched (the Dispatch unconfirmed since a rollback or an equivocation) or its alert is held. An owed reduction closing goes through the same gate: it waits, with `ReductionNotClosed`, until the alarm is cleared and the Dispatch confirmed, while a failed Homeserver write doesn't hold it back. Clients of the Dispatch get a key that signs requests only, so a read or a re-delivery can't sign anything new. The status reports `Alarm` whenever the gate refuses for an alarm.
2. **Sign** the version, naming this install as `signer`, and commit it.
3. **Read the backup** on the Homeserver. If it names another install at or past the high-water mark, set `managed_by` and stop (wire 3.13 "Another install's backup"), unless it builds on what the mark built on and isn't the mark itself: that is a losing delivery's, and this install writes over it. Before it writes over any other install's backup, except that of the very version handed over to it, it checks that the Dispatch still holds its mark: a service that has an earlier account or version back may serve that install. It checks the same before it writes over its own backup of an earlier generation than the mark's: at a service that has that generation back, a backup above the service's copy stops a recovery with the key alone.
4. **Write the backup** holding the new version and its `prev`, sealed to the backup key. A failed write stops the delivery.
5. **Deliver** with `PUT /identity`. Compare-and-swap answers go to the high-water rules: an alarm, or adopting a strictly newer copy.
6. **Update the high-water mark**, then publish on the Homeserver.

The backup timing differs in the following cases.

- **After storing key bundle parts,** the signer writes the backup again, at the same version, so that `bundle_parts` lists them.
- **Racing deliveries** write the backup only once their delivery has won: a take-over after a hand-over, a restore, an abort, and a take-back. A failed write leaves `BackupNotWritten` and the backup owed. A retry makes the same checks as every backup write. At the first winning mark, a different signed document whose backup names the same predecessor is a losing delivery's and can be replaced (wire 3.13). Each later check uses the current mark and its predecessor.
- **Recovering with the key alone** (spec 12.8), when the backup is missing, unreadable or stale and the survey is confirmed: the install rebuilds the records from what the key verifies (the copies' `removed`, any backup that opens, its own records, each app's record on the Homeserver, `GET /apps`, which also shows the certificate of a listed app that publishes no record there), enrolls at the account with `existing` for the limits, and signs the service's copy's content naming itself, above every version it signed, committed with the records in one write. It is a racing delivery: its backup is written once it has won. A version naming a certificate the install doesn't hold can't be backed up, so the next version, which removes those apps and drops those `renewed` entries, comes before every other one; until then the backup stays owed with `BackupNotWritten`.

### 4.5 What runs at each start

`Signer::run_due()` runs these steps in order, except that steps 5, 6, 7 and 9 take turns: a run starts them from the one the last run didn't start (below). Each is a no-op when nothing is owed. A step that signs checks first that this install still signs, with its own read of the Dispatch, and goes by the apps of that same `GET /apps` answer; a renewal it signs reads the Dispatch again for the app's record and the clock (`renew`). A step that judges the device clock against that answer's time takes the device clock when the answer came. It reads the Dispatch again only after a delivery the check made, as of an owed closing. A step with nothing to do from the records alone, such as closing renewals with none open, reads nothing.

1. Check that this install is the one named (`identity` in `GET /apps`, and the backup). If not, set `managed_by` and stop.
2. Finish the flow in progress.
3. Close every owed reduction (wire 3.8 "A closing delivery owed"), before any other delivery or provider change.
4. Complete the departures the Dispatch reports (`awaiting_rotation`).
5. Set `until` for cooperative renewals whose app record now carries the new certificate (`record_cert`, `record_at`).
6. Serve full-bundle requests: every epoch from 1 to the current one, whatever the parts stored already cover, since the app that asks may have lost its copy, with `cert.put` where `record_cert` lags. A request served only in part is finished by its flow at the next `resume`.
7. Renew certificates past half their lifetime (spec 3.2), each in a renewing version of its own, with the lifetime the certificate has, from then, so a short one the user chose stays short (spec 3.1): every app the newest `identity.json` lists that isn't revoked, being revoked or departed, an app whose certificate has expired already included, since the Dispatch takes the renewal for it all the same (wire 3.8 "An expired certificate"), and one with a renewal still open, renewed again, up to two automatic renewals in a row that no record of the app took up; then it isn't renewed by itself (`RenewalsStopped`, with the expiry it lapses at), until the user renews it or a record carries the newest certificate (spec 3.1). The count changes in the commit of the renewing version, the one that makes the renewal resumable: an automatic renewal adds the certificate it issued, and the user's renewal or an approval's resets the app's count. So each renewal counts once, whichever way it completes: at once, or at a later `resume` after a failed delivery, backup or publication, or after a crash between that commit and the delivery, which counts nothing again. A version that is never delivered, given up at a refusal of its batches or its delivery, keeps none of its certificates (`prune_unreferenced`), and its renewal leaves the count with them, so it doesn't count. The same holds for any version that replaces the newest one, such as another install's version adopted when the records are behind: only the renewals it references stay counted. A user's renewal that is given up still resets the count, since the user acted on the app and was told it failed. A record carrying the newest certificate in the run where the next renewal falls due counts first, and the app is renewed. A removed app's count and alert go with the version that removes it. The count is this install's own: it isn't in the signer's records, so a new install, after a restore, a take-over or a hand-over, starts it from 0, and an in-place restore resets it and drops `RenewalsStopped` with it, and renews a stopped app twice more at most before it stops again. It can't be worked out from `identity.json` instead: the user's renewal leaves an open `renewed` entry as an automatic one does, and a reduction's entry is closed at once, whether or not the app took it up. An automatic renewal's expiry is its `issued_at` plus the lifetime the certificate had, exactly, whatever the checks before it took. Half the lifetime is judged on the Dispatch's signed time from `GET /apps`. A certificate is stamped with the device clock, which nothing at the Dispatch bounds: a stale request timestamp gets the Dispatch's time back and the retry goes through (wire 7.1, 7.6), and nothing checks `issued_at` against real time (wire 3.1). So while the device clock and the Dispatch's time differ by more than the clock tolerance, nothing is renewed automatically (`ClockOff`), and the user's renewals and approvals are refused (`Refusal::ClockOff`). An automatic renewal never changes what a certificate grants: an app whose scopes no registered protocol owns or a scope rule now refuses, whose permissions the protocols' tables would now change, or whose certificate names a permission this version doesn't know, isn't renewed, with `RenewalSkipped` naming why (decision 2). `ClockOff` clears itself at the first run that finds the clocks agreeing again.
8. Check a pending hand-over. While one is in progress, nothing else here runs: its `PUT /handover` is sent again until answered, and the Dispatch's copy is read. A newer copy naming another install, not its abort or take-back, finishes it once the signer backup on the Homeserver holds a newer version naming that install (wire 3.12): commit the deletion, and in the same write the highest version signed here as spent (Section 5, `receive_hand_over`), destroy the key, then the records. Without that proof, the install signs nothing, keeps the key, and looks again next run. Its own abort or take-back at the Dispatch means that delivery won. Once the install has signed a take-back, nothing here deletes the key: the proof, or a newer copy naming another install that isn't the copy the take-back builds on, ends the take-back as lost, and the install stops as one that isn't named, keeping its key and records (wire 3.12).
9. Republish the Dispatch's copy if the Homeserver copy differs (wire 3.3 "Deliver, then publish"): once the run's gate has passed, so the Dispatch holds this install's newest version, no alarm is held and no hand-over or take-over is in progress, a version published already is written again over an older, missing or unreadable copy. Another body at that version is the alarm, and a newer copy stops this install, as in every check of the copies. A version not published yet is left to its first publication, which a take-over's first version passes only once its backup is written (wire 3.12).

It returns a report and refreshes the alerts.

A run is bounded, so the host may call it often and never waits on it for long. One budget covers the whole run, however its steps nest (a renewal's own `resume` spends from it too), and nothing that can't be done now takes a place in it: an unjoined or cut-off app isn't due for renewal, an app whose renewal the Dispatch refused, automatic or the user's own, goes behind the others, a full-bundle request that can't be answered is passed over, a deletion or check the Homeserver fails goes behind the others, and every owed deletion's grant reminder is raised at once. Each step does a bounded amount, the rest left for the next run: at most four renewals in step 7, the soonest to expire first; four full-bundle answers in step 6, the oldest requests first, an app asking again going behind the others; 32 record deletions; 32 checks of owed deletions. Once 30 seconds have passed on the device clock since the run began, it starts no more of steps 5, 6, 7 and 9 once one of them has had work: the removals of step 4 always run, since cutting an app off is the safe step, and so does the first of the later steps with work. A flow it started finishes, or is resumed by the next run. How long one request may take is the host's, through its Pubky client's timeout, so a run takes at most its bounded number of requests times that: `run_due`'s doc counts them. The later steps run in turn from the one the last run didn't start (`due_from`), and a device clock that goes back counts as the time passed, so a clock that jumps or goes back holds no step back for good. One step's error holds back no other: the steps after it run all the same, the first error is returned once they have, and the next run starts from the step after the one that failed, so it goes last. A call of `resume`, `renew_expiring` or `serve_full_bundles` outside a run has a budget of its own. `run_due` returns `RunDue`, which says which bounds cut the run short, so the host may run again soon.

### 4.6 The `StateStore` trait

`pubky-dispatch-client` defines the trait, and the signer uses it. The host app implements it once per install, for example on SQLite.

```rust
pub trait StateStore: Send + Sync {
    /// The value at `key` in `ns`, or `None`.
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// The entries of `ns` whose keys start with `prefix`, in ascending byte order
    /// of key, starting after `after`, at most `limit` of them.
    fn scan(&self, ns: &str, prefix: &[u8], after: Option<&[u8]>, limit: u32)
        -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreError>;

    /// Apply every write of `batch`, or none of them.
    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError>;

    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError>;
    fn commit_if(&self, ns: &str, owner: StoreOwner, batch: WriteBatch)
        -> Result<CommitOutcome, StoreError>;
}

pub trait StoreLease: Send + Sync {}
pub enum AcquireOutcome { Acquired(Arc<dyn StoreLease>), Busy }
pub enum CommitOutcome { Applied, NotOwner }

pub struct WriteBatch { /* the writes, read with writes() and into_writes() */ }

pub enum Write {
    Put { ns: String, key: Vec<u8>, value: Vec<u8> },
    Delete { ns: String, key: Vec<u8> },
    DeletePrefix { ns: String, prefix: Vec<u8> },
}
```

- **Plain types:** the trait is synchronous, so Swift and Kotlin implement it without async callbacks. The crates call it off the async executor.
- **Bytes in, bytes out:** keys and values are opaque bytes. The crates encode their own records with a schema version, so the host never parses them.
- **Namespaces:** the crates name them, for example `signer/<identity>` and `client/<app_id>`. Each crate writes only its own.

**Guarantees the host gives:**
1. **Atomic:** a `commit` applies all of its writes or none, also across a crash or power loss. `Err` means none were applied. A store that can't tell after an error returns `StoreError::Unknown`, and the crate reads its state again before going on.
2. **Durable:** `commit` returns `Ok` only once the writes are on stable storage (for SQLite, `synchronous=FULL`). After `Ok` they survive a process kill and a power loss.
3. **Ordered and consistent:** commits apply in the order they are made. A read sees every commit that returned before it and never part of a batch.
4. **Exclusive ownership:** `acquire` atomically binds a namespace to a fresh opaque `StoreOwner` and returns a non-expiring guard. `commit_if` checks the active owner and applies the batch in the same atomic operation. It refuses foreign namespaces and charges the condition's namespace bytes and 32-byte ID against the 32 MiB batch cap. Raw `commit` refuses the whole batch if any namespace is owned. These rules cover every handle, thread and process sharing the physical store; there is no timeout takeover or read-then-write fallback.
5. **Device-bound:** the store is excluded from device and cloud backups and is encrypted at rest under a key kept like the app's keys, as spec 3.1 asks of local state. The signer stores no secret key in it (the identity key stays in the `SecretVault`), but its records hold the signed hand-over and backup.
6. **Real deletion:** `Delete` and `DeletePrefix` remove the data from the store's files, not only from its index (for SQLite, `secure_delete`). A signer that hands over deletes its records "in every copy it keeps" (spec 12.8, 3.1).
7. **Sizes:** a value up to 16 MiB and a batch up to 32 MiB. The largest value is a hand-over or a backup kept as signed bytes: at most 128 envelopes, 11,185,390 bytes of JSON at the limits (wire 3.12, 3.13). A commit holds at most one such value with the flow step it belongs to, so a 32 MiB batch leaves room for two.

**What the crates add:** an in-memory store for tests, and a fault-injecting store behind a test-only feature, which fails or stops before and after any commit, for the crash tests.

## 5. Public API

The API keeps I/O asynchronous and public types free of lifetimes for host bindings. See [lib.rs](../crates/pubky-dispatch-signer/src/lib.rs) for exact signatures across its method groups:

- **Setup, restore, and observation:** `create`, `open`, `restore_new`, `restore`, `restore_over_unusable`, `restore_own`, `take_over_signing`, `survey_key_recovery` / `survey_key_recovery_new` / `survey_key_recovery_new_at`, `pending_key_recovery`, `cancel_key_recovery`, `resume`, `run_due`, `status`, `alerts`, `alert_occurrences`, `clear_alert`, `apps`, `open_attempts`.
- **Apps:** `review` / `AppReview::decline`, `approve`, `approved`, `holds_claim`, `claim_delivered`, sign-in link approval (`review_link`, `approve_link`, `resume_approvals`), `renew`, `complete_renewals`, `renew_expiring`, `revoke`, `complete_removals`, `purge_removed`, `serve_full_bundles`.
- **Settings and provider lifecycle:** `set_record_max_age`, `set_connect_requests`, `declare_provider_loss`, `declare_provider_loss_confirming_records`, `survey_provider_loss_with_key`, `declare_provider_loss_with_key`, `end_staged_admission`, `close_account`, `abort_erasure` (cooperative moves `move_to`/`abort_move`/`erase_previous` and in-place service key rotation are not implemented in this signer).
- **Hand-over:** `new_handover_key`, `hand_over_to`, `abort_hand_over`, `take_back`, and receiving-side `receive_hand_over` (run by the target app with `&ReceivingApp`, `HandoverKeyVault`, and `SecretVault`) and `resume_take_over` (taking the identity public key, `HandoverKeyVault`, and `SecretVault`, not `&ReceivingApp`).

- **`UserConfirmed`** is a token the host constructs only after showing the consequence to the user. For backup restore or key recovery, `UserAction` (and `KeyRecoveryConfirmed`) may stand in where spec 12.8 allows. Summary of required disclosures:

  | Call | The host shows first |
  |---|---|
  | `revoke(app_id, distrust_from, _)` | the app, permanent cutoff, open/`unknown` attempt count from `open_attempts` (or "unknown" if unreachable), and any earlier `distrust_from` |
  | `close_account(_)` | apps see a provider loss, `identity.json` lookups fail closed, Homeserver `identity.json` and known app records are deleted (the private signer backup remains), and the user revokes each app's grant (spec 12.7) |
  | `hand_over_to(request, _)` | the target app, irreversibility once opened, and that this install stops signing and deletes its key (spec 12.8) |
  | `abort_hand_over(_)` | calling off the hand-over; this install signs again once the abort wins |
  | `take_back(_)` | treating the new signer as lost and signing over its first version; a live new signer stops while keeping its key (wire 3.12) |
  | `restore(_)`, `restore_new(_, _, _)` | this install signs from now on and any other signing install stops (spec 12.8) |
  | `restore_own(_, _, signer_id, _)`, `take_over_signing(_, _, _)` | nothing beforehand (`UserAction::started` stands for the user's restore/sign-in/take-over); afterwards show `RestoredSigner::cut_off` and, on `records_replaced`, potential local losses (spec 12.8) |
  | `declare_provider_loss(origin, _)` | the new service `origin` and that apps rebuild their state there (spec 12.6) |
  | `declare_provider_loss_confirming_records(origin, _)` | as above, plus that no other install signs despite missing/unverifiable Homeserver `identity.json` |

  `approve` takes `AppReview` instead and re-checks before signing (`ApprovalChanged` on mismatch). `abort_erasure` and `end_staged_admission` take no confirmation token.
- **`RecordsDiscarded`** confirms `Signer::restore_over_unusable` for hosts that prompt before replacing unusable local records after disclosing what may be lost (claims, undelivered changes, pending effects, and local history; `restore_own` and `take_over_signing` repair automatically when permitted; replacement raises `Alert::RecordsReplaced`, while in-place repair does not). The call diagnoses the store itself, preserves intact local restrictions, and refuses usable (`AlreadySetUp`), absent (`NotSetUp`), or host-corrupt stores.
- **`SignerEnv`** bundles the store, clock, transport, `Homeserver`, and `Protocols`.
- **Approval:** `approve` commits the certificate, identity version, key-bundle approval, and companion claim together, releasing the claim only after the Dispatch accepts that version. `ApprovedRequest::caps` excludes paths declined via `AppReview::decline` (spec 3.4); hosts must grant with `approve_auth_with_capabilities`, never `approve_auth` or `AppReview::asked_caps`.
- **`receive_hand_over`:**
  - Keeps nothing on failure of wire 3.12 checks 1-2 or an early stale refusal before saving (writes no `spent` row); check 3 runs after saving the take-over flow (and also refuses an absent or rolled-back Dispatch copy), invoking teardown below.
  - Commits a take-over flow storing only the sealed hand-over (one-time key stays in `HandoverKeyVault`, never in store records); `IdentityKeyring`'s received form opens the secret in memory only for the first delivery.
  - Loses only to a verified `409` at or above its version naming another install; a `409` carrying its own delivery or later own version is a win. Teardown after a saved take-over (check 3 failure or verified losing delivery) ends in three steps: commit `managed_by` beside `taking_over`/flow (persisting `signed_through` in `spent` when the first delivery was signed), delete the one-time key, then delete the records (`resume_take_over` finishes partial deletions and returns `StaleHandOver` when check 3 failed before signing, or `TakeOverCancelled` after a verified losing delivery). Any undecided failure (transport/server error, rate limit, an older or unverifiable `409`) or selected permanent `400`/`403`/`409 conflict` delivery refusal retains the sealed hand-over, flow, and one-time key for exact retry; permanent delivery refusal raises `TakeOverRefused` for those selected statuses, leaving the old signer's abort as the way out.
  - On a win, stores the identity secret in the vault, reads it back to verify, deletes only the sealed hand-over's one-time key, then drops the flow (vault failure leaves `KeyNotInstalled`). Only the received form and `resume_take_over` drop the flow; a vault-opened signer refuses with `Refusal::TakingOver`.
  - A lost one-time key before winning can be superseded by `receive_hand_over` (requiring a version strictly above `signed_through` and no lower generation, else `StaleHandOver`), `restore_own`, or `take_over_signing`. The `spent` row (written only in `state::save` right before record deletion, and read by `state::fresh`, where an unreadable `spent` row falls back to zero; `SignerState::next_version` uses `signed_through` without reading `spent`) tracks the prior signed version ceiling across key-based restores and recoveries without tracking generation, provided `spent` remains readable.

### 5.1 Alerts

`Signer::alerts()` returns a borrowed slice. The [`Alert` enum](../crates/pubky-dispatch-signer/src/alert.rs) defines the variants and their fields. The [signer host guide](signer-host-guide.md) describes what to show the user and which actions to offer for each flow.

### 5.2 Errors

`SignerError` has typed variants, not strings (see [error.rs](../crates/pubky-dispatch-signer/src/error.rs)):
- `Key(KeyError)`, `HandoverKey(KeyError)`, `Protocol(ProtocolError)`, `Dispatch(ClientError)`, `Homeserver(TransportError)`, `Store(StoreError)`;
- `Records(RecordsFault)` and `StoredData(..)`, for unreadable, incompatible or corrupt local signer state;
- `NotNamed { install }`: this install isn't the signer;
- `HandedOver { install }`: a hand-over took effect and this install deleted its key and records;
- `Refused(Refusal)`, when a rule said no;
- `Alarm(Alert)`, for a rollback or an equivocation;
- `InvalidData(..)`, for network or caller data that doesn't verify or parse.

`Refusal` covers rule refusals across approval, renewal, revocation, hand-over, restore, recovery, erasure and setup, including `ApprovalChanged`, `AppRequest` (revoked App ID, key mismatch, app limit, grant path checks), `NotDeclinable`, `UnknownScopes`, `ScopeTaken`, `FlowInProgress`, `HandingOver`, `TakingOver`, `Recovering`, `RecordsBehind`, `IdentityTooLarge`, `WrittenByLaterVersion` and `KeyRecovery` (see the [signer host guide](signer-host-guide.md) for the full handling rules).

There are no panics on network input, and all arithmetic is checked.

## 6. Flows, mapped to calls

| Area | Main calls | Notes |
|---|---|---|
| 1 Enrollment | `create`, `declare_provider_loss` | the enrollment is kept signed and resent unchanged; a first setup whose service gives no usable answer reads the Homeserver, and is held where that shows the identity set up elsewhere; `create` at another origin replaces one not finished; `revoked_apps` comes from the tombstones; the high-water mark after every accepted delivery; `signer` set to this install |
| 2 App approval | `review`, `approve` | permissions from the `Protocols`; the approval is built from the delivered document; the full bundle in parts; the companion claim delivered before the grant; the approval kept by request hash until the claim is delivered, so a crash resends it; the user may decline any path beside the app's record and backup folder, those a protocol added as its rule allows, and the claim's capabilities leave them out, a renewing request's too (spec 3.4) |
| 3 Renewals and reductions | `renew`, `run_due` | `cert.put` with the first bundle part; reductions close from delivery proof `server_time` (or verified `GET /apps` after a proof-less exact retry, section 11); removed keyed scopes rotate the epoch (storing e+1 bundles before delivery, completing any abandoned rotation epoch first). Permanent refusals at a batch (`4xx` except `408`/`429`) or delivery (`400`, `413`, or mark-matching/unverifiable `409 stale_identity`), alarm-aborted flows, or blocked epoch completions raise `RenewalRefused` in the flow-ending commit (`by_user`, one per app, not for revoking apps; the user's alert wins over an automatic refusal, and a second refused user request merges into the first with the newest request counting where two contradict; `asked_renewals` stores the merged request and `user_renewals` tracks active user flows). A user's refusal is judged from the listed certificate whoever renewed it: a reduction stays while the listed certificate still holds a scope asked to be removed (by scope hierarchy), a permission the reduction would have removed, or expires later than asked; a non-reduction clears once the listed certificate holds what was asked or a later user renewal is delivered; an automatic refusal clears on any renewal, and all clear on removal |
| 4 Revocations and departures | `revoke`, `open_attempts`, `run_due` | shows `open_attempts` without blocking revocation; stops if a readable backup or Dispatch copy shows take-over or records behind, otherwise proceeds from local records to revoke at Dispatch first. The removing version waits for a verified Dispatch read, then sends bundles, delivers, publishes, and cleans up records/grants (`RevokedWithOpenAttempts` updated on reads; departures completed from `GET /apps`; tombstones permanent) |
| 5 Service keys | none of its own | in-place service key rotation isn't implemented in this signer yet; recovery observes service key changes (`Alert::ServiceKeyTaken`, `Alert::ServiceKeyNotFollowed`) |
| 6 Provider moves | not built yet (`move_to`, `abort_move`) | rotations owed done first; import limit check; freeze persisted before send; direct transfer under export transfer with relay fallback; abort unfreezes N then O with N's discard answer |
| 7 Provider loss | `declare_provider_loss`, `declare_provider_loss_confirming_records`, `end_staged_admission` | `Flow::Recover` via `gate::recovery_key` (allowed under alarms, at erased accounts, and superseding in-flight delivery/renewal/erasure; refused when behind, not named, or in hand-over/take-over). Checks backup and Homeserver `identity.json` (`declare_provider_loss_confirming_records` skips only the missing/unverifiable Homeserver copy refusal and never bypasses backup or valid Homeserver checks). Builds on the newest version signed here (including in-flight), measures loss enrollment (unlisted tombstones) and `prev: null` recovery version (next generation, `recovery_from`, base `data_epoch`, owed reductions closed at signing time + clock tolerance, lost `service_keys` omitted) before enrolling, tracks prior enrolled origins (`recovery_services`), renews an expired observation once after re-checking `identity.json` (`renew_expired_recovery`), and keeps the old serving key pinned for in-place declarations (`recovery_serving`) until the new key signs delivery `200` (with one `GET /apps` fallback under the new key on non-`200` answers). Key-only loss writes its backup after delivery (`SignerState::key_loss`) and clears prior alarms; pending revocations (including ones requested mid-recovery) go to the new service before publication and are then removed; if no listed app holds `lists.manage` (a missing certificate can imply list-management authority), `POST /recovery/admission` follows publication (`AdmissionNotEnded` on failure). A mid-recovery backup restores as `Flow::Recover` (`owes_own_version` after delivery). See spec 12.6 and wire 7.4.14 |
| 8 Erasure | `close_account`, `abort_erasure` (`erase_previous` comes with moves) | deletes `identity.json` and known app records from Homeserver first (raising `GrantRevocationOwed`), then sends `POST /erase` bound to creation time and mark hash, marking each request as possibly landed before sending. Re-checks signing authority before every deletion and request; `200`, a post-send signed `404`, or 24h of post-send unsigned `404`s (`ErasedUnconfirmed`) completes erasure (a first `404` with no request in doubt is an error that stays in `Erasing`). A pre-send abort republishes `identity.json` and withdraws listed-app reminders immediately; a signed `409` whose erasure mark is still held with matching creation (`Refusal::ErasureRefused`) withdraws listed-app reminders and leaves `identity.json` republication to the next `resume` or `run_due` (a creation mismatch, `NotNamed` / another install's newer copy, `RecordsBehind`, a rollback alarm, or a notice-bearing retry does not republish `identity.json` and may keep erasure pending or trigger another request). Revocations are refused during erasure. See section 11 and spec 12.7 |
| 9 Hand-over | `hand_over_to`, `abort_hand_over`, `receive_hand_over` | up to 128 envelopes through `PUT`/`GET /handover`; abort at version + 2; checks 1-3 on receiving side then version + 1 delivery; terminal refusal (`StaleHandOver` or `TakeOverCancelled`) destroys the received secret, while selected permanent delivery refusals retain it and raise `TakeOverRefused` |
| 10 Backup and the one-signer rule | section 4.4, `restore`, `restore_own`, `take_over_signing`, `receive_hand_over`, `resume_take_over`, `status` | written before delivery in ordinary flows (some flows, such as key-only loss, write their backup after delivery) and after bundle parts; another install's copy stops signing; restore/hand-over derives epoch floor from `bundle_parts`, `keys_through`, and `bundle_ranges`, rebuilds pending revocations (taking the earlier distrust time), and omits local-only stop/refusal alerts (`RenewalsStopped`, `LapsingWithOpenAttempts`, `RenewalRefused`) and already-delivered `RevokedWithOpenAttempts` |
| 11 Key interface | section 2 | |
| 12 Telling the user | `alerts`, `status` | section 5.1 |

## 7. Tests

- **Unit tests per module,** each rule with a positive and a failure-path test:
  - the refusals of wire 3.9;
  - the high-water mark and equivocation;
  - computing missing ranges;
  - detecting reductions and keyed-scope removals, through a test protocol;
  - the `service_keys` rules;
  - the `Protocols` set's ownership and permission union;
  - sealing a hand-over and every rejection of it;
  - the backup checks: another install, a stale backup, a Dispatch at `prev`.
- **Dispatch vectors,** the signer's cases reproduced byte for byte from `spec/vectors/`:
  - `envelopes.json`: `signer_handover` and `signer_handover_rejections`, `signer_backup`, `reduction_key_bundle`;
  - `keys.json`: the backup keys;
  - `documents.json`: the `identity.json` documents with `signer`, the renewal in progress and closed, the hand-over abort at version 5, the document after the move, the export transfer, the approval and `discarded`;
  - `signatures.json`: the identity-key labels;
  - `http.json`: the signer's rows, the hand-over store and fetch, and the take-over delivery that loses to the abort.

  The fixed randomness sits behind a test-only feature.
- **Crash tests:** a fault-injecting store and client stop at every step of every flow. On reopen the flow finishes and nothing is signed twice.
- **Flow tests.** The signer tests exercise approval, renewal, revocation, recovery, hand-over and restore against the scripted Dispatch. The [harness](../crates/pubky-dispatch-harness/README.md) compares selected signer flows against the service.

## 8. Implementation

The [signer modules](../crates/pubky-dispatch-signer/src/signer) contain the lifecycle flows. Their [integration tests](../crates/pubky-dispatch-signer/tests) cover refusals, retries and recovery.

## 9. Settled in the spec

The Dispatch spec answers four questions a signer has to settle:
- **The companion claim:** it is on the list of what the identity key signs (spec 13.2, wire 2.1, 2.3 and 3.10).
- **The hand-over transport:** it goes through the Dispatch (`PUT` and `GET /handover`, wire 7.4.17).
- **Restoring the signer:** from the sealed backup on the Homeserver (wire 3.13).
- **Two devices:** `signer` in `identity.json` names the one install that signs, and the others offer to take over (spec 4.3, 12.8).

## 10. Decisions

1. **Key bundles follow the neutral rule.** Spec 3.5 leaves the choice of keyed scopes to each protocol. The signer implements the neutral rule through `Protocols::has_keys` (derived from `Protocol::scopes() -> Vec<ScopeDef>`), which gives the same bytes for the vectors.
2. **A scope no registered protocol owns.** `receive_hand_over` and `restore` succeed on certificates with unowned scopes and surface them in `AppSummary::unowned_scopes` so the host can tell the user which protocol support is missing. In all operations on existing records, the signer blocks only the steps that need that app's keys: a rotation skips the app with `RotationSkipped`, the renewal past half its lifetime skips it with `RenewalSkipped`, and a renewal may remove the scope, which rotates, but may not keep it.
3. **Finding a waiting hand-over.** No feed item announces one (wire 7.4.17), so the user drives it. The old signer tells the user to open the new app, and the new app calls `GET /handover` at start and when the user asks; a `404` costs little.
4. **Revoking Pubky grants.** Revocations and leaves revoke the app's grants, each naming the app's record path (spec 3.4, 12.2 step 1). The signer keeps no grant ID and revokes none itself: it records each revocation as owed and raises `GrantRevocationOwed`, and the host revokes every grant whose capabilities name that path, with the Pubky SDK's grant manager (`GrantManager::list` and `GrantManager::revoke`, which need a root-capability session), or the user does in the Homeserver's own settings. The rest of the flow doesn't wait for it.
5. **The `StateStore`:** defined in `pubky-dispatch-client` (`crates/pubky-dispatch-client/src/store/mod.rs`) and shared by both `pubky-dispatch-client` and `pubky-dispatch-signer` (section 4.6).

## 11. Known limits

- **A lagging Dispatch with an unreadable or missing backup.** When the backup on the Homeserver doesn't open, or is missing where this signer wrote one, the signer writes its own only if the Dispatch's copy (`GET /apps` `identity`) is still its high-water version (wire 3.13). A Dispatch whose `GET /apps` lags its own writes can show that version after another install's delivery has won. The signer then writes its backup over the winner's. The Dispatch's compare-and-swap still refuses the losing delivery. Whether the winner can replace that backup on its next write depends on its current mark (wire 3.13).
- **An unreadable backup before the first version.** A new install that finds a backup it can't open, before any Dispatch accepted a version from it, has no copy to judge the Dispatch by. It writes and delivers nothing, raises `UnreadableBackupBeforeEnrollment` and refuses with `UnreadableBackup`. The user restores from that backup on the install that wrote it, or, sure that no other install signs for the identity, removes the file from the Homeserver; `resume` then goes on. It is the same before the install signs a first creation, before a new one takes the place of one the service can't apply any more, and before the install goes on with an account another one left unfinished. There an `identity.json` that doesn't verify is refused too, with `HomeserverCopyUnreadable`: it signs nothing over either file.
- **Records a later version wrote.** A backup or a hand-over with something this version doesn't read, and an `identity.json` with a member it doesn't read, refuse with `Refusal::WrittenByLaterVersion` wherever they would be built on or written over: `IdentityKeyring::open_backup` returns it as an error, never as a backup that doesn't open, and every next version starts from `IdentityDoc::next_base` (wire 3.3, 3.12, 3.13). The device's own records of another version answer `RecordsFault::InvalidHeader` from every call, and no restore, take-over, recovery or provider loss with the key replaces them; a header that doesn't decode is damage like any other. Only an updated app goes on, or the same call on another, empty store where the Homeserver's files read (spec 12.8).
- **Records behind this install's own newer version.** Before signing, publishing, or writing a backup, the signer checks the Dispatch (`GET /apps`), the backup, and Homeserver `identity.json` against its mark. A verified newer copy from another install stops this install (`NotNamed`); a newer copy from this install itself (or a newer own backup) means local records are behind (e.g., an old device backup), so the signer refuses with `RecordsBehind`, raises `RecordsBehind`, holds claims, and never overwrites the newer backup. Any pending revocation (`Alert::RevocationPending`, `at_dispatch: false`) reaches the Dispatch only after an in-place restore (`Signer::restore` or `Signer::restore_own`; if the backup is unusable, survey with `Signer::survey_key_recovery` -- which writes nothing -- then confirm and run key recovery, which carries pending revocations forward). Another body at the mark's version on the Homeserver raises an equivocation alarm; clearing it redelivers and publishes once the Dispatch confirms the newest version (unless not named, erased, or behind).
- **The window between the read and the write.** `Homeserver::put` is unconditional (no `If-Match`), so another install can write `identity.json` or the backup between read and write. Dispatch compare-and-swap still decides the accepted version, and the winner re-checks the backup against its current mark before replacing it (wire 3.13).
- **An accepted reduction with no original delivery proof.** After one exact retry, a verified `GET /apps` confirming the exact accepted document and generation supplies the last committed time; the signer adds clock tolerance and saves the closing document (`ReductionNotClosed` remains open until reachable and alarm-free, wire 3.8).
- **A full-bundle request after a given-up renewal of the same app.** If an abandoned renewal stored a newer certificate with `cert.put`, sending the older listed certificate gets `409 conflict` (wire 6.2), raising `FullBundleRefused` for that app alone until a newer renewal clears it.
- **Removals the Dispatch reports.** Unrequested revocations/departures reported by the Dispatch are adopted fail-safe (`RemovedAtDispatch`) with `min(revoked_at, departed_at)` bounded between this signer's first delivered listing time and the reporting answer's service time (`RemovalTimeBounded`). Provider loss removes such apps immediately after publication; otherwise `run_due` does.
- **What a restore rebuilds.** Because the wire 3.12 backup format omits local cleanup queues, `run_due` checks 32 removed apps at a time for leftover Homeserver records and re-raises `GrantRevocationOwed`. The epoch floor merges backup `bundle_parts` with `GET /apps` `keys_through`/`bundle_ranges` (capped at `data_epoch + 1`, `EpochFloorBounded`); tombstones merge Dispatch removals and local revocations; restored apps have no listing floor for removal times.
- **A restore against an old backup with a Dispatch rolled back to match it.** On a new install, `restore_new` has no local mark, so a backup and Dispatch rolled back together pass wire 3.13. In place, the local mark catches it (`StaleBackup`), and restore never clears an alarm.
- **What a hand-over's deletion rests on.** The old signer deletes its key only after seeing both a Dispatch copy naming the new install and that install's verified Homeserver backup (written only after key install + read-back, wire 3.12), preventing either service alone or together from tricking both installs into deleting the key.
- **A new signer lost before its backup.** The old signer keeps the key and stops (`SuccessorUnproven`); `Signer::take_back` lets the user recover (the recovering old signer raises `TakenBack`, while a still-alive new signer encounters `NotNamed`, stops signing, and retains its key; if the new signer's backup already exists, the old signer deletes its key unless a take-back was already signed, in which case it stops with `NotNamed` and retains its key, wire 3.12).
- **A losing abort or take-back can share a version with the new signer's next one.** Between the old signer's read and compare-and-swap, the new signer may use the same version number; the Dispatch takes one and refuses the other (as for racing installs below).
- **A Dispatch that answers both the take-over and the abort.** Neither install writes its backup before winning at the Dispatch, and wire 3.13's losing-delivery exception does not apply to hand-over take-overs or aborts: seeing the other install's backup on the handed-over `prev` before writing, at read-back confirmation, or before signing later raises `Alert::Equivocation` (`Source::Backup`), leaves the backup untouched, keeps the key, and stops signing (`Refusal::HandOverBackupUnconfirmed` until confirmed). Only colluding Homeserver and Dispatch can hide the split.
- **Records left behind once the key is gone.** If key deletion succeeds and record deletion fails, `Signer::open` cannot run (no key); the marked records hold no secrets and are replaced on the next setup.
- **A Dispatch that kept the hand-over.** The ciphertext is sealed to the new signer's deleted one-time key, never backed up, so leaked app/bundle backups cannot open it (a pre-deletion copy of that key still would).
- **Another install's backup after the accepted mark advances.** The named install may overwrite another install's backup below its mark, or at/above its mark only when its `prev` matches the mark's known predecessor (wire 3.13), re-checking `GET /apps` right before writing. Once the mark advances, an older shared predecessor no longer qualifies, and the install stops with `ManagedBy`. Key recovery (`survey_key_recovery` -- a survey alone writes nothing -- followed by `restore`) or key-only provider loss recovers when the backup is unusable (spec 12.8).
- **Two documents at one version from racing installs.** Racing installs can sign a losing document at a version number the winner also uses; only the own Dispatch (and optionally the loser's private backup) sees it, never published to counterparties.
- **After an erasure.** The private backup stays on `/priv` (a new install restoring from it hits `404`); re-enrolling uses `declare_provider_loss` (wire 7.4.16). Aborting republishes `identity.json` and withdraws listed-app grant reminders immediately, while a signed `409` received while the erasure mark is still held with matching creation (`Refusal::ErasureRefused`) withdraws listed-app reminders and leaves `identity.json` republication to the next `resume` or `run_due` (keeping removed apps' reminders; deleted app records stay deleted until apps rewrite them; a creation mismatch, `NotNamed` / another install's newer copy, `RecordsBehind`, a rollback alarm, or a notice-bearing conflict does not republish `identity.json` and may keep erasure pending or trigger another request). Each `POST /erase` is marked possibly-landed beforehand; only a signed definitive refusal clears that mark. A `404` with no request in doubt is an error that stays in `Erasing`; while in doubt, abort is refused and an unsigned `404` (on retry or `GET /apps`) concludes erasure only after holding for 24 hours without any signed answer (`ErasedUnconfirmed`; residual risk if an intermediary blocks the request and forges `404` for 24 hours; an unreachable Dispatch can be exited via `declare_provider_loss`). Revocations are refused during erasure. An install without an active erasure flow (e.g., a clone) sees signed `404` (`ServiceHoldsNoAccount`) rather than marking erased.
- **An erasure resumed after another install took over.** Every Homeserver deletion and Dispatch request re-checks signing authority (all copies before the first deletion and each request; Dispatch + Homeserver before later deletions; plus the signing gate):
  - **Another install signing:** ends erasure without erasing, withdraws listed-app reminders, and publishes nothing (the other install republishes `identity.json`).
  - **An alarm:** preserves the erasure flow and request-in-doubt mark until cleared.
  - **Records behind:** pauses deletions/requests while keeping read-only `GET /apps` checks (another install's version ends erasure; after a request in doubt, 24h of unsigned `404`s still concludes erasure; restores on another install take over and end it).
  - **Unreadable copy:** waits without taking a step.
  - **Post-send unsigned `404` on `GET /apps`:** still checks backup and Homeserver for another install before concluding after 24 hours (a conclusion, not gated by alarms).
  Homeserver deletions remain unconditional, while the Dispatch checks creation time and `identity_hash` under lock (wire 7.4.16).
- **`renewed` grows with every renewal.** Closed `renewed` entries stay until purged or dropped for size (~171 B in `PUT /identity`, ~228 B in a move's `POST /enroll`, both capped at 256 KiB, reaching the enrollment cap in ~1.9 years at 255 apps or ~17.5 at 32). Sizing rules (wire 3.3, 3.7; spec 12.5, 12.6, 19 Q26; account-binding 2.1):
  - Every version is conservatively priced (43-char `prev`, `2^53 - 1` counters, open renewals closed, enrollment counting every listed app as revoked + max-length origin + compact intent). `IdentityNearLimit` fires strictly past 75% of either cap (and on history-dropping removals; take-over delivery raises it only when exceeding 75% of the cap).
  - Non-removal, non-loss versions keep 16 bytes of delivery headroom so removals always fit; growing versions (approvals, renewal openings, settings, moves) also keep 16 bytes of move-enrollment headroom (else `Refusal::IdentityTooLarge` with `SizedBody::Delivery`/`Enrollment`). Non-growing versions (closings, epoch completions, restores, key recovery, `purge_removed`, hand-over offer check) check delivery headroom only.
  - Provider-loss recovery checks only its own loss enrollment and `prev: null` delivery caps (raising `IdentityNearLimit` if removal room is exhausted).
  - Removals drop closed entries of `removed` apps (earliest `until`, ties by App ID then cert hash) to fit both caps, falling back to fitting delivery only rather than discarding history that cannot fit enrollment, and raising `IdentityNearLimit`.
  - Receiving hand-over never refuses on size (measures after winning and raises `IdentityNearLimit` only when exceeding 75% of the cap); abort and take-back are not measured. Automatic renewals over cap are skipped; `413 too_large` on delivery is permanent. Whether listed apps' `renewed` entries can be purged remains open (spec 19 Q26).
