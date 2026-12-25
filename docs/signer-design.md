# `pubky-dispatch-signer`: design note

This note records the design of signer identity management. It refers to [Dispatch spec](../spec/spec.md) sections 2, 3, 4.3 and 12 and decision 24, and [Dispatch wire format](../spec/wire-format.md) sections 2, 3 and 7. For current host procedures, use the [signer host guide](signer-host-guide.md).

## 1. What the crate is

`pubky-dispatch-signer` manages one Pubky identity on the Dispatch. It holds the identity key through the host, approves apps, signs and versions `identity.json`, derives and seals key bundles, enrolls at a Dispatch, and runs the lifecycle flows of spec 12, among them the hand-over to another signer and the backup of its own records. Any app can be its identity's signer through it (decision 24); the first host is a wallet app acting as signer.

**It knows no protocol.** A protocol on the Dispatch (spec 1) tells it which scopes exist, which Dispatch permissions each needs and which have Shared Data Keys. The signer applies the Dispatch's generic rules on top of that (section 3).

**Dependencies:**
- `pubky-dispatch-core`: documents, signatures, derivations, envelopes, the scope rule and chain verification. It is pure, and time is passed in.
- `pubky-dispatch-client`: the Dispatch client (request signing, response and proof verification, batches), the `StateStore` trait and the clock.
- **The identity's Homeserver,** through a `Homeserver` trait (`get` and `put` of the identity's own files) that the host implements on its Pubky session for the identity, as the client reads Homeserver files through `HomeserverReader`. The signer writes `identity.json` there, public, and the backup, under `/priv`, which the Homeserver serves only to the identity's sessions whose capabilities cover it; no app's grant covers either (spec 3.4). The host's session needs read and write capabilities on `/pub/pubky-dispatch/v1/`, for `identity.json` and the app records the signer deletes, and on `/priv/pubky-dispatch/v1/signer-backup.json`, for the backup.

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
    pub(crate) fn open_backup(&self, backup: &SignerBackup) -> Result<Option<SignerRecords>, KeyError>;
    pub(crate) fn destroy(&self) -> Result<(), KeyError>;
}

impl SigningKey {                                   // made only by the signing gate
    pub(crate) fn signer(&self) -> Arc<dyn Signs + Send + Sync>;   // a signing client's credentials
    pub(crate) fn seal_backup(&self, doc, account_created, revoked, issued, limits, parts, prev) -> Result<SignerBackup, Error>;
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
- **Unknown scopes:** a scope no registered protocol owns is refused in a request (wire 3.9 step 1). A received hand-over or a restored backup whose certificates hold one is refused, naming those scopes so the host can tell the user which protocol support is missing. A certificate already in the records that holds one blocks only the steps that need that app's keys, instead of guessing (decision 2): a rotation gives that app no part and raises `RotationSkipped`, naming the app and the scopes, and its next bundle catches it up; the renewal past half its lifetime skips it, raising `RenewalSkipped`; a renewal may remove such a scope, which counts as keyed and so rotates, but may not keep it.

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
| the last backup: its signed bytes, the version it holds and its `prev` | sign once; rewriting after key bundle parts | wire 3.13 |
| `managed_by`: another install's ID, when a newer document names it | refuse every signing call, offer take-over. Beside `taking_over`: the take-over ended without winning, and only its deletion is left (`receive_hand_over`, section 5) | 4.3, wire 3.12 |
| settings: certificate lifetime, `record_max_age`, policy | | 3.2, 4.3 |
| the flow in progress (below) and its signed artifacts | crash recovery | |
| the previous service and its pointer window | offering erasure | 12.5, 12.7 |
| pending alerts | the user is told even after a restart | |
| approvals from sign-in links, each until its hour is over: the step it reached, with the link and the consent or the sealed claim that step needs | finishing or ending an interrupted approval, and never repeating a grant | wire 3.10.1 |

The list of apps isn't stored separately: it comes from the newest document and the referenced certificates.

### 4.2 Persistence

The signer uses the client's `StateStore` (atomic batches, durable writes) under its own namespace, `signer/<identity>`, so a host that is both an app and the signer has one store. The records and the flow in progress are two values there, always committed together; the identity key is never among them. Every network effect follows one rule:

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
3. **Read the backup** on the Homeserver. If it names another install at or past the high-water mark, set `managed_by` and stop (wire 3.13 "Another install's backup"), unless it builds on what the mark built on and isn't the mark itself: that is a losing delivery's, and this install writes over it.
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
8. Check a pending hand-over. While one is in progress, nothing else here runs: its `PUT /handover` is sent again until answered, and the Dispatch's copy is read. A newer copy naming another install, not its abort or take-back, finishes it once the signer backup on the Homeserver holds a newer version naming that install (wire 3.12): commit the deletion, destroy the key, then the records. Without that proof, the install signs nothing, keeps the key, and looks again next run. Its own abort or take-back at the Dispatch means that delivery won. Once the install has signed a take-back, nothing here deletes the key: the proof, or a newer copy naming another install that isn't the copy the take-back builds on, ends the take-back as lost, and the install stops as one that isn't named, keeping its key and records (wire 3.12).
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
- **Namespaces:** the crates name them, for example `signer` and `client/<app_id>`. Each crate writes only its own.

**Guarantees the host gives:**
1. **Atomic:** a `commit` applies all of its writes or none, also across a crash or power loss. `Err` means none were applied. A store that can't tell after an error returns `StoreError::Unknown`, and the crate reads its state again before going on.
2. **Durable:** `commit` returns `Ok` only once the writes are on stable storage (for SQLite, `synchronous=FULL`). After `Ok` they survive a process kill and a power loss.
3. **Ordered and consistent:** commits apply in the order they are made. A read sees every commit that returned before it and never part of a batch.
4. **Exclusive ownership:** `acquire` atomically binds a namespace to a fresh opaque `StoreOwner` and returns a non-expiring guard. `commit_if` checks the active owner and applies the batch in the same atomic operation. It refuses foreign namespaces and charges the condition's namespace bytes and 32-byte ID against the 32 MiB batch cap. Raw `commit` refuses the whole batch if any namespace is owned. These rules cover every handle, thread and process sharing the physical store; there is no timeout takeover or read-then-write fallback.
5. **Device-bound:** the store is excluded from device and cloud backups and is encrypted at rest under a key kept like the app's keys, as spec 3.1 asks of local state. The signer stores no secret key in it (the identity key stays in the `SecretVault`), but its records hold the signed hand-over and backup.
6. **Real deletion:** `Delete` and `DeletePrefix` remove the data from the store's files, not only from its index (for SQLite, `secure_delete`). A signer that hands over deletes its records "in every copy it keeps" (spec 12.8, 3.1).
7. **Sizes:** a value up to 16 MiB and a batch up to 32 MiB. The largest value is a hand-over or a backup kept as signed bytes: at most 128 envelopes, 11,185,390 bytes of JSON at the limits (wire 3.12, 3.13). A commit holds at most one such value with the flow step it belongs to, so a 32 MiB batch leaves room for two.

**What the crates add:** an in-memory store for tests, and a fault-injecting store behind a test-only feature, which fails or stops before and after any commit, for the crash tests.

## 5. Public API (sketch)

This original sketch kept I/O asynchronous and public structs free of lifetimes for host bindings. See the [signer crate](../crates/pubky-dispatch-signer/src/lib.rs) for the implemented API.

```rust
impl Signer {
    // Setup
    async fn create(env: SignerEnv, keyring: IdentityKeyring, dispatch: Origin) -> Result<Self>;    // wire 3.7, 7.4.1-2
    async fn open(env: SignerEnv, keyring: IdentityKeyring) -> Result<Self>;                     // load records, no network
    async fn restore_new(env: SignerEnv, keyring: IdentityKeyring, ok: UserConfirmed) -> Result<Self>; // a new install, from the backup, wire 3.13
    async fn restore(&mut self, ok: UserConfirmed) -> Result<IdentityDoc>;   // in place: records behind, or taking over from another install
    async fn restore_own(env: SignerEnv, keyring: IdentityKeyring, signer_id: [u8; 16], started: UserAction) -> Result<RestoredSigner>; // either, while the app's own install is named; the key alone past a refused backup
    async fn take_over_signing(env: SignerEnv, keyring: IdentityKeyring, started: UserAction) -> Result<RestoredSigner>; // as restore_own, whichever install is named

    async fn run_due(&mut self) -> Result<RunDue>;
    fn status(&self) -> SignerStatus;
    fn alerts(&self) -> &[Alert];
    fn apps(&self) -> Result<Vec<AppSummary>>;  // per app: standing, certificate, open renewal, protocols, distrust_from, untaken renewals, its alerts
    async fn open_attempts(&mut self, app_id: [u8; 16]) -> Result<u64>;  // before a revocation: its open and unknown attempts

    // Apps
    fn review(&self, request: SignedDoc, auth: AuthRequest) -> Result<AppReview>;           // wire 3.9 checks 1-6
    // AppReview::decline(&mut self, paths: &[&str]) -> Result<()>: the grant paths the user declines, checked at once
    async fn approve(&mut self, review: AppReview) -> Result<ApprovedRequest>;      // cert, version, approval and claim
    fn approved(&self, request: &[u8; 32]) -> Result<Option<ApprovedRequest>>;     // the claim, once its version is delivered
    async fn claim_delivered(&mut self, request: &[u8; 32]) -> Result<()>;          // the host sent the claim and the grant
    // the same from a sign-in link, saved and finished by the signer (wire 3.10.1)
    fn review_link(&self, link: &str) -> Result<AppReview>;
    async fn approve_link(&mut self, review: AppReview, host: &impl ApprovalHost) -> Result<ApprovalOutcome>;
    async fn resume_approvals(&mut self, host: &impl ApprovalHost) -> Result<ResumedApprovals>;   // then run_due
    async fn renew(&mut self, app: [u8; 16], change: CertChange) -> Result<IdentityDoc>;   // a reduction's closing follows at once
    async fn complete_renewals(&mut self) -> Result<Vec<[u8; 16]>>;                         // cooperative: until = record_at + 5 min
    async fn revoke(&mut self, app: [u8; 16], distrust_from: Option<u64>, ok: UserConfirmed) -> Result<IdentityDoc>;
    async fn complete_removals(&mut self) -> Result<bool>;                                   // revocations and departures the Dispatch shows
    async fn purge_removed(&mut self, app: [u8; 16]) -> Result<IdentityDoc>;
    async fn serve_full_bundles(&mut self) -> Result<Vec<[u8; 16]>>;                         // pending POST /keys

    // Settings
    async fn set_record_max_age(&mut self, seconds: Option<u64>) -> Result<()>;
    async fn set_connect_requests(&mut self, policy: ConnectRequests) -> Result<()>;

    // Provider (cooperative moves, `move_to` and `abort_move`, and `erase_previous`, which comes
    // with them, aren't built yet; in-place service key rotation isn't part of this signer)
    async fn declare_provider_loss(&mut self, origin: &str, ok: UserConfirmed) -> Result<IdentityDoc>;
    async fn end_staged_admission(&mut self) -> Result<()>;
    async fn close_account(&mut self, ok: UserConfirmed) -> Result<()>;    // spec 12.7 step 5, second case

    // Hand-over, sending side
    async fn hand_over_to(&mut self, request: &SignedDoc, ok: UserConfirmed) -> Result<()>; // seal, PUT /handover
    async fn abort_hand_over(&mut self, ok: UserConfirmed) -> Result<AbortOutcome>; // Aborted | SucceededBy { install }
}

/// The one-time key the receiving side names in its app request; the vault keeps the secret.
fn new_handover_key(vault: &dyn HandoverKeyVault) -> Result<[u8; 32], KeyError>;

/// Hand-over, receiving side: run by the target app with its own app keys.
async fn receive_hand_over(env: SignerEnv, app: &ReceivingApp,
    handover_vault: Arc<dyn HandoverKeyVault>, vault: Arc<dyn SecretVault>)
    -> Result<Signer>;   // GET /handover, checks 1-3, the version + 1 delivery
async fn resume_take_over(env: SignerEnv, identity: [u8; 32],
    handover_vault: Arc<dyn HandoverKeyVault>, vault: Arc<dyn SecretVault>)
    -> Result<Signer>;   // the secret opened again from the flow's hand-over
```

- **`UserConfirmed`** is a token the host makes only after it has shown the user the consequence: a revocation, a loss, an erasure, a hand-over or a take-over. For a restore from the signer backup, the user's own action (`UserAction`, a token of its own that no other call takes) can be the confirmation instead, also for the recovery with the key alone (`KeyRecoveryConfirmed`) that a restore with no usable backup goes on with (spec 12.8). The calls that take one, and what the host shows first:

  | Call | The host shows first |
  |---|---|
  | `revoke(app_id, distrust_from, _)` | the app, that it is cut off for good, the count `open_attempts(app_id)` gives of its open and `unknown` attempts, left for the identity's other apps or the user to resolve, and, after a compromise, the earlier time from which its messages are distrusted. When the count can't be read, as when the Dispatch can't be reached after a compromise, the host shows it as unknown and lets the user revoke all the same |
  | `close_account(_)` | that for the identity's apps the erasure is a provider loss, and that lookups of `identity.json` fail closed; then that `identity.json` and the app records leave the Homeserver and the user is asked to revoke each app's grant (spec 12.7 step 5) |
  | `hand_over_to(request, _)` | the app taking over, that nothing takes the key back once that app opened the hand-over, and that this install then stops signing and deletes its key (spec 12.8) |
  | `abort_hand_over(_)` | that the hand-over is called off, and this install signs again once the abort wins |
  | `take_back(_)` | that the new signer is taken to be lost, and this install signs again over its first version; a new signer still alive stops, keeping its key (wire 3.12) |
  | `restore(_)`, `restore_new(_, _, _)` | that this install signs from then on, and that another one that signs now stops. The user starts either; neither checks whose install is named, as `restore_own` does (spec 12.8) |
  | `restore_own(_, _, signer_id, _)`, `take_over_signing(_, _, _)` | nothing: `UserAction::started` stands for the user's restore of the app or sign-in, or for their start of the take-over, and the repair of this install's own unusable records needs no question. Afterwards the apps in `RestoredSigner::cut_off`, which must be approved again, and at `records_replaced` what may be lost (spec 12.8) |
  | `declare_provider_loss(origin, _)` | the service at `origin`, and that apps rebuild their state there (spec 12.6) |
  | `declare_provider_loss_confirming_records(origin, _)` | as above, and that no other install signs, since the Homeserver's `identity.json` is missing or doesn't verify |

  `approve` takes the `AppReview` instead, whose content the host shows: the App ID, the scopes, the protocols' terms and grant paths. `approve` reviews the request again and signs only when what it would sign matches what the review showed, with the user's declines; otherwise it answers `ApprovalChanged`. `abort_erasure` and `end_staged_admission` take no token: neither cuts anything off.
- **`RecordsDiscarded`** is the separate host confirmation for `Signer::restore_over_unusable(env, keyring, confirmed) -> Result<Signer>`, for a host that lets the user decide first. `restore_own` and `take_over_signing` make the same repair with no question, and only `restore_own`'s check of the named install, or the user's take-over, allows it. Each way the replacement raises `Alert::RecordsReplaced`; a repair in place, which keeps the records, doesn't. Before creating it with `shown_and_confirmed`, show the losses from unusable local records: claims, pending effects, undelivered changes and local history. The token attests to confirmation; it does not establish that the records are damaged. The call diagnoses them itself and preserves independently readable restrictions. `AlreadySetUp` means to open the usable pair; `NotSetUp` means to use `restore_new`. A missing or unreadable backup still refuses, and a host read error remains a host error.
- **`SignerEnv`** bundles the store, the clock, the Dispatch client factory, the Pubky handles and the `Protocols`.
- **Approval:** `approve` signs the certificate, the version that lists it, the approval with the app's full key bundle and its companion claim, commits them together, then delivers. The claim is released only once the Dispatch took that version. The host delivers it to the auth request's relay and then approves the Pubky grant for exactly `ApprovedRequest::caps`: the capabilities checked, less the grant paths the user declined at the review (`AppReview::decline`, spec 3.4). The review lists every path beside the app's record and backup folder with its access, and with its purpose where a protocol added it (`AskedPath`). Those can be fewer than the auth request names, so the host grants them with the Pubky SDK's `approve_auth_with_capabilities`, never `approve_auth`; `AppReview::asked_caps` is what the request asks for, to show, never to grant. The certificate, the version and the bundle are the same whatever is declined, so the Dispatch sees nothing of it, and nothing about the decline is kept past the claim.
- **`receive_hand_over`:**
  - After a refusal of checks 1 to 3, it keeps nothing it opened (wire 3.12). Check 3 also refuses a Dispatch that holds no copy, or an older one: it went back.
  - It commits a take-over flow holding the hand-over as received, sealed to its one-time key, never the opened secret. The one-time key is in the host's `HandoverKeyVault`, not in the records, so a copy of the store opens nothing. The secret is opened in memory from that flow only, at the start and by `resume_take_over`, as the keyring's received form, and the gate lets that form sign only the first delivery.
  - The delivery loses only to a `409` whose copy verifies, is at or above its version and names another install (wire 3.12): then the records and the flow go. A `409` carrying the delivery itself, or a later version of this install's own, is a win. Any other answer deletes nothing.
  - A take-over that check 3 refuses, or that loses, ends in three steps: a commit that sets `managed_by`, the install that signs, beside `taking_over` and the flow; the deletion of the one-time key; the deletion of the records. No other step writes that pair. A stop or a failure after the first step leaves it in the store, and `resume_take_over` finishes the deletion, with the one-time key or without, and answers `StaleHandOver` where no delivery was signed, else `TakeOverCancelled`. Until then every other call takes the pair as a take-over in progress: it shows `SignerStatus::TakingOver`, and signs and sends nothing.
  - On a win, it adds the secret to the vault, reads it back and checks it, deletes the one-time key, and only then drops the flow. A vault that fails keeps the flow with `KeyNotInstalled`.
  - Only the received form and `resume_take_over` drop the flow. A signer opened with the identity's vault, which holds the key once the take-over has won, refuses each step with `Refusal::TakingOver`: it doesn't know the one-time key's vault, and would leave that key behind.
  - `resume_take_over` deletes only the key the saved hand-over is sealed to, so a key of a request still waiting survives it.
  - A take-over that hasn't won may have lost its one-time key for good. `receive_hand_over` replaces it with a hand-over asked for with another key, and `restore_own` and `take_over_signing` replace it with the version they sign, in that version's own commit. They keep its signed version as spent, and leave it untouched where they end without signing. `receive_hand_over` refuses a hand-over whose first delivery wouldn't be above that version with `StaleHandOver`, before it changes anything. A replacement that has signed nothing yet keeps the number of that version in `signed_through`, so the next one is refused by it too. Only an old signer whose records went back seals such a hand-over, and its abort is the way on.

### 5.1 Alerts

`Signer::alerts()` returns a borrowed slice. The [`Alert` enum](../crates/pubky-dispatch-signer/src/alert.rs) defines the variants and their fields. The [signer host guide](signer-host-guide.md) describes what to show the user and which actions to offer for each flow.

### 5.2 Errors

`SignerError` has typed variants, not strings:
- `Dispatch(ClientError)`, `Homeserver(..)`, `Key(KeyError)`, `Store(StoreError)`;
- `NotNamed { install }`: this install isn't the signer;
- `Refused(Refusal)`, when a rule said no;
- `Alarm(Alert)`, for a rollback or an equivocation;
- `InvalidData`, for network data that doesn't verify.

`Refusal` covers a review whose terms changed before approval (`ApprovalChanged`), a revoked App ID, an App ID listed with other keys (one listed with the same keys is a renewal, wire 3.9 step 5), the app limit, a grant that isn't the app's own paths, a declined path the user may not decline, an unknown scope, a scope for one app at a time that another app holds (`ScopeTaken`), a flow in progress, a hand-over in progress, a move in progress, `service_keys` over 256, the import limit, and a version over the size a delivery may carry.

There are no panics on network input, and all arithmetic is checked.

## 6. Flows, mapped to calls

| Area | Main calls | Notes |
|---|---|---|
| 1 Enrollment | `create`, `declare_provider_loss` | the enrollment is kept signed and resent unchanged; `revoked_apps` comes from the tombstones; the high-water mark after every accepted delivery; `signer` set to this install |
| 2 App approval | `review`, `approve` | permissions from the `Protocols`; the approval is built from the delivered document; the full bundle in parts; the companion claim delivered before the grant; the approval kept by request hash until the claim is delivered, so a crash resends it; the user may decline any path beside the app's record and backup folder, those a protocol added as its rule allows, and the claim's capabilities leave them out, a renewing request's too (spec 3.4) |
| 3 Renewals and reductions | `renew`, `run_due` | `cert.put` with the first bundle part; a reduction closes from the delivery proof's `server_time`, or, after a proof-less exact retry, from a verified account read confirming the same document and generation; a removed keyed scope rotates the epoch, with the other apps' e+1 bundles stored before the delivery; an epoch a given-up rotation sent keys for is completed, in a version of its own, before the next rotation; a renewal the Dispatch refuses for good, at a batch (a `4xx` other than `408` and `429`) or at its delivery (`400`, `413`, or a `409 stale_identity` whose copy is the mark or doesn't verify), or whose flow an alarm ends, or which is never signed because the epoch completion before it was cut off, didn't happen: `RenewalRefused` is raised in the commit that ends the flow, whichever call met it (`renew`, `resume` or `run_due`), for the user's renewals and the automatic ones (`by_user`), a reduction's saying the access was not reduced, and none for an app being revoked; one per app, kept in its place, the user's winning over an automatic refusal and a second refused request of the user's adding to the first's, the newest counting where two contradict (`asked_renewals`, kept beside the alert); a user's is judged from the certificate listed for the app, whoever's renewal listed it: a reduction's stays while it still holds a scope asked to be removed, by the scope hierarchy, or a Dispatch permission the reduction would have removed, or expires later than asked, another's until it holds what was asked or a later renewal the user asks for is delivered (`user_renewals` keeps which renewals in progress are the user's); an automatic one's goes once the app is renewed, and every one once the app is removed |
| 4 Revocations and departures | `revoke`, `open_attempts`, `run_due` | the count of the app's open and `unknown` attempts shown first, never holding the revocation back; the Dispatch first: a backup or a Dispatch's copy that is read and shows a take-over or records behind stops it, while a backup that can't be read, is missing or doesn't open, and a Dispatch's copy that can't be read (an error the Dispatch signed included) or doesn't verify for the identity, add nothing, and it goes on with the records alone; the version that removes the app waits for a read of the Dispatch's copy that succeeds; then bundles, delivery, publish, and the record and grant cleanup; `RevokedWithOpenAttempts` kept up to date from the removal's reads; departures completed from `GET /apps`; tombstones kept for good |
| 5 Service keys | none of its own | in-place key rotation isn't part of this signer; `service_keys` from `proof_generations`; refused past 256, or for a reported generation whose key it lacks |
| 6 Provider moves | not built yet (`move_to`, `abort_move`) | rotations owed done first; import limit check; the freeze kept before it is sent; direct transfer under the export transfer, with a relay fallback; the abort sends the unfreeze to N, then to O with N's discard answer |
| 7 Provider loss | `declare_provider_loss`, `declare_provider_loss_confirming_records`, `end_staged_admission` | a flow (`Flow::Recover`), after the copies are read: the backup and the Homeserver's `identity.json` showing another install or a newer own version stop it, and so does a Homeserver copy that doesn't verify, or none the records don't explain (an erasure, or no version ever published, `ever_published`), unless the user confirms the records (`declare_provider_loss_confirming_records`). The version builds on the newest this install signed, one in flight included, kept as the recovery's base, with the generation it declares lost, until delivered. The enrollment at the service names the tombstones that version doesn't list, kept signed and resent; then the next generation with `recovery_from` the lost one, a higher version, the base's `data_epoch`, every lost generation's `service_keys` left out, no service key added, and each owed reduction closed at the time it is signed plus the clock tolerance, measured against the cap before the enrollment is sent; delivered with `prev` `null`, its backup written before and the version published after, as every version. Right after the delivery, before publication, the revocations the version still lists go to the new service; the version removing them follows. Then, when no listed app holds `lists.manage` (an app whose certificate this install doesn't hold may), `POST /recovery/admission`, last in the run, owed while `GET /apps` shows staged admission and `AdmissionNotEnded` shown after a failed try. Allowed while an alarm is held, at an erased account and during an erasure, which it ends, through its own gate (`gate::recovery_key`); refused while the records are behind, while another install signs, and during a hand-over or a take-over. A delivery, renewal or erasure in flight to the lost service is superseded. Declared again before the service takes the version, the recovery is replaced (`Recovering`, `RecoveryRefused`), or, at the service its version is in flight to, resumed; at a service an earlier declaration enrolled at, it first reads `GET /apps` there under the key that enrollment answered (`recovery_services`), and reads so again on a `409` the pinned key didn't sign. An enrollment refusal stops its bounded run while retaining the original continuation. One whose observation expired is signed again on a fresh observation of the same account state, once in a run, after the Homeserver's `identity.json` is judged again unless the declaration went ahead without it (`renew_expired_recovery`). An alarm that judging raises keeps the flow, as the recovery passes it. The user may explicitly authorize a distinct enrollment, accepting that the earlier one may have committed; a resume or missing receipt never makes that choice. Meanwhile every other step is refused (`Refusal::Recovering`); a revocation asked for then is kept, shown pending, and sent to the new service with the others the version lists, with nothing sent to the lost one. Asked for once the recovery's backup was written, it is only in this install's records until the recovery completes: a new install restored from that backup doesn't have it, while a restore in place, and a later declaration's backup, keep it. A copy of this recovery's own version the service holds under the pinned key is the recovery delivered. Declared in place, at the service that served the lost generation, the recovery keeps that generation's key pinned (`recovery_serving`, kept through declarations at other origins; else from the signed version it builds on, or, when that is a restored recovery's own version, the Homeserver's copy, as a restore takes it) until the delivery's `200`, which alone the new key signs, after a service key change: a refusal is read as one and ends the delivery (`RecoveryRefused`), and no answer under a third key, nor a `200` under the earlier key, is taken. An answer other than a `200` that the earlier key didn't sign leads to one `GET /apps` read under the version's key: one that key signs shows the lost generation served no more (that version taken, by this install or another, or an account the enrollment made), so the pin goes and the delivery is sent again under that key alone. A recovery no service took waits to be declared again, and `resume` does nothing else meanwhile. The lost service's alarms, `AccountNotHosted` and an unconfirmed Dispatch go once the new service takes the version; a Homeserver alarm stays, and the version waits for it to be cleared before it is published. A backup missing or unreadable then is written over with its alert only when the Homeserver's copy agrees, or was waived at the declaration. A backup written mid-recovery (its version a recovery's, built on none) restores as that recovery in progress; one in place, at the service that served the lost generation, names the new key while that service still answers under the key it served with, so a `GET /apps` the new key didn't sign is read again under the key the Homeserver's copy of the lost generation names at that origin, below the backup's version, and no other: its copy of the lost generation, or a signed `503 unavailable`, shows no copy; when a later run delivers it, the restored install signs the next version naming itself (`owes_own_version`), after the copies a restore checks: the Homeserver's, and the backup unless it holds that version itself. A restore keeps, for the same lost generation, the services earlier declarations enrolled at, in place, and adds the one the backup's version names; the backup is judged before any read under an earlier key. The admission's end waits for publication, an alarm's included |
| 8 Erasure | `close_account`, `abort_erasure` (`erase_previous` comes with the moves, not built yet) | `identity.json` and every app record it knows of leave the Homeserver first, with a grant reminder for each app, listed or removed, not reminded yet; then `POST /erase` naming the account's creation time and, once this install delivered a version there, the hash of its mark, marked before each request as possibly landed, sent again until answered with the same body; a `200` counts as done, and so does the service's `404` only after a request that went unanswered: at once when the pinned key signed it, else once every check has met it for 24 hours by the device clock (`ErasedUnconfirmed` until then, the first `404`'s time kept in the flow; a clock set back starts the wait again; an answer the pinned key signs ends it, and the request goes again); revocations are refused during the erasure, and none pending goes out; a `409 conflict` (another creation time, another `identity.json` at the Dispatch, or a move in progress) first has the Dispatch's copy judged, so another install's newer copy ends it as any other install found signing does; with the mark still held, the `409`, or the user's abort while no request may have landed, ends it without erasing: `identity.json` is published again and the erasure's reminders withdrawn; every deletion and every request comes after a fresh check that this install still signs (every copy before the first deletion and each request, the Dispatch's copy and the Homeserver's `identity.json` before each later deletion, then the signing gate): another install found signing ends it without erasing, with nothing published by this install; an alarm or records behind keep it in progress; a copy that can't be read takes no step; once erased, the records and the backup stay, revocations and restores are refused, and nothing more is signed |
| 9 Hand-over | `hand_over_to`, `abort_hand_over`, `receive_hand_over` | up to 128 envelopes through `PUT`/`GET /handover`; the abort at version + 2; checks 1 to 3 on the receiving side, then the version + 1 delivery; a refusal destroys the received secret |
| 10 Backup and the one-signer rule | section 4.4, `restore`, `take_over`, `status` | written before each delivery and after bundle parts; another install's backup or document stops signing; a restore or a received hand-over takes the highest epoch whose keys were sent from the `bundle_parts` it carries and from `keys_through` and `bundle_ranges` in `GET /apps`; it rebuilds the pending revocations, with the earlier of the two picked distrust times in place, and not the alerts of a stop (`RenewalsStopped`, `LapsingWithOpenAttempts`), nor `RenewalRefused` with what the user asked, this install's own, since the restored certificate shows what the app holds; a `RevokedWithOpenAttempts` isn't found again once the removal is delivered, since bringing it back would show an alert the user cleared |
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

1. **Key bundles follow the neutral rule.** Wire 3.5, 3.8, 3.10 and 7.4.11 word a bundle part's keys in one protocol's terms, where spec 3.5 leaves the choice of keyed scopes to each protocol, and spec 12.7 step 5 names one protocol too. The signer implements the neutral rule through `Protocol::has_keys`, which gives the same bytes for the vectors. A follow-up spec PR fixes the wording.
2. **A scope no registered protocol owns.** `receive_hand_over` and `restore` refuse unless a registered protocol owns every scope of every listed certificate, and tell the user which protocol is missing. Elsewhere, for example after a protocol is unregistered, the signer blocks only the steps that need that app's keys: a rotation skips the app with `RotationSkipped`, the renewal past half its lifetime skips it with `RenewalSkipped`, and a renewal may remove the scope, which rotates.
3. **Finding a waiting hand-over.** No feed item announces one (wire 7.4.17), so the user drives it. The old signer tells the user to open the new app, and the new app calls `GET /handover` at start and when the user asks; a `404` costs little.
4. **Revoking Pubky grants.** Revocations and leaves revoke the app's grants, each naming the app's record path (spec 3.4, 12.2 step 1). The signer keeps no grant ID and revokes none itself: it records each revocation as owed and raises `GrantRevocationOwed`, and the host revokes every grant whose capabilities name that path, with the Pubky SDK's grant manager (`GrantManager::list` and `GrantManager::revoke`, which need a root-capability session), or the user does in the Homeserver's own settings. The rest of the flow doesn't wait for it.
5. **The `StateStore`:** proposed in section 4.6, to be agreed together with `pubky-dispatch-client`.

## 11. Known limits

- **A lagging Dispatch with an unreadable or missing backup.** When the backup on the Homeserver doesn't open, or is missing where this signer wrote one, the signer writes its own only if the Dispatch's copy (`GET /apps` `identity`) is still its high-water version (wire 3.13). A Dispatch whose `GET /apps` lags its own writes can show that version after another install's delivery has won. The signer then writes its backup over the winner's. The Dispatch's compare-and-swap still refuses the losing delivery. Whether the winner can replace that backup on its next write depends on its current mark (wire 3.13).
- **An unreadable backup before the first version.** A new install that finds a backup it can't open, before any Dispatch accepted a version from it, has no copy to judge the Dispatch by. It writes and delivers nothing, raises `UnreadableBackupBeforeEnrollment` and refuses with `UnreadableBackup`. The user restores from that backup on the install that wrote it, or, sure that no other install signs for the identity, removes the file from the Homeserver; `resume` then goes on. It is the same before the install signs a first creation, before a new one takes the place of one the service can't apply any more, and before the install goes on with an account another one left unfinished. There an `identity.json` that doesn't verify is refused too, with `HomeserverCopyUnreadable`: it signs nothing over either file.
- **Records a later version wrote.** A backup or a hand-over with something this version doesn't read, and an `identity.json` with a member it doesn't read, refuse with `Refusal::WrittenByLaterVersion` wherever they would be built on or written over: `IdentityKeyring::open_backup` returns it as an error, never as a backup that doesn't open, and every next version starts from `IdentityDoc::next_base` (wire 3.3, 3.12, 3.13). The device's own records of another version answer `RecordsFault::InvalidHeader` from every call, and no restore, take-over, recovery or provider loss with the key replaces them; a header that doesn't decode is damage like any other. Only an updated app goes on, or the same call on another, empty store where the Homeserver's files read (spec 12.8).
- **Records behind this install's own newer version.** Before it signs a new version, the signer compares every copy with its mark: the Dispatch's (`GET /apps`), the signer backup, and the Homeserver's `identity.json`; publication and the backup write check again. A newer copy, a higher version at no lower generation, verified for the identity, is judged by its signer. Another install's is adopted, and this install stops as an install that isn't named, so the take-over flow is how it signs again. This install's own, or a backup of its own above every version its records signed, means its records are behind, as after a restore of an old device backup: signing on top of them would roll the identity's state back (its data epoch, apps and renewals). So it signs nothing more, refuses with `RecordsBehind`, raises `RecordsBehind`, and holds its claims, and the change asked for isn't applied. While records are behind, any pending revocation (`Alert::RevocationPending` with `at_dispatch: false`) reaches the Dispatch only after a restore in place, so the host restores at once (if the backup cannot be used, an in-place key-only restore via `Signer::survey_key_recovery` also carries local pending revocations forward: its recovery version lists the apps as before, and the version that removes them follows, sent to the Dispatch first, staying pending with `Alert::RevocationPending` if the Dispatch does not take it). Above all, it never writes over that backup, since it is the one to restore from: it is written before every delivery and so holds the newer version. `Signer::restore` clears the state: it restores the records in place from that backup, under a new signer ID, so the copy of this install that signed the newer version finds another install named and stops (spec 12.8). `Signer::restore_own` does the same with no question. Another body at the mark's version on the Homeserver is equivocation, as from the Dispatch: it needed the identity key, so the signer raises the alarm, holds claims, signs nothing on top and reports `Alarm`. The Dispatch decides which body is the version, and the Homeserver file only publishes it (wire 3.3 "Deliver, then publish"), so once the user clears the alert, the signer delivers its newest version again and, when the Dispatch holds it, publishes it over the other body. It doesn't on an install that isn't the one to sign, the account erased, another install named or the records behind: there clearing only removes the alert. If the Dispatch holds something else, the usual rules decide: another install's newer version stops this install, and a rollback or another body there is the alarm. A copy that doesn't verify, or is older, is written over.
- **The window between the read and the write.** `Homeserver::put` is unconditional: another install can publish `identity.json`, or write the backup, between this signer's read and its write, and this signer then writes over it. The Dispatch's compare-and-swap decides which document it accepts. Before replacing a backup, the winner still checks it against its current mark (wire 3.13). The Homeserver has no conditional write: it takes `If-None-Match` and `If-Modified-Since` on reads only, with no `If-Match` or other precondition on a write. So `Homeserver::put` stays unconditional, and this window stays.
- **An accepted reduction with no original delivery proof.** The signer retries the exact renewing document once for its proof. If that retry supplies none, a successful verified `GET /apps` at the same account confirming the exact accepted document and generation supplies the account's last committed time. The signer adds the clock tolerance to that time and durably saves the closing document before delivery. While the read is unavailable or a signing alarm is held, the reduction stays open with `ReductionNotClosed`. A later `resume` or `run_due` can finish it (wire 3.8).
- **A full-bundle request after a given-up renewal of the same app.** When the app's record carries an older certificate than the listed one, the signer sends `cert.put` with the listed certificate before the parts. If a renewal that was given up after its batches had stored a newer certificate with `cert.put`, the Dispatch refuses the older one (`409 conflict`, wire 6.2). Each app's answer is a flow of its own, so the others are answered; this one raises `FullBundleRefused` and isn't tried again until the app asks anew. A new renewal of the app, which stores a certificate newer than both, clears it.
- **Removals the Dispatch reports.** A revocation or a departure the Dispatch shows that this signer didn't ask for is taken, as it fails safe, with `RemovedAtDispatch` naming the app. Its time is the earlier of `revoked_at` and `departed_at`, the Dispatch's word, bounded on both sides with `RemovalTimeBounded`: never before the service time at which the Dispatch took the first version this signer delivered listing the app, which it can't have left before, and never after the service time of the verified answer reporting it, so a faulty Dispatch can't keep the removed app's later messages counting. Within those bounds a faulty Dispatch can still pick too early a time, which only costs the app's messages from that time on. A version listing a departed app, which the Dispatch takes while the departure awaits its rotation (wire 3.3), doesn't move the time.
- **What a restore rebuilds.** The backup carries the records of wire 3.12, without the identity key, not the owed record deletions or which grant reminders were shown, and adding members would change a format other signers read. So a restore rebuilds them. The routine run checks, 32 removed apps at a time, whether each one's record is still on the Homeserver: if it is, the deletion is owed again and its grant reminder raised once more, since the restored install can't tell whether the user saw it. A read that fails only postpones the check; taking over doesn't wait for it. The epoch floor comes from the backup's `bundle_parts` and from `keys_through` and `bundle_ranges` in `GET /apps`, which also show parts a refused batch stored before any backup of them, and is kept at most one epoch past `data_epoch` (`EpochFloorBounded`). The tombstones add the App IDs `GET /apps` shows revoked or departed, and, in place, this install's own, with the revocations it asked for. An app the restored document lists gets no listing floor for a removal time, since when it was first listed is unknown.
- **A restore against an old backup with a Dispatch rolled back to match it.** On a new install, `restore_new` has no mark of its own to compare with. A backup and a Dispatch copy rolled back together to an older version pass the spec's checks, so that restore goes ahead from the older state; nothing in wire 3.13 can tell. In place, the mark catches it: a backup below the mark, or another body at it, is `StaleBackup`, and a restore never clears an alarm.
- **What a hand-over's deletion rests on.** The old signer deletes its key only on the Dispatch's copy of another install's newer version and that install's signer backup on the Homeserver, holding a newer version naming it (wire 3.12). Only a holder of the identity key makes that backup, and the new signer writes it only once its key is stored, read back and checked, so neither the Dispatch nor the Homeserver, alone or together, can make both installs delete the key.
- **A new signer lost before its backup.** The old signer then keeps the key and signs nothing (`SuccessorUnproven`); it can't abort, since the Dispatch is past the version handed over, and its in-place `restore` is refused while it is handing over. The way out is the take-back (`Signer::take_back`), on the user's word that the new signer is lost. If that install is still alive, it finds itself not named and keeps its key: two installs then hold it, and `TakenBack` tells the user. If the new signer wrote its backup but didn't publish, the backup is the proof, and the old signer deletes its key, unless it has signed a take-back already: then the proof ends the take-back as lost, and the old signer stops as an install that isn't named, keeping its key (wire 3.12).
- **A losing abort or take-back can share a version with the new signer's next one.** Between the old signer's read of the Dispatch and the compare-and-swap, the new signer may sign its next version at the handed-over version plus 2, the abort's number, or at the take-back's. The Dispatch takes one; the other is a second document signed at that version that only the identity's own Dispatch received (as for racing installs, below).
- **A Dispatch that answers both the take-over and the abort.** A hostile Dispatch can answer `200` to both, since both build on the version handed over. Neither writes its backup before its delivery wins, and the old signer writes no ordinary backup once it has sealed the hand-over, so wire 3.13's losing-delivery exception does not apply to a hand-over's take-over or abort: before writing its backup, at its post-write read-back confirmation, and before signing any later version on top of that take-over or abort, finding another install's verified signer backup on the handed-over `prev` (at any version) leaves that backup untouched, publishes nothing, keeps the key, raises `Alert::Equivocation` (`Source::Backup`) and stops signing. Until the backup write and read-back confirmation succeed showing its own document, neither install publishes or signs again (`Refusal::HandOverBackupUnconfirmed`). Only a Homeserver and Dispatch colluding together can still show each install its own backup.
- **Records left behind once the key is gone.** The old signer commits its deletion, then deletes the key, then the records. If the key's deletion succeeds and the records' fails, `IdentityKeyring::open` finds no key, so `Signer::open` can't run to finish the deletion. The marked records stay on that store until a new set-up of the identity replaces them; they hold no secret.
- **A Dispatch that kept the hand-over.** The hand-over is sealed to a one-time key of the new signer, which deletes the secret once the take-over ends. A Dispatch that kept the ciphertext can open it only with that secret, which is never in a backup: a leaked backup of the app or its bundle secret opens nothing. A copy of the secret taken from the device before its deletion still would.
- **Another install's backup after the accepted mark advances.** Before ordinary signing, the named install checks that the Dispatch's authenticated `GET /apps` still shows its accepted mark and that the published identity is neither newer nor a different body at that version. It can replace another install's verified backup below the mark. At or above the mark, it can replace a different signed document if the backup's `prev` matches the mark's known predecessor (wire 3.13). The other signing checks still apply. Once the mark advances, a predecessor shared with an earlier mark no longer proves that the backup lost. If the backup is at or above the current mark and falls outside the exception, the install reports `ManagedBy`, stops ordinary signing and leaves the backup in place. Winning an earlier delivery alone cannot establish that the next backup write will proceed.
  - An install that still holds the identity key can use `Signer::restore` with a matching backup (spec 12.8). For a missing, unreadable or stale backup, `Signer::survey_key_recovery` verifies that the selected service serves the account. It pins the account creation and service key from discovery and checks the service's verified identity document against the published identity and local records. A stale backup with a different body at the service's version does not by itself block recovery. A different published or locally accepted body at that version does. Newer evidence, a held alarm or a blocking operation can also prevent recovery there.
  - The survey shows the account and what will happen to each app. After the user confirms, or where their action that started the restore confirms it (spec 12.8), the host passes the confirmation to `Signer::restore`. Recovery checks the survey again before signing on the service's copy. If recovery there is refused, spec 12.8 also describes a separate survey and confirmation for a provider loss with the key alone.
- **Two documents at one version from racing installs.** Racing installs can leave two documents signed by the identity at one version: a losing delivery's, which the Dispatch refused, and either the winning delivery, when both signed the same number, or the winner's next version, which reuses a number the loser had spent. Only the identity's own Dispatch receives the losing delivery, which it refuses. If the loser wrote its backup before delivery, that private backup can also hold the document. Nothing publishes the losing document, so no counterparty sees the pair that wire 3.3 would treat as equivocation.
- **After an erasure.** The signer backup stays on the Homeserver, under `/priv`, sealed to the identity's own backup key, naming the erased Dispatch; a new install that restores from it fails at the Dispatch, which hosts no account (its `404`). Enrolling again after an erasure starts the account as after a provider loss (wire 7.4.16): `declare_provider_loss`, at the same service or another. An erasure that ends without erasing (a `409`, or the user's abort) publishes `identity.json` again and withdraws the grant reminders it raised for apps still listed; a removed app's reminder stays, since its grant's revocation is owed whether or not the account is erased. The app records it deleted stay deleted until each app writes its own again. Each erasure request is marked, before it goes, as possibly landed. A definitive refusal the pinned service key signed clears the request-in-doubt mark. A signed `503 unavailable`, an invalid success answer, no answer, or an unsigned answer other than a `404`, such as a gateway's `503`, keeps it: none establishes that the erasure was not applied. A `404` is never itself a lost answer: with no request in doubt it is an error, and the mark goes back. While the mark is kept, the erasure can't be aborted, and an unsigned `404`, which may be the service's under a key it changed to, is taken as the erasure done only once it has held for 24 hours (wire 7.4.16, spec 12.7 step 5): the first `404`'s time is kept in the flow, each run until then shows `ErasedUnconfirmed`, and any answer the pinned key signs in between, an error included, ends the wait wherever it arrives, so the next `404` starts it again. No answer, and an unsigned answer other than a `404`, neither counts nor ends it. The `404` can come to the check's `GET /apps` as well as to a retried request, since the signer takes the service's `404` there too (below), and a cache or a proxy can answer a read so. An install with no `identity.json` delivered, its first delivery refused, has no copy for a check to read: no `GET /apps` goes out during its erasure, so the retry's `404` alone starts the wait, keeps it and concludes it, with no backup or Homeserver copy judged for another install at the conclusion; a signed answer to the retry ends the wait there. The service's not-hosted `404` can be authenticated with its pinned key even after the account is gone. For an unsigned `404`, one residual stays: an intermediary that never forwarded the request, then answers `404` to every check and every retry for 24 hours with no signed answer between, ends the flow as erased while the account lives. A Dispatch that never answers again leaves the signer erasing; the way out is a provider loss (`declare_provider_loss`), which ends the erasure. Revocations are refused during the erasure, and none pending goes out, since the erasure signs nothing else. A user who needs an app cut off meanwhile aborts the erasure while no request is in doubt, then revokes it; with a request in doubt, the erasure is resolved first: erased, every grant goes with the account, or ended without erasing, after which the revocation goes. An install with no erasure in progress when the account is erased, such as the clone of an erasing install, or one that took over before a late request landed, gets the service's signed `404` to every call: `ready()` fails at the Dispatch's read, so it can't start `close_account`, and it shows itself signing, with errors and with `ServiceHoldsNoAccount` held; only the erasure flow sets the account erased.
- **An erasure resumed after another install took over.** An erasure is a flow, resumed after a failure, possibly much later. Each Homeserver deletion and each request to the Dispatch comes after a fresh check (spec 4.3, wire 3.13). Before the first deletion and each request it is the check a delivery makes: the Dispatch's copy is the mark, the signer backup names no other install that took over, and the Homeserver holds nothing newer. Before each later deletion it is the Dispatch's copy, where a take-over shows first, since an install that takes over delivers before it writes its backup or publishes, and the Homeserver's `identity.json`, a defence against a Dispatch read that lags or lies. Then the signing gate: while an alarm is held, nothing is deleted or sent. What each check finds:
  - **Another install signing**, as after a restore on another device: the erasure ends without erasing, in the commit that names the other install. Nothing more is deleted or sent, the grant reminders it raised for apps still listed are withdrawn, and this install, no longer named, publishes nothing over the other install's version. What it deleted before stays deleted: the other install publishes `identity.json` again at its next run, and each app writes its record again.
  - **An alarm:** the erasure is kept, in the commit that records the alarm, whoever raised it (the erasure's check, clearing an alert, a revocation's read), so neither a crash nor another caller loses it or its request in doubt. Nothing is deleted or sent while the alarm is held; once the user has cleared it, the erasure goes on, or is aborted while no request is in doubt.
  - **Records behind**, this install's own newer version elsewhere, as from a cloned device: the erasure is kept, and nothing is deleted, sent or published, but the Dispatch's copy is still read, a read-only check. Another install's version there ends the erasure as above; after a request in doubt, the service's `404` shows the account erased, whatever this install's records say. A user who wants the account back restores on a new install, which takes over, and this install then finds it and ends its erasure. A restore on this install is refused while its erasure is in progress, as every call that starts a flow is while one is in progress. While behind, no request goes out, so no signed answer ever resolves a request in doubt, but every run reads `GET /apps` again, and the clone's account answers it signed, which ends any wait: only a `404` at every run for 24 hours, with no signed answer between, ends this install as erased while the clone's account lives. The harm is this install's status only: it couldn't sign anyway.
  - **A copy that can't be read:** no step, and the flow waits.
  - **After a request in doubt, an unsigned `404` to the Dispatch's read**, which may be the service's under a key it changed to: the backup and the Homeserver are still judged for another install, and with none found the account is taken as erased once the `404` has held for 24 hours, on the same evidence a retry's `404` gives, so no other request goes out without an ownership read. Taking the service's `404` as done is a conclusion, not a step: no alarm holds it back.

  The Homeserver deletion still has a window between the last ownership check and the delete, since it has no conditional delete. The Dispatch checks the erasure against the account creation time and the named `identity_hash` under its lock (wire 7.4.16); a changed binding refuses that request. A Dispatch that lags or lies about its copy within one run remains a risk.
- **`renewed` grows with every renewal.** A renewal adds an entry for the earlier certificate. Revocation and departure drop the app's open entries. Its closed entries stay until the signer purges the app or drops entries for size (Dispatch wire 3.3). Stored evidence doesn't need it, since a stored message's standing is checked once, when it is recorded (spec 8.2, wire 5.1); what does is a record write or a message not yet accepted that carries the earlier certificate (wire 6.2). With renewal at half the lifetime, every app, present or away, adds an entry twice a year. An entry is about 171 bytes of a delivery, its body base64url-encoded once (wire 2.2), and about 228 bytes of a move's enrollment, which carries the document encoded twice (wire 3.7). `PUT /identity` and `POST /enroll` share the 256 KiB body cap (wire 7.1), so moves fail first: a move's enrollment reaches the cap in about 1.9 years at the 255-app limit and about 17.5 at 32 apps, a delivery in about 2.6 and 24. What the signer does:
  - Every version is measured with the conservative pricing of Dispatch spec 19 question 26 and Dispatch wire 3.3: a full 43-character `prev` hash, `version` and `data_epoch` at `2^53 - 1`, and open `renewed` entries closed (about 30 bytes more each). The delivery (`PUT /identity`) is measured as sent, byte for byte, at those conservative values; a future move's enrollment (`POST /enroll`) is measured with every App ID revoked, those of the records and of the version's `removed`, and with the largest permitted compact enrollment intent at the longest origin a Dispatch may have (`https://`, a 253-byte domain name and a five-digit port), since the Dispatch a move goes to isn't known when the version is signed. The enrollment counts every app the version lists as revoked already: a removal moves its App ID into `revoked_apps`, which grows the enrollment by about 39 bytes even as the document shrinks, and a revocation commits its tombstone before the version that removes the app is signed. Reserving each listed ID covers that tombstone. The reservation costs about 39 bytes per listed app, 1.2 KiB at 32 apps. The signer takes a removal from the Dispatch only for an app its own version lists. The same conservative measure serves both the check before signing and the near-limit alert after delivery or take-over, so the two can't drift. The shared complete-envelope measurement includes base64 rounding and the bounded original observation; each actual enrollment is also checked against its complete body cap before signing and sending (account-binding Section 2.1).
  - It raises `IdentityNearLimit` once a version, in the body it comes nearest to filling, passes three quarters of that body's cap: at each delivery, at a removal that drops history or leaves a future move's enrollment over cap, and at a take-over's first delivery, so a new signer is told at once. With three apps listed, about 900 entries pass it through the enrollment form alone; with 255, about 670.
  - Every version other than a removal or a provider loss leaves a removal its room: its conservatively priced delivery keeps 16 bytes of headroom under `PUT /identity`'s 256 KiB cap (Dispatch spec 19 question 26; Dispatch wire 3.3). With `prev`, `version`, `data_epoch` and open renewals already priced at their maximum width, any subsequent removal (which replaces a listed entry with a shorter removed entry and drops the removed app's open renewals) always fits its own delivery, even after counter roll-overs or refused deliveries.
  - Versions that grow the document (approvals, renewal openings, `set_record_max_age`, `set_connect_requests`, and cooperative moves) also keep 16 bytes of headroom in the conservatively priced move enrollment under `POST /enroll`'s 256 KiB cap (Dispatch spec 12.5; Dispatch wire 3.7). They are refused with `Refusal::IdentityTooLarge`, naming the body (`SizedBody::Delivery` or `SizedBody::Enrollment`) with its size and cap, and nothing is signed.
  - Non-growing, non-removal versions -- renewal closings, epoch completions, a restore's next version, an at-service key recovery, `purge_removed`, dropping unheld entries, and the sending signer's check before sealing a hand-over offer -- require only removal room (conservatively priced delivery with 16 bytes of headroom), not room for a future move's enrollment. So an identity over the move enrollment cap can still close reductions, complete epochs, restore, hand over, and purge removed apps to regain room.
  - A provider-loss recovery is judged only by its own two requests: its loss enrollment without `identity_doc` (carrying only tombstones not listed in the recovery document) against `POST /enroll`'s cap, and its own delivery, which carries no `prev`, against `PUT /identity`'s cap; never by a projected cooperative move or by removal room (Dispatch spec 12.6). One that leaves no removal room raises `IdentityNearLimit`. Until entries are dropped or apps are purged, a later version that has to leave removal room, a restore's or an at-service key recovery's included, is refused; another provider loss isn't.
  - At a removal, if the conservatively priced delivery or a future move's enrollment exceeds its budget, the signer drops closed entries of apps in `removed`, earliest `until` first (ties by ascending decoded App ID, then certificate hash, keeping remaining entries in their signed order), until both fit, and raises `IdentityNearLimit`. A certificate whose closed entry was dropped then counts up to `distrust_from`, as a removed app's earlier certificate without an entry does. If dropping every eligible closed entry still leaves a future move's enrollment over cap, the signer does not discard history that buys no fit: it drops only as many entries as needed for the conservatively priced delivery (or, failing that, its own `PUT /identity` delivery) to fit, raising `IdentityNearLimit` instead of refusing (Dispatch wire 3.3). It refuses a removal with `IdentityTooLarge` only if its own delivery exceeds `PUT /identity`'s cap, which can happen only on a document filled by a non-compliant signer or one a provider loss left without removal room.
  - At hand-over, the sending signer checks removal room before sealing the offer (`Refusal::IdentityTooLarge` if lacking room). The receiving signer never refuses a take-over for document size, so an identity is never stranded: once its take-over wins, it measures the document with the same conservative check, raises `IdentityNearLimit` when near or past a cap, and refuses growth until room exists (Dispatch spec 12.8). An abort and a take-back aren't measured: each preserves the document's content with a higher version.
  - An automatic renewal over the cap is skipped, and the run goes on: the near-limit alert tells the user. Apps then lapse as their certificates expire. Purging a removed app also drops its renewal entries. Whether `renewed` can be purged is open (spec 19, question 26): a purge by time isn't sound, since a current shared record written under an earlier certificate needs its entry for as long as that write is current, and the candidate answer bounds it from the records' side. This question concerns entries of listed apps. A move's enrollment bounds `identity.json` too (wire 3.7).
  - A `413 too_large` to a delivery is a definite refusal, as a `400` is: the same bytes would be refused again, so the version stays spent and signing goes on.
