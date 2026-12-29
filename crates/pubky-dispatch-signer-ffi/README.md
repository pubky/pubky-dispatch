# pubky-dispatch-signer-ffi

Kotlin and Swift bindings of the Pubky Dispatch signer (`pubky-dispatch-signer`), generated with
UniFFI from the compiled library. Signing, verification, recovery decisions and retry ordering
stay in Rust.

## Secrets

A secret, such as the identity's seed, crosses the boundary only from the host into Rust, as the
bytes of a `HostSecret` handle or what a vault callback returns, and from Rust to the host as an
argument of the vault callbacks that add a secret or delete the expected one. No export returns
it, and no event, error or description carries it. The bindings wipe what they hold of it as soon
as it is used. Their transfer copies are freed without a wipe, and so is what the hash and curve
code keep on their own stack while they work; so a host keeps the secret in its vault and hands
it over only at the call.

One secret crosses otherwise: the auth request's 32-byte secret, a bytes argument of
`Signer.review`. It isn't a key of the identity: the host holds it already, in the `pubkyauth`
URL it parsed, and uses it itself to encrypt the approval's claim to the relay, and a
`HostSecret` could reach `review` only as an argument, which no export takes. The bindings copy
it into a buffer that wipes itself and wipe the argument at once. The signer uses it only for its
hash, but a review it accepts keeps a full copy: the `ReviewedApp` holds it until `approve` uses
the review or the handle is dropped, also after its signer is shut down, and it is wiped then. A
refused review keeps none. The host's own array is untouched: the host clears it.

An app's sign-in link holds that same secret. It crosses as a string into `Signer.reviewLink`,
whose argument the bindings wipe, and back out to the host's `HostGrants.approveGrant`, which
makes the grant with it. The signer's store holds the link from the user's yes until the grant is
attempted. A host never logs it.

The keys of an app taking the identity over (`SignerEnvironment.receiveHandOver`) are a secret
too. They cross only as what the host's `appKeysVault` loads: 64 bytes, the app's 32-byte signing
seed then its 32-byte bundle secret. The bindings only read that vault and wipe what it loaded once
the keys are built. They read it as they read the identity's vault, once the call is registered for
shutdown: a read that waits on the user is stopped by `shutdownSigners` or `shutdownSqliteSigners`.

So is the one-time key a hand-over is sealed to. `newHandOverKey` makes it, stores it in the host's
`handOverKeyVault` and returns its public key alone. The vault holds 64 bytes, the secret then the
public key, in storage of this device only that no backup includes. The bindings delete the key from
it when the take-over ends, and leave alone a vault that holds anything else.

A handle is used only through its own methods, which the bindings guard against a handle the
host closed. `prepare-bindings.py` refuses generated Kotlin in which an exported object isn't on
its list, or in which a listed one is lowered on its way to Rust: as an argument, or inside a
list, an option, a record or an enum that is. It redacts every value the generator would describe
field by field unless the script lists it as public.

## Host callbacks

What a host callback's method throws is reported to Rust as a failure of the call it served.

The Kotlin that UniFFI generates catches `Exception` only around a callback. Any other
`Throwable` thrown by a synchronous callback would leave the call's status as Rust set it,
success, so a callback that returns nothing would be read as having returned. Thrown by an
asynchronous callback it would leave the call never completed, and so would a typed failure the
Kotlin can't lower. `prepare-bindings.py` makes the generated code catch every `Throwable`, and
report a typed failure it can't lower as an unexpected one.

What the host sees:
- The call that needed the callback fails with its typed error.
- An `Exception` is consumed there, as it always was.
- Anything else, an `Error`, is thrown on once the failure is reported, so the platform reports
  it where it did before: JNA's callback exception handler (standard error unless the host set
  one) for a synchronous callback, and the thread's uncaught exception handler for an
  asynchronous one. The failure is with Rust before that, whatever the handler then does. A
  cancellation thrown by an asynchronous callback is thrown on too, so its coroutine ends
  cancelled.
- None of its text goes to Rust. Both generators hand Rust a description of what was thrown;
  the script replaces it with a fixed text.

The script refuses generated code whose callback handling it doesn't recognise, and a callback
method that declares no failure, which would have nowhere to report one.

This covers what the host's own method throws. A failure of the generated code around it, such
as a callback's handle that is no longer registered, or memory running out while the failure is
reported, isn't covered.

## Cancelling a call

Rust never cancels a call of the host's. A Homeserver call or a grant the signer no longer waits
for, past its time limit or after a shutdown, goes on to its end, and its answer is dropped.
Later writes of the same path wait for it, so every request needs a limit of its own
([signer host guide, 2.4](../../docs/signer-host-guide.md#24-the-homeserver-and-the-store)).

A call a host cancels still runs to its end in Rust. In Kotlin, a call cancelled while its result
is being handed over can leave that result allocated until the process ends: the generated code
(UniFFI 0.29.5) frees the call without taking the result it had ready. For `createKeyring` and
`openKeyring` that result is a keyring and its hold on the host's vault object. It holds no
secret, the identity stays in the vault, and opening it again gives a working keyring. For
`createSigner`, `openSigner`, the restores, `restoreOwn` and `takeOverSigning`, `receiveHandOver`,
`resumeTakeOver`, `recover` or `recoverOverUnusable` of a `NewKeyRecovery` and `declare` of a
`KeyProviderLoss` it is a signer, which holds the store's records, and a cancelled
`surveyKeyRecoveryNew` or `surveyProviderLossWithKey` may still hold them while it ends: the host
ends it with
`shutdownSigners(store)`, or `shutdownSqliteSigners(storeDir)` on the built-in store, which shuts
down every signer the process holds open on that store, with or without a handle. A host doesn't
cancel these calls. Swift waits for a call's answer.

## Approving an app from its sign-in link

`Signer.reviewLink(link)` returns the `ReviewedApp` to show the user, and its
`approveLink(grants)` finishes the approval: the signer saves it, delivers the version, posts the
claim to the link's relay and asks the host's `HostGrants` for the grant (Dispatch wire 3.10.1).
`Signer.resumeApprovals(grants)`, at start and on return to the foreground, continues what was
interrupted and then runs what `runDue` runs. The
[signer host guide](../../docs/signer-host-guide.md), section 2.5, has every case.

The bindings bring the relay's HTTPS client with its own TLS set-up and root certificates, so a
host installs none. It connects to public addresses on port 443 only, and
`reviewLink` refuses a link that names another relay. The host makes the grant with the key of the
signer's identity.

## Handing the identity over

The new install asks for it: it calls `newHandOverKey(handOverKeyVault)` and names the public key it
returns as `handover_key` in its app request, which the user opens in the old signer as any app's
link. There `AppReviewView.handOverRequest` holds the request when it asks for a hand-over. The old
signer approves the app if it isn't listed yet. Once the app is current, it calls
`Signer.handOverTo(request, confirmation)` to seal its records to that key and store the hand-over at
the Dispatch, then signs nothing but its abort or a take-back until the hand-over ends (Dispatch
spec 12.8, Dispatch wire 3.12):

- `resume` sends a hand-over whose answer was lost again, and finds when it has taken effect: the
  key and the records are deleted, and that call and every later one that runs a step answer
  `SignerFfiError.HandedOver`. Until the handle is shut down, what it answers at once is what an
  install another one replaced shows while it keeps its key: `status()` is `ManagedBy` naming
  the new install, the identifiers still answer, and `identityDoc()` the last version it knew.
  `HandedOver` is what tells them apart: keep that the key is gone, and shut the handle down;
- `Signer.abortHandOver(confirmation)` ends it while the Dispatch still holds the version handed
  over, and answers `HandOverAbortOutcome.Aborted` or, when the new signer won first,
  `SucceededBy`;
- `Signer.takeBack(confirmation)` takes the identity back from a new signer that won but was
  lost before it proved it holds the key (`RefusalKind.SuccessorUnproven`).

The new install then calls
`SignerEnvironment.receiveHandOver(vault, store, appKeysVault, handOverKeyVault, app)` with an empty
identity vault and the app's public facts (`ReceivingAppInfo`). The identity secret goes into the
vault only once its first delivery has won, and the one-time key is deleted then. Both it and
`SignerEnvironment.resumeTakeOver(vault, store, handOverKeyVault, identity)` answer `TakeOverError`:
`AppKeys` for the app-keys vault, and `Failed` wrapping the `SignerFfiError` any other call would
give, such as a refusal, or `HandOverKey` for the one-time key's vault (`TakeOverException.Failed`
and its `error` in Kotlin, `TakeOverError.Failed(let error)` in Swift).

What a failure leaves decides the next step:

- Before the hand-over was fetched and checked, such as a fetch that timed out, nothing is kept:
  call `receiveHandOver` again. `resumeTakeOver` answers `RefusalKind.NotSetUp` then; on the
  built-in store the key and a database without the identity's records may be left, and the next
  call uses them.
- `RefusalKind.StaleHandOver` (the Dispatch or the Homeserver moved past the version handed over)
  and `RefusalKind.TakeOverCancelled` (another version won the delivery) end the attempt: the
  take-over and the one-time key are deleted, and a resume answers `NotSetUp`. If the user still
  wants the identity on this install, it asks again with a new key and a new request.
  `StaleHandOver` also refuses a hand-over whose version isn't past every one this install signed:
  for an earlier take-over, kept in the store or ended, as when the old signer's records went back,
  or as the signer before it handed the identity over, as for an abort that lost.
  Nothing changes then: the user aborts it on the old signer, which signs a version above it, and
  this install asks again, as often as it takes to be past that version. An abort doesn't raise the
  generation: where the one handed over is lower than that of a take-over kept in the store, a user
  who holds the identity key signs here with `takeOverSigning`. The store keeps the number of the
  highest version signed after the records that signed it are deleted. A user who holds the
  identity key is never held back by it.
- `HandOverKey` with `Missing` or `Mismatch`: the one-time key is gone, as on a device restored from
  a backup, or was replaced. Nothing opens that hand-over any more. The user aborts it on the old
  signer, and this install asks again with a new key; `receiveHandOver` replaces a take-over kept in
  the store. A user who holds the identity key itself can use `takeOverSigning` here instead.
- Any other failure once the take-over is kept, such as a delivery whose answer was lost, leaves
  it in the store: `resumeTakeOver` goes on with it. That includes a one-time key that couldn't be
  deleted, once the identity's vault holds the key. `openSigner` works then, but answers a signer
  whose `status()` is `TakingOver` and whose `resume` is refused with `RefusalKind.TakingOver`:
  shut it down and call `resumeTakeOver`.

`receiveHandOver` compares the keys with the certificate, its signing key and its bundle key, and
answers `AppKeys` with `Mismatch` before anything is taken or sent.

## Optional built-in SQLite store

Enabling the `sqlite-store` Cargo feature compiles in `pubky-dispatch-store-sqlite` and exports
twelve additional entry points so hosts do not have to implement `HostStore` themselves:

- `SignerEnvironment.createSignerSqlite(vault, storeDir, storeKeyVault, origin)`
- `SignerEnvironment.openSignerSqlite(vault, storeDir, storeKeyVault)`
- `SignerEnvironment.restoreOwnSqlite(vault, storeDir, storeKeyVault, signerId, confirmation)`
- `SignerEnvironment.takeOverSigningSqlite(vault, storeDir, storeKeyVault, confirmation)`
- `SignerEnvironment.restoreSignerSqlite(vault, storeDir, storeKeyVault, confirmation)`
- `SignerEnvironment.restoreSignerOverUnusableSqlite(vault, storeDir, storeKeyVault, confirmation)`
- `SignerEnvironment.surveyKeyRecoveryNewSqlite(vault, storeDir, storeKeyVault, origin)`
- `SignerEnvironment.surveyProviderLossWithKeySqlite(vault, storeDir, storeKeyVault, origin)`
- `SignerEnvironment.receiveHandOverSqlite(vault, storeDir, storeKeyVault, appKeysVault, handOverKeyVault, app)`
- `SignerEnvironment.resumeTakeOverSqlite(vault, storeDir, storeKeyVault, handOverKeyVault, identity)`
- `shutdownSqliteSigners(storeDir)`
- `checkpointSqliteStore(storeDir, storeKeyVault)`

Records and namespace locks stay inside Rust; no decrypted store value crosses the FFI boundary.
The host supplies `storeDir` (excluded from device and cloud backups, with no `..` components)
and a separate `HostVault` (`storeKeyVault`) backed by device-bound, non-backed-up storage (iOS
Keychain `ThisDeviceOnly` or Android Keystore) for the 32-byte store encryption key. Failures of
`storeKeyVault` are reported as `SignerFfiError::StoreKey` (distinct from identity
`SignerFfiError::Key`), and reusing the identity seed in `storeKeyVault` is refused as invalid
input. On iOS App Group containers, call `shutdownSqliteSigners(storeDir)` before app suspension
so file locks are released cleanly.

Builds without `sqlite-store` omit `libsqlite3-sys` and export only the `HostStore` API.

## Generating the bindings

```sh
cargo build --release -p pubky-dispatch-signer-ffi --features bindgen --lib --bin pubky-dispatch-signer-bindgen
crates/pubky-dispatch-signer-ffi/generate-bindings.sh \
  target/release/pubky-dispatch-signer-bindgen target/release/libpubky_dispatch_signer_ffi.dylib OUT
```

On Linux, pass `target/release/libpubky_dispatch_signer_ffi.so` in place of the `.dylib`.
Add `sqlite-store` to `--features` (`--features bindgen,sqlite-store`) to include the built-in
SQLite store entry points in the generated bindings.

`OUT/kotlin` holds the Kotlin package `pubky.dispatch.signer` and `OUT/swift` the Swift module
`PubkyDispatchSigner` with its C module map. `tests/hosts` holds a Kotlin and a Swift host program
that CI builds against them and runs.
