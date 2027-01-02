# App state in the store

The app layer keeps all of one app's durable state in the host's `StateStore`, namespace
`client/<app_id>` (the App ID in z-base-32). One record per key; no blob is rewritten whole.
Every value is `{"v":7,"d":<record>}` (`SCHEMA_VERSION`): any other `v` is corrupt. Six raw
prefixes (`RAW_PREFIXES` in `state.rs`) are exceptions: `p/` (each protocol's own local bytes),
the list membership rows `lc/kept/` and `lc/deny/` (empty value, the key alone being the fact,
except for a restored kept row's one-byte mark) and `lc/r/` (the binary observation its row
gives), and the provider-loss list and upload chunks `loss-list-parts/` and `loss-data/`. A
backup carries the same `v`, with or without protocol layers. The operation and opened value
of `rec/` and the mark of `hw/` are kept as the text they are, after a `:`, or in base64 where
they aren't text or that is shorter (`enc::serde_text`). Keys are ASCII. Numbers in keys
are zero-padded to 20 digits so keys sort numerically. The record types are in `state.rs`.

## Rules for every change

- **Sign once, commit, send, commit the outcome.** A signed artifact goes into the store
  before it is first sent, and is resent byte for byte until answered (Dispatch wire 2.1).
  Examples: the join batch (`join`), a registration (`rk/<n>.pending`), a received message's
  effect (`pending/effect`), a record delivery (`pending/record`). A record is published on
  the Homeserver only once its delivery's answer is committed (`pending/publish`), in the
  bytes the Dispatch holds.
- **The cursor moves only with, or after, what it covers** (Dispatch spec 8.2, 11). The
  effect's batch carries the cursor move, with the record writes and claim entries the
  protocol added through its receive context. The processed pair, what the batch's
  operations settle (record writes cached at their proofs' versions, claim proofs kept), the
  protocol's local writes and the cursor are committed together with the answer. A claim
  the receive step asks for (`Outcome::Need`) is read and kept (`claim/`, `clent/`) in a
  commit of its own, which moves no cursor, once what the page passed before is committed;
  the step then runs again. A step that ends in
  `Outcome::Retry` commits nothing of its own: only, with the page, its count under
  `retry/`, and the entry under `parked/` once the cursor passes it. A step that waits for
  a scope key (`Outcome::AwaitKey`, or an effect applied with a write the context couldn't
  seal for want of the current data epoch's key) commits nothing of its own either: after
  at most one fetch of the key bundle, its own commits, the entry goes under `parked/` as
  `AwaitingKey` with the page, and the cursor passes it (Dispatch spec 3.5, 8.2).
- **A protocol waiting for data leaves the input owed.** `Outcome::Defer` discards
  callback writes and clears the input's store-failure count. The original input stays
  behind the feed cursor or moves into `parked/` as `ProtocolDeferred` before the cursor
  passes. Its receipt and acceptance time stay with it. Normal stored reads retry it
  outside the shared sender, key and admission pool.
- **An input waiting for admission stays unprocessed.** Both admission outcomes discard
  callback-staged operations, locals and pair-forgets. `Outcome::AwaitAdmissionWithCustody`
  adds its explicit owner-local writes to the transaction that retains or drops the input.
  These writes are ordinary protocol state under the owner's prefix. The shared
  sender/key/admission selector counts the incoming input before the cursor passes it.
  Its retained payload or exact payload-free drop notice, all selected deletions and the
  cursor/seen change commit together. A later due retry keeps its original local ID,
  acceptance and first durable observed receipt. Capacity alone neither retries the input
  again in that read nor prevents unrelated eligible inputs from proceeding.
- **A batch refused with `409 stale_epoch`** is gone from `opq/` with the refusal; the app
  takes the newer `identity.json` and key bundle, each in its own commit, and the batch
  sealed again is signed and kept under a new batch ID before it is first sent.
- **A kept batch has one ID for its whole life:** the batch ID it is first kept under
  (`opq/<batch_id>`). Signed again for a later generation, its bytes carry a new batch ID
  and stay under the same key, so `AppError::Kept`, every event about it and
  `App::kept_batch` name the first one; the wire ID is in the record's body. The commit
  that applies or drops it writes its end (`kb/<batch_id>`, `kbt/`) with that change, so
  no crash leaves a batch neither kept nor ended.
- **Batches sent at the same time are each a kept batch of its own** (`App::submit_at_once`).
  One commit keeps all of them, in the order given, and one stamps them, before the first
  request leaves. Then each answer is settled as it comes, in a commit of its own, as a
  single batch's is, so a crash or a dropped call leaves exactly those kept whose answer
  wasn't settled, and they go again one by one. The service may have applied a later one of them before an earlier one that is
  still kept: they only put and delete entries of the admission lists, and no entry is in
  two operations of a call.
- **A passed entry keeps nothing** (`Outcome::Pass`): the cursor moves past it as past a
  processed one, or `seen/<seq>` marks it past a held one, and nothing else is written: no
  `proc/` or `proct/` pair, so a re-send of the message is delivered again (Dispatch spec
  11), no `parked/` entry, no `duty/` event, nothing the context added. An entry stored
  locally that the protocol passes stays as it is under `parked/`, with its `sretry/` count.
- **A retired receive key goes only after the cursor's commit** that passes the next key's
  registration (Dispatch spec 3.6).
- **Any commit carries everything read before it.** A page's writes go in the next commit
  point, so no commit records a cursor past items whose writes it lacks.
- **A wait can start past entries that the state doesn't cover yet** (`App::feed_wait`, Dispatch
  wire 7.4.4, "Passing own writes"). Once the outcome of a read's effect is committed, the app
  notes in memory which feed positions the effect's record writes and claim entries took by their
  proofs. Only the wait passes them, where they directly follow what the read was shown. The
  cursor and the verified chain stay before them, and the next read, at most `UPKEEP_READ_MS`
  later, takes and checks them like any other entry. A restarted app has no such note: its wait
  starts at the cursor.
- **After a failed commit the app reloads** from the store before its next call. A
  pending alarm and verified service-time evidence are first retried in one commit;
  a failed or unknown outcome leaves them held in memory and stops the call. Every app
  commit carries the pending alarm, so nothing is kept without it. Only a
  confirmed successful write clears its pending status, so a reload cannot erase the
  evidence that stopped the app (Dispatch spec 3.6, 4.3, 10.1). Before that first successful
  write the evidence is held only in the running app, not promised durable across a crash.
- **A kept batch or effect is never sent again past its window**, whatever the generation:
  30 days from its first send, less an hour, both ends in verified service time, erring
  older. Its first send is stamped (`kept_ms`) at the earlier of the device clock and the
  highest service time verified with the current service key, and the stamp is committed
  before the request leaves. The service's stamped time never goes back, so that stamp is
  at or before the time the service applies the batch however old the held time is; the
  app reads a time first only when it holds none of the current key, or one more than a day
  behind the device clock, so that the window doesn't end much sooner than it could. The
  read is of a feed page with no items (`limit=0`, Dispatch wire 7.4.4). A batch never sent
  has no stamp and no window, can't be ambiguous, and is never judged for age, and a call
  that needs a time and can't verify one leaves it kept and unsent. An effect is stamped
  the same way when it is kept, right before its first send. Its age is judged at the later
  of the device clock and a service time verified in the call that sends it again, which
  the same read fetches when no answer of the call brought one; a time verified more than
  10 minutes before by the device clock, or with the device clock gone back since, is read
  again. One past the window by the clocks at hand
  already, the device clock or the service time held, needs no reading. Past it a retry
  would get `409 conflict` once the service dropped its proofs, or be taken as new once it
  forgot the ID (Dispatch wire 6.4 step 5): the effect's entry is parked as uncertain, the
  batch dropped with its attempts, unsent.
- **A refusal of a batch sent again tells only from the batch ID lookup on** (Dispatch wire
  6.4 step 5). One made before it is about the caller, such as `403 cert_expired`, or about
  these bytes, such as `400`. About the caller, it tells nothing of the batch: a kept effect
  or batch stays as it is, to go again unchanged once the service accepts the app's
  requests, and a renewed certificate is taken before a kept effect goes again; past the
  window it is parked or dropped as uncertain. About these bytes, it will come again: the
  effect's entry is parked as uncertain, or the batch dropped with its attempts, at once.
  The codes are classified in one place (`refusal_place`). A refusal with a code this
  client doesn't know is treated as one about the caller, on a first send too (Dispatch wire
  7.6).
- **A batch refused for a full limit is over** (`429 quota_exceeded`; Dispatch spec 6.4 "Full
  limits"). Limits are checked after the batch ID, so the batch was never applied, on a first
  send and on every later one: dropped like any batch refused for good, and no write waits
  behind it, since only a later write may free the limit. A kept effect's entry is stored and
  passed instead, and tried again (Dispatch spec 8.2).
- **A duty event goes in the commit of what it reports** (`duty/<id>`), and is reported
  only once that commit is done: a failed commit reports nothing, and a crash after it
  loses nothing, since every load reports the kept duty events again. A commit that
  answers `StoreError::Unknown` may have been applied: the reload after it reports every
  kept duty event no call reported yet. An acknowledgement removes only events handed to
  the host since the app was loaded, by `take_events`, a call's report or
  `unacknowledged_events`. `pending_duty_events` inspects the same kept duties in ascending
  ID order after any automatic reload owed by a failed commit, without handing them over,
  consuming the next report or extending acknowledgement eligibility. Inspection adds no
  stored queue of its own. The host still handles every delivered duty through an ID before
  acknowledging it.
- **Only the host's acknowledgement removes a duty event,** with one exception: the commit
  that takes an erased account back (`AccountBack`, Dispatch spec 12.7) removes the
  `AccountGone` events not yet acknowledged, which no longer hold. The app sets no cap on
  `duty/`: a cap would have to lose a duty event, or stop reading the feed (which never
  stalls, Dispatch spec 8.2), giving up undeliverable messages (Dispatch spec 11) or following
  a provider change (Dispatch spec 12.5, 12.6). A host acknowledges each one once its
  protocol has kept what it says.
- **Exact acknowledgment and local handling are atomic:** `App::ack_event_with` removes
  only the acknowledging protocol from the delivered, still-owed EventId and writes bounded qualified protocol locals in one commit.
  Foreign, undelivered and absent IDs refuse without writes. After an unknown result the
  caller uses its own durable handling marker; absence alone is not success.
- **Both backups carry waiting custody and owed drop notices:** required common `waiting`
  contains sender/key/admission payloads, retry position and metadata, held feed receipts
  and exact notices. The protocol layer carries other parked inputs, including a pending
  effect's uncertain copy. Restore validates signed custody bytes and structural notice
  consistency before installing anything, selects bounds in the installation transaction,
  and preserves snapshot payload semantics. In-place duties are retained; identical stable
  notice IDs deduplicate only with identical content. An older restored layer owes its
  backed-up notice again if it no longer carries the handling effect. A receipt records the
  original authenticated page's time and key; it is not portable signature proof. A notice
  has no plaintext with which to reverify the historical message signature.
- **Kept custody is read, not judged again:** load, reload, intake, a drop notice and
  restore read a waiting input by its authenticated common fields only, every body member
  opaque, so a protocol's changed body rules never make the store corrupt; the input's next
  retry judges current rules and drops one that no longer passes at that check, with the
  same `StoredEntryDropped` duty event (`DropReason::Rules`) as a bound drop, in its commit. The
  service's facts about an entry are checked when its page is read: a page that shows an
  entry accepted after the page's time, or after the observation kept for it, is refused,
  so a kept observation that precedes its entry's acceptance is a corrupt store.
- The record reader judges a dated write at the time proved by a matching receipt
  or verified original write stub. For an operation-specific scope, one writer
  certificate must grant the whole operation. For its own undated write the reader
  can use a known closed certificate of its own key. A matching bare feed stub
  gives a retained deletion or put-back the page time and can authenticate the
  put-back's position. A fresh restore gives the protocol an original write time
  only if a verified date survives. After the permanent-record rollback checks,
  a covering authorized key answer selects the next write's base. A promoted
  upload supplies its installed version and exact application. A hosted absence
  or zero-current conflict retires the base. The merge uses the last trusted
  content and the protocol keeps its seen mark.
- A foreign record deletion whose owner cannot yet save its observation is kept under
  `delobs/<key>/<generation>/<version>/<item hash>`. Its original signed delete,
  preceding signed readable write when available, certificates, proof, prior mark
  and verified feed-page time travel together. The owner waits there while another
  owner can continue. Proof of an app's own submission settles its record write while
  an earlier foreign observation remains owed. Both backup forms carry unanswered observations. A restore
  verifies the deletion, checks the predecessor's identity against the signed base or
  dated proof, and keeps outstanding observations from the same install.
- The owner's bounded observation writes and their acknowledgement commit together.
  `delack/<key>/<generation>/<version>/<item hash>` holds the identity of the
  observed deletion, owner, read scope and application position. It contains no record
  body. A later authenticated write, a different current view or confirmed absence
  within the app's read scope retires it. Only a layered backup carries this
  acknowledgement, inside the layer whose writes it identifies. An older layer can
  receive the deletion again. During an in-place restore its owner can read its
  own earlier installation's local state and return verified evidence to retain. The
  owner can stream its collection's held records from the old namespace. One record
  is read at a time, under both certificates' read scopes. The write, writer and
  opened bytes are checked before returning its existing version and flags. A fresh
  installation and the backup's standalone check supply no previous records.
  A prepared observation moves to `hold/<key>/<generation>/<version>/<item hash>`.
  The hold retains the same signed delete and predecessor and whether this app still
  protects the deletion at the service. Its wait notice names the exact deletion.
  The hold also carries the signed conditional operation, its first-send time and any
  cursor generation sent with it. A backup carries the same outstanding submission.
  A competing write can satisfy the hold independently. A sent operation whose exact
  target was displaced, or whose generation the app left by a move or a key change in
  place, can move to `opq/` for its original result within the deciding window; outside
  it, or with no room there, it is dropped, of unknown outcome. It keeps
  its signed bytes and batch ID across reload and restore.
  The earliest protected position of the cursor's generation bounds a cursor request other
  than its own atomic replacement. On restore the
  first verified service cursor reconciles the held positions. A local in-place hold
  survives an older owner layer and the owner can save its evidence again. A
  compatible applied write, owner release, loss of write scope, departure, provider
  loss, or a move or key change in place past the delete's generation retires the
  applicable hold. Every owner-authorized release writes an ended-hold tombstone
  `holdend/<key>/<generation>/<version>/<item hash>` in the same commit as its
  deletion receipt and hold removal. A later write can retire the ordinary receipt,
  but not this tombstone. An in-place restore coalesces identical layer and local
  release receipts and refuses conflicting ones. A backed-up hold with a matching
  local receipt or tombstone but no local hold or pending observation stays released,
  and its receipt is restored without reviving a completed duty. An exact local
  receipt keeps its own generation and sequence; only a tombstone without one
  synthesizes a receipt from the backed-up hold. Every same-installation restore
  preserves these tombstones, including a restore of a hold-free backup. Tombstones
  belong only to that installation and deletion ID and are not carried into a fresh
  restore. Kept batch ends supply settlement and cursor evidence, never release evidence.
  No hold of an earlier generation is kept: one first seen after the change
  ends at its observation, one met by a try ends there, and one still waiting for its first
  observation is left for it and ends at the owner's answer. A restore keeps such a hold
  only to end it so: it protects no position and waits for no cursor. A second delete of the key
  keeps its own identity.
  An ordinary reader compares a repair with its held signed record and the retained
  predecessor before retirement. These comparisons need no separate stored history.
  Each feed item reserves 9 MiB for both signed records, the prior mark, owner writes
  of up to 4 MiB and their acknowledgement. Restoring still has to fit one 32 MiB store commit.
- Before restore installs any rows, the backup's naming key must match the installed key.
  On a fresh store the client verifies and opens the carried part, or reads the app's
  bundle and opens a valid part if the backup carries none. A mismatch or zero verified
  parts refuses the restore (Dispatch spec 12.4, Dispatch wire 3.5, 7.4.11).
- The owner registers the canonical collection name locally. Readers derive the collection
  ID from the identity and naming key, check the policy and derive the record key from
  that ID, the signed blind and the policy hash. A known natural key must give the same
  blind. The stored blind lets a reader build the next write after a listing, including
  on a restored app (Dispatch wire 1.5, 6.2).
- **A restore is one commit:** the namespace cleared (in place, all of it but the delivery
  state, the ends of put-back holds and what the device keeps of the histories, "A restore
  decides on each message" below), the app's restored state and each
  registered protocol's backup layer under its `p/<name>/`, all checked before it, so a
  failure leaves none of them. A layer of a protocol not registered refuses the restore,
  and a newly registered protocol without a layer is handed none, as every protocol is
  for a plain backup. A layered backup carries its original registered protocol roster
  with `seen/`, `parked/` and `proc/` of the same moment (`beyond_cursor`). Before any
  restore callback, that nonempty, unique roster must match the layer owners exactly,
  including layers with empty state; processed kinds with registered owners must belong
  to that roster. This keeps seen marks bound to their layers even after processed pairs
  expire. These are the entries which the layers
  may reflect, so no entry is handed to a protocol twice. A kept
  effect's entry goes in as a stored uncertain copy with its `seq` in `seen`, as the app
  passes an entry it stores: its processed pair ages out after 30 days, and the `seq`
  keeps a restore from an older backup from handing it over again unless the host
  releases the copy.
- **A layered backup reads one moment:** `App::backup_layered` is several store reads in
  sequence, and they agree because the call takes `&mut self`, so no call of the app commits
  between them, and the store allows one writer per namespace (`StateStore`, rule 4), so no
  other process does. Before those reads it commits the shared waiting bounds, even while
  an alarm stops intake, so it needs a writable store. Those drops stay committed if the
  backup is then refused; the alarm remains intact. It makes no network call: the entry a kept effect (`pending/effect`) belongs
  to, stored or read from the feed, goes into the backup as `Uncertain`, its flags kept,
  with the processed pair of its message, since a restore never carries the kept effect;
  the live store keeps the effect as it is. An entry read from the feed takes a local ID the
  live store reserves first by moving `parkid` on, on a halted app too (its commit also
  keeps a service time not yet committed), so no later
  entry of the live store takes it.
  When the protocol bounds first handoff, the queued batch also keeps that exclusive
  deadline. A body-bound service answer can establish timely handoff for the hash of
  those exact bytes. The pre-send stamp alone leaves that question open.

- A kept message and its signed plaintext queued again use the common message fields even if the protocol narrows its body rules. The protocol still decides whether to send it.

- **A backup carries the outbox:** every `out/` record as it stands, a message refused for
  good included, so the restored app reports it failed until it is forgotten; oldest queued
  first, within `MAX_CARRIED_OUTBOX_BYTES` (8 MiB), so the restore's one commit fits, the
  messages past it named so the restore keeps a give-up duty event (`MessageUndelivered` or `DeliveryUnknown`) for each;
  and the backup's time, the device's and the highest service time verified then. Both
  kinds of backup read it from the store, a layered one in the same moment as the rest, and
  both check that the restore fits one commit before they return. A restore writes the
  records back in its one commit, so a message queued before the backup goes after the
  restore with the same `msg_id`, signed plaintext and last sealed envelope.
- **A restore decides on each message** (Dispatch spec 12.4), by one table
  (`send::restored`), from what the store it replaces in place holds of the message and
  what the backup carries of it. In place the wipe leaves `out/`, `sent/`, `sentt/` and
  `outgone/` as they are (`send::KEPT_IN_PLACE`): they say what the world already saw of a
  message, so a record that stands costs the commit nothing and no acceptance, refusal or
  give-up is undone, by this restore or the next. It leaves `hist/`, `histp/`, `histn/`,
  `histr/` and `histf/` too (`history::KEPT_IN_PLACE`): the device opened or wrote those files,
  and no backup has any of it. One of these rows that doesn't read as the app reads it is deleted
  in the same commit (`history::unreadable_rows`), with a `histr/` one every `histf/` row is written
  anew as of a file that the device may lack something of, and the app reads the index and the
  files again from the Homeserver: left there, it would fail every
  look at its history. A restore of the backup restored last looks for
  such rows too, so it repairs the store instead of finding nothing to do. A fresh restore, onto
  an empty store or another installation's, wipes all of this too and holds nothing of any
  message: the first row.

  | The store holds \ the backup carries | nothing | owed a first delivery | owed a re-send | refused for good |
  |---|---|---|---|---|
  | nothing | nothing (a left-out message is told) | backup's record, **held** | backup's record, **held** | backup's record |
  | only `sent/` (accepted) | stands | stands | backup's record, **held** | stands |
  | only `outgone/` (given up) | stands | stands | stands | stands |
  | `out/` owed a first delivery | stands, **held** | goes on | backup's record goes on | backup's record |
  | `out/` owed a re-send | stands, **held** | goes on | goes on | stands, **held** |
  | `out/` refused for good | stands | stands | backup's record, **held** | stands |

  Four rules decide every cell, and `test_outbox_restored_keeps_its_rules_in_every_cell`
  checks them on the record each cell leaves, apart from the table:

  1. A give-up already told is never undone: its message is neither delivered nor held.
  2. A message is delivered on the restore's own word only where both the store and the
     backup owe a delivery of it.
  3. A delivery only one of them owes is held for its protocol, unless the other holds a
     later word that ends it: for a first delivery, the store's acceptance, refusal for
     good or give-up, or the backup's refusal for good; for a re-send, only a give-up.
  4. Nothing owed vanishes, and no replay deadline moves later.

  - *Stands:* nothing is written; the store's record, or its absence, is the outcome.
  - *Goes on:* the store's record stays, so a re-send stays a re-send; its replay deadline
    becomes the earliest of its own, the backup's copy's and the backup's time, and the
    record is written again only when that changes it.
  - *Backup's record goes on:* over an `out/` record owed a first delivery, the backup's
    record of the re-send, which knows the acceptance the store's doesn't, by the earliest
    replay deadline of both and of the backup's time, under whatever hold either had.
  - *Held:* an `outrheld/` mark in the commit (unless the backup or the store already
    held the message under `outheld/` or `outrheld/`, in which case its existing hold
    stands). A newly held message is listed in its protocols' `MessagesHeldAtRestore`
    duty event (`msg_ids`, sorted), one per protocol. A re-send the backup owes and the
    store never knew, over the store's sent copy or refusal for good, is held like any
    delivery only the backup owes.
  - *Backup's record:* a message refused for good, written as the backup has it; over an
    `out/` record owed a first delivery, since a message refused for good is never owed
    its first delivery again.
  - Where the delivery was told given up, by a duty event the backup carries, one the
    store still owes, or the store's `outgone/` mark, no delivery is owed in any cell: in
    the cells above that hold, go on or put a re-send back, the record goes, and its
    `outgone/` mark stays; a backup's refusal for good still goes back, and the other
    cells are unchanged.

  The store's `outheld/` and `outrheld/` marks are written back for the deliveries still
  owed, kept apart from one another. An `out/`
  record the restored app doesn't sign for or can't keep is deleted with its duty event
  (the delivery given up, with its `outgone/` mark as every kept give-up has) unless the
  backup carries the message; a message the backup left out, told as it is, has its mark
  the same way, so no later restore undoes or repeats either; an `out/`, `sent/` or `sentt/` record that doesn't read, sits under
  another message's key or disagrees with its message's outbox record is deleted; an
  `outgone/` mark whose time doesn't read is written again. A store deletes by prefix, so
  the wipe that leaves the ten prefixes (`out/`, `sent/`, `sentt/`, `outgone/`, `holdend/`,
  `hist/`, `histp/`, `histn/`, `histr/` and `histf/`) is every other prefix spelled out,
  260,218 bytes (about 254 KiB) of deletes (`Tx::delete_all_but`).
  Every restore pays them, a fresh one deleting the ten as well, so a backup that passes its
  own check fits in place when the store adds nothing; what the store adds (its holds, a restore hold per newly held message, the
  `MessagesHeldAtRestore` duty events naming them, its duty events and owed
  calls) must fit the commit beside the backup (`Refusal::CarriedTooLarge`).
- **A give-up says "undelivered" only when no request can have carried the message:** an
  `out/` record keeps `envelope_sent`, always written, committed immediately before the
  first transport append (and rolled back only if a pre-transport hold stops that call
  before any transport request leaves). Once a transport call is attempted, it is never
  cleared. A give-up of a message not accepted
  before keeps `MessageUndelivered` only without it and without a replay deadline, which
  marks a copy that may already have been sent or that another store may have delivered;
  else `DeliveryUnknown`, as does a refusal
  for good of a message with it. A message a backup left out past its budget is
  `DeliveryUnknown` too, unless it was accepted before. A backup carries every give-up the
  protocols haven't acknowledged as its duty event (`AppBackup::duties`), and every restore
  tells it again. No restore delivers or tells a second time a message whose give-up a duty
  event tells, the backup's or, in place, the store's, carried or left behind for a protocol
  no longer registered: it marks the give-up again and keeps no record of the message but
  one refused for good, as it stands.
- **Replay deadlines bound attempted, restored, reconstructed and re-sent deliveries**
  (`replay_until_ms` on `out/` and `sent/`):
  - A message queued by this store and never tried has no `replay_until_ms`.
  - In the commit right before the first transport append (together with `envelope_sent:
    true`), an item that does not already carry a deadline is given the device clock then
    less the clock tolerance plus `SENT_RETENTION_MS` (30 days); an unsent item that
    already carries one (from a restore, `App::queue_stored`, or a re-send) keeps its
    existing deadline. If a pre-transport hold stops that call before any transport
    request leaves, `envelope_sent` and `replay_until_ms` both roll back to their previous
    values.
  - An item that carried no deadline in, accepted in the try that committed its first
    possible send with every earlier append of that try a verified refusal (`401
    stale_timestamp`, `409 stale_key`, `409 identity_needed`), has `replay_until_ms`
    cleared before the acceptance commits, so `sent/` carries none and re-sends run for
    `SENT_RETENTION_MS` from `accepted_at`. Otherwise (accepted in a later try or after an
    unverified answer, or carrying a deadline from a restore, `App::queue_stored` or a
    re-send) it goes into `sent/`, the earliest kept.
  - A restored delivery is given the earliest of any deadline it carries already (including
    one from an earlier first possible send before the backup, and a re-send's from its
    first acceptance) and the backup's verified service time (or its device time without
    one) less the clock tolerance plus `SENT_RETENTION_MS`.
  - An `App::queue_stored` copy is given `created_at` less the clock tolerance plus
    `SENT_RETENTION_MS`, and a re-send is given the earliest of its carried deadline and
    its first acceptance plus `SENT_RETENTION_MS`.
  - Any earlier copy the recipient processed is dropped as a duplicate until then: the
    recipient's Dispatch answers a retry of the same envelope with its first answer while it
    holds the entry (Dispatch wire 7.4.3 step 1), and the recipient's apps drop a copy taken
    as new by its processed pair, kept 30 days and the tolerance from processing, which is
    at or after the first possible send and first acceptance (Dispatch spec 11). Every try of
    an item that already carries a deadline on entry checks it before delivery at the later
    of the device clock and a service time verified in the call, which a read of a feed
    page with no items fetches when the device clock says the deadline hasn't passed (a
    deadline newly committed for a first attempt is not enforced inside that same call):
    past it the delivery is given up in one commit with a give-up duty event
    (`DeliveryUnknown`, or `MessageUndelivered` with `resend: true` for a re-send), the
    message deleted from the outbox. A later backup carries the deadline and a later
    restore keeps the earlier of it and its own.
- **Outgoing origin is explicit** on every `out/`, `sent/` and `opq/` queued copy: original
  queued work or reconstructed signed plaintext (Dispatch spec 11). Acceptance, re-sends,
  retained-batch settlement and snapshot restore preserve it. Overlapping retained copies
  agree on identity, signed bytes and origin. Queuing stored plaintext inherits an exact
  kept-only original intent's origin without changing that batch; an existing reconstructed
  copy is never promoted by a later queue. The inventory scans every retained producer,
  not the latest message-status index, and uses dispatch's hold and protocol decisions.
- **A call checks the retained copies it is about.** `App::sent_message` checks just the
  `sent/` copy at `msg_id`. A call about delivery checks the message's `out/`, `sent/` and
  `opq/` copies. A call about what the app still has to send checks every
  `out/` and `opq/` copy, each with its `sent/` copy. `App::owed_messages`, which only lists
  them, leaves out the `sent/` copy of a message that is in the outbox alone. A re-send after
  a provider loss checks every `sent/` copy, and the other copies of the messages it sends
  again, before it queues the first. Each copy's signature is checked, and
  copies that disagree are refused. A load and a backup check every copy, and a restore checks
  those it takes, so damage to another message's `sent/` copy shows there.
- **A protocol batch can mark its first local keep.** `OpBatch::keep_id_at` stores the stable 16-byte ID under its own local key in the transaction that first records `opq/`. A batch can name several keys: the ID is stored at all of them in that transaction, or, with one of them in use, the batch is refused and nothing is stored. Ordinary retries keep that ID. A batch resealed after a definitive stale-epoch refusal replaces its earlier markers in the new batch's first commit. The protocol can delete its markers with the applied batch's local writes. Its backup layer determines which outstanding markers survive a restore.
- **A backup doesn't carry `opq/`, `sent/` or `sentt/`.** A kept batch's messages go into
  the outbox only with the batch's answer, so a restored app neither sends the batch nor
  delivers the messages it would have queued; the restore's reconcile mode reads the shared
  records and claims, and the protocol queues what it still owes again: a message such a
  batch queued, when the batch was applied and a record it wrote stores the message, goes
  again from that record's signed plaintext through `App::queue_stored`, with the same
  bytes and `msg_id`, its replay deadline 30 days from its `created_at`, less the clock
  tolerance (Dispatch spec 11). Nor does it carry
  the ends of kept batches and their indexes (`kb/`, `kbt/`, `kbm/`, `kba/`): a restored
  app's `App::kept_batch`, `App::kept_attempt` and `App::delivery` know nothing of a batch
  kept before the restore. A restored app
  answers re-send requests only for what it delivers after the restore.

## Keys

| Key | Holds | Sensitive |
|---|---|---|
| `meta` | identity, App ID, Dispatch origin, pinned service key, generation followed | |
| `keys` | the app's signing and bundle secrets (`AppKeys`) | yes |
| `cert` | the certificate the app presents (signed) | |
| `cert/renewal` | pending signed renewed certificate and its `cert.put` feed position until taken or refused. Records listing identity positions to preserve widened-listing order; a listed renewal without a `cert.put` (e.g., stubbed after another device adopted it) is read from the own directory entry (throttled to `DOC_CACHE_MS`, 10 min, or immediately on `403 not_current`). Taking a renewal retains any held `cert.put` that renews the adopted certificate, re-signs kept record changes, marks `record/accepted`, and checks publication; certificates with unowned scope roots or refused by `check_own_certificate` are rejected with `CertificateRefused` and `cert/refused` | |
| `cert/evidence` | single bounded slot holding the most recently replaced certificate of this app with `claims.write` (kept even when no claim evidence remains). Optionally carried by backups as `cert_evidence`; fresh restores verify and install it, while in-place restores merge by `issued_at` | |
| `cert/refused` | hash of the newest refused renewal (prevents duplicate `CertificateRefused` events; deleted when a certificate is taken). While listed in own `identity.json`, record edits return `Refusal::NotNow` and kept/unsigned edits wait. Backups carry it (`AppBackup::cert_refused`); in place, the store's mark wins | |
| `record` | the app record the service holds or is being given (signed) | |
| `naming` | the identity's stable naming key (Dispatch spec 3.5) | yes |
| `naming-part` | an identity-signed key-bundle part sealed to this app, kept at join or restore and carried by both backup forms as `naming_part` (Dispatch wire 3.5, 7.4.11) | yes |
| `scope/<epoch>/<scope>` | one scope key | yes |
| `bundle` | `keys_through` and active full-bundle request `requested` time (at most one re-request per stored part at or after `requested`, wire 7.4.11; suppresses per-entry key fetches while requested). Cleared on restore and certificate adoption; cursor does not advance while a key is missing and unrequested | |
| `ident/<pubky>/doc` | the newest `identity.json` taken for an identity, own or a sender's (of two bodies of a sender's at one version, the one of the higher generation), with the Homeserver and public Dispatch read times for that exact version, if any | |
| `ident/<pubky>/floor` | the highest version and generation seen of the own document. Of a counterparty's the copy held is the newest seen | |
| `ident/<pubky>/body/<version>` | the body hash seen at a version of the own document, for equivocation. A counterparty's goes by the copy held | |
| `ident/<pubky>/equivocated` | the version at which another body was seen, for a counterparty that of the copy held. A counterparty's goes in the commit that takes a newer document of theirs (Dispatch spec 11) | |
| `ident/<pubky>/dispatch_read` | the version covered by the lookup, its starting time capped by the signed time of each service needed to complete it, its number, and whether the Dispatch copy was read, stale or unavailable | |
| `ident/<pubky>/dispatch_lookups` | the number of the last Dispatch lookup begun for a counterparty, which orders the lookups whatever the clock reads | |
| `rk/<n>` | a held receive key: secret, signed record, registration `seq` and service time, whether the service followed is known to hold its registration (`registered`: not while unanswered, nor after a provider loss until the next service registers one), pending batch | yes |
| `kid/<kid>` | a kid this app or one of its devices made, kept after the key is deleted unless the key was never registered | |
| `reg/<n>` | a registration of the own app whose key this device doesn't hold: own, or awaiting device sync. One rule judges a registration no device of the app made wherever it is met (the directory at a restore's first read, the feed, a registration conflict, a provider loss's, the own directory entry after a move or a key change in place and before the first write after a load or a provider loss, and the device sync): one above the app's newest registered key pauses the app (`pause`), and any while the last restore's own key is still to register is the app's own (Dispatch spec 3.6); on an app that shares its keys it awaits the device sync, which also covers one a device registered a key above. The record is in the store, so it holds across a crash between following a provider change and that read | |
| `rotation` | the last rotation's time, and whether an envelope to the current key was opened since | |
| `device` | whether the app shares its keys across devices | |
| `cursor` | the processed position, the cursor the service holds, the deferral, the cursor's time, and `sent`: the furthest `seq` of this sequence a record replacement's first send carried the cursor to, kept once that replacement's batch ended applied or of unknown outcome (`App::end_kept_batch`), which the held cursor counts as sent; never lowered, reset with the sequence at a provider loss, carried by a backup. While the move is the hold's (`cursor_generation`) or a kept batch's (`cursor_seq` in `opq/`, read from its index `opqm/`), the held cursor counts it from there, and a refused batch takes it away with it | |
| `chain` | the chain view's small fields: tip, open batch, pending heads and checkpoint, newest head, the continuity gap, the checkpoint of the last such gap (`unlinked_through`, 0 before any, kept once the gap is over: a chain item before it that a read meets again, as past an entry held there, isn't taken), held marks (each item a head or own-write proof names that no page reached yet: its chain hash, and the service time it was written at or after, if known), the service time the newest head was last known to be the head at (`newest_at`), restore state (whether the cursor moved since a restore; gone once the feed was then read to its end), and `read_through` (generation, highest authenticated feed `scanned_through`). The latter includes inbox items outside the chain and only bounds `told/` on reload; it never authorizes delivery, acknowledgment or continuity. It is written with the page, carried unchanged through a cooperative move and backup/restore, and starts at zero where the app reads a sequence from its start, as after a provider loss | |
| `chain/at/<seq>` | the verified chain hash at a `seq`, from a little behind the cursor on: the hashes behind it are forgotten in steps | |
| `chain/batch/<id>` | a batch ID in the 30-day window, with its first stub's time | |
| `chain/list-batch/<id>` | verified generation, sequence and operation hashes for unanswered peer and deny writes. Settlement binds the complete ordered batch to its original signed operations. Entries expire with the chain's batch ID. | |
| `chain/list-effect/<list>/<peer>` | latest verified change to a kept peer, reply grant or deny entry, `<list>` being `kept`, `reply` or `deny`. Its position commits with its membership, including a removal. Keep it until the feed has passed it and the last unanswered submission on that key has settled. A backup carries the positions ahead of its cursor, as `ahead` entries `<list>/<peer>`; a restore refuses a backup with any other kind, as an earlier `contact/` one. A full list has its own signed cutoff. | |
| `proc/<sender>/<msg_id>` | a processed message's kind, hash and time. Only the registered owner of its kind may forget it (any protocol when no registered protocol owns the kind) (`ReceiveContext::forget_processed`, in the step's commit with its other writes, or `App::forget_processed`, in one commit with the protocol's local writes): the pair and its `proct/` entry go, so a re-send is delivered again and nothing is left to prune; refused while the message's effect is kept (`pending/effect`) or an entry stored locally holds it | |
| `proct/<time>/<sender>/<msg_id>` | the time index for pruning processed pairs | |
| `seen/<seq>` | an entry processed past a held one | |
| `held/<seq>` | an entry of the feed the cursor stays before, unprocessed, whatever it waits for (its sender's check, a callback retry, a claim read, a conflict, a stale data epoch, a call its protocol owes), processed past an earlier one (`seen/<seq>`), or whose effect is kept: since when it was first held, its first durable observed receipt (entry ID, hash of the invitation redeemed for that entry or null, verifying service key and that page's authenticated time), the acceptance time that page showed and the sender the feed names, not yet verified (`sender`). `App::has_undecided_from` counts the entries of one sender that `seen/` doesn't mark, and those under `parked/` as `Unverifiable` or that don't read as a message. A load and a restore take from both the senders the host is to have asked (`peer.rs`, `App::work_due`), which otherwise are in memory only, as is how each last look-up of a sender ended. Staged before handling the entry, so a separately committed resend callback, key fetch or saved effect keeps the first observation. Deleted when the cursor passes it | |
| `retry/<seq>` | an entry on the feed whose receive step the protocol's store or the host kept from finishing (`Outcome::Retry`): the reads in a row that ended so, and when the first was; it goes once the entry is processed or stored to wait for a key, or moves to `sretry/<id>` when the entry is stored locally for another reason | |
| `sretry/<id>` | the same count for the entry stored locally at local ID `id`, until it is processed, stored for good or stored again to wait for a key | |
| `parked/<id>` | locally saved feed entry under stable ID `id`: `seq`, generation, plaintext, sender, certificate, acceptance time, observed receipt, and `ParkReason` (retried: `Unverifiable`, `Quota`, `StoreUnavailable`, `StoreRejected`, `ProtocolDeferred`, `AwaitingAdmission`, `Released`, and `AwaitingKey` with `keys_at` once epoch keys arrive and `reopen` completes, up to `PARKED_RETRIES_PER_READ` at read end; terminal: `Refused`, `TooManyOperations`, `EffectTooLarge`, `TooManyReads`, `LifecycleOperation`, `Uncertain`). `App::forget_parked` deletes matching entries, `sretry/`, and records `proc/` only when at least one matching copy passed the sender check and opened as a message (`Unverifiable`-only entries skip `proc/`, so a later resend can be delivered as new) unless guarded by an unacknowledged duty or `pending/effect`; `App::release_parked` drops `proc/` and sets durable `released` (`ReleasedDuplicate` if already processed). `Unverifiable`, `AwaitingKey`, and `AwaitingAdmission` share the waiting pool (enforced atomically before reads, layered backups, and restore, spec 8.2): `MAX_UNVERIFIED_AGE_MS` (21 days), `MAX_UNVERIFIED_PER_SENDER` (64), `MAX_UNVERIFIED_TOTAL` (128); drops earliest accepted of the sender holding the most (ties by largest `sum_accepted_ms`, then newest entry) with `sretry/` and `StoredEntryDropped` (`UNVERIFIED_DROPS_PER_COMMIT` = 64; excludes `pending/effect` entry) | yes |
| `asked/<seq>` | A retained or completed callback for this feed item. True identifies a missed notice. A layered backup carries still-unpassed missed positions with the owners' local effects. | |
| `parkn` | parked retry round state (round number, next local ID); retries up to `PARKED_RETRIES_PER_READ` from earlier rounds in ID order so every eligible entry runs within two rounds | |
| `parkid` | monotonic next local ID for `parked/` (always above highest existing `parked/` key; carried by backups; restore advances past backup, live store, and carried duty IDs) | |
| `retell` | post-restore cursor emitting `Parked` duty events for restored terminal parked entries (up to 64 per commit, skipping already-present duties; deleted on completion) | |
| `owed/<generation>/<seq>` | A pending resend, missed-entries or deny list change callback. `to` lists the protocols whose responses still need to commit. The last owner's commit removes the entry. See [callback delivery, restore and provider changes](#what-the-app-owes-its-protocol-restores-and-provider-changes). | |
| `dgap` | pending deny-list history gap (`through` position, earliest owed, and `to` = all registered protocols), always written with `lc/lists_at` deleted (`App::note_deny_gap`; also committed by `App::allow_list` and restores). Blocks feed handoff until prerequisites through its position finish, then delivers one shared `GET /allow` snapshot (or `list_read: false` if verified-unreadable, leaving `lc/lists_at` absent) via `Protocol::deny_list_gap` per protocol; any failure retries all protocols on a fresh read, and the final commit deletes `dgap` and refreshes the list copy best-effort. See [Deny list changes and gaps](#deny-list-changes-and-gaps) | |
| `departed/<app_id>` | another own app's departure verified in the chain, and its time | |
| `join` | join registration batch while owed, then `Registered` until the first read fetches prior key-bundle parts (no cursor advance until then, spec 3.5; superseded by a later generation) | |
| `pending/effect` | received message's effect batch, outcome writes (`forget` keys, base64 `kept_local`), claim deadlines, and opened entry (parked `Uncertain` if batch outlives batch-ID window) | yes |
| `pending/record` | unsent/unaccepted `app.put` batch; deleted on `record/accepted` or superseding record, re-signed on generation switch | |
| `pending/publish` | owed Homeserver publication for publishing apps (written with `record/accepted` or failed check; cleared once Homeserver holds the accepted record or newer). Retried every read without waiting `PUBLISHED_CHECK_MS` once current | |
| `record/accepted` | newest Dispatch-accepted app record (published copy; never written on refusal; on `409 conflict`, directory lookup either confirms it or adopts a newer valid own record under current/listed cert and drops `pending/record`). Carried separately from `record` in backups; cleared on provider loss until re-registered | |
| `alarm` | the alarm that stopped the app, deleted in the commit that follows a later generation | |
| `pause` | pause state (`Pause`: competing key number and discovery time) written with `RegisteredElsewhere` (and clearing unacknowledged `leave`) when another copy registers a higher receive key; cleared only by restore (spec 3.6) | |
| `restore` | active reconcile state after restore (`n`, `key_open`, `key_checked`, `key_current`); first read checks own directory (adopting newer `identity.json` and listed renewal) before registering its key; removed with `hcur` once restore checks (`key_open` false, `rpage` absent) and all protocols finish reconciliation | |
| `hcur` | restore held-cursor check (backup position, time, `HeldCursor` verdict, spec 12.4), settled on first non-frozen page after own identity confirmation (or `Unknown` if superseded by a batch or generation change; turns `Ahead` on later ahead cursor for non-shared apps); deleted with `restore` | |
| `rfrom` | base64url hash of last restored backup bytes (local only, not backed up); makes repeated `App::restore` of the same backup idempotent (`App::already_restored`) when healthy (`App::restore_from_store` always restores) | |
| `rpage` | present after restore until a read with the restored key registered reaches feed end cleanly; gates `App::end_reconcile_for` (spec 8.3, 12.4) | |
| `hgap` | The sequence and highest held cursor handed to the protocols as a missed notice. A layered backup installs this progress with their effects. Each still-owed higher report at the same comparison position has a separate `owed/<generation>/<seq>/<held>` entry. | |
| `leave` | active or completed leave state, committed before Homeserver record deletion (stops publication across restarts; governs two-step vs immediate leave) | |
| `service_time` | the highest comparable service time verified, its key, and the optional offset from the latest stamped answer | |
| `protos` | registered protocol roster (join, restore, `App::retire_protocol`); retirement commits smaller roster, removes outgoing `told/`/`rexp`, and updates app record atomically | |
| `p/<name>/...` | protocol `name`'s isolated local state (`LocalWrite`), qualified on entry and in `pending/effect` / `opq/` so one protocol's `DeletePrefix` never touches another | the protocol's |
| `rcd` | protocols that called `App::end_reconcile_for` (refused with `Refusal::NotNow` while restore checks/`rpage` remain); last protocol clears `rcd`, reconcile mode, and `chain_gap`; cleared whenever reconcile mode starts | |
| `rexp` | per-protocol record expiry policy (`Never`, `At`, `Lifetime`, capped by `record_max_age`; earliest finite wins), committed atomically with `record`/`pending/record` (or `rmem` for unsigned edits). Re-resolved on conflict/cert adoption (`Protocol::member_for`); carried in backups as `record_expiries` (spec 4.2, wire 3.2) | |
| `rmem` | unsigned per-protocol member edits of the current run (plus `_changes` for accepts, previous policies, and renewal flags), each paired with its `rexp` entry and size-checked against operation cap. Applied on every local signature and deleted once committed to `record`/`pending/record`; on load, moved to `rheld/` + `rhelda` with previous `rexp` restored and `RecordEditsHeld` raised. Carried in backups as `record_members`/`record_changes` and always restored into `rheld/` (spec 4.2, 12.4) | |
| `rheld/<protocol>` | one protocol's held unsigned record edit (member/removal, expiry policy, `asked_renewal`), written on load from `rmem` or on restore (in place: store over backup) with `RecordEditsHeld`. Never auto-signed; read via `App::held_record_edit`, cleared only by `App::clear_held_record_edit`, blocks protocol retirement. Unreadable entries are skipped on load/backup/restore (`RestoreLeftBehind`), fail own read with `InvalidData`, and clear undecoded (spec 4.2) | |
| `mchgo` | `OwedMemberChanges` from a post-load directory read taken out of feed order, delivered as `MemberChanged` at its feed item or feed end; protocol retirement removes only that protocol's name (preserving remaining protocols' pending entries), while restore clears the row | |
| `rhelda` | held unsigned `accepts` edit (`App::held_accepts` / `App::clear_held_accepts`), managed alongside `rheld/` | |
| `rbase` | unread-base `RecordBaseCause` after restore or post-load check (see [The restored base](#the-restored-base)); written with `RecordBaseUnread`, blocks record edits/publication (`Refusal::NotNow`) until settled or passed via `rentry`, re-checked on every read, not backed up | |
| `rentry` | `UnreadEntry` (`kid`, `went_on`) tracking an unverified own directory entry so `App::go_on_from_held_record` re-signs the held record and schedules a fresh key at most once until a valid entry is read (see [The restored base](#the-restored-base)); not backed up | |
| `duty/<id>` | unacknowledged duty event (`AppEvent::is_duty`) with remaining protocol `owners`, written atomically with the event it reports (parked terminal entries, dropped/refused batches, outbox give-ups, `LocalWritesRefused`, `RecordUncheckable`, `RecordDivergent`, recovery notices, `AlarmEnded`, `RestoreLeftBehind`, `RecordEditsHeld`, `RecordBaseUnread`, `MemberChanged`, `ListsUnverified`, `StoredEntryDropped`, `ReleasedDuplicate`, `AccountGone`). Removed only by `App::ack_events` / `App::ack_event_with` (or `AccountBack` for `AccountGone`) | |
| `dutyn` | the counter the next duty event takes; it only goes up in one store, and a restore in place keeps it | |
| `dutye` | the store's event epoch, random, chosen once when the store starts empty (the first join, or a restore onto a store without one); every duty event ID carries it with its counter | |

Deleting the keys on a leave removes `keys`, `naming`, `naming-part`, `rk/`, `scope/`, `parked/`,
`held/`, `pending/`, `p/` (every protocol's), `duty/`, `owed/`, `told/`, `delobs/`, `delack/`
and `holdend/`, and marks `leave`.

## Extending the schema

- New records take new keys under a prefix of their own; existing keys keep their meaning.
- A different stored or backup version is refused on read.
- Protocol state stays under `p/<name>/`, written only through `LocalWrite`.

## The restored base

Every read of the app's own directory entry is one (`App::read_own_directory`), and gives its
two parts by themselves (`OwnEntry`): the record and the receive key record, each verified,
unreadable or missing. A part that verifies counts whatever the other is.

After a restore, the base a record of the app builds on is read from the Dispatch (Dispatch
spec 4.2). Its state is: the cause the base is unread for (`rbase`: none,
`EntryUnverified`, `CertificateRefused` or `OtherCertificate`), whether an entry that
doesn't verify was read, and gone on over, since one that verifies (`rentry`), the
`RecordBaseUnread` events retained, and a record pending delivery under a certificate. P is
the certificate the app presents, L the one its newest `identity.json` lists, S the one
of the record the directory shows; "later" means a later `issued_at` with the same keys
(a renewal), "other keys" a certificate of this App ID with other keys. The decisions are
`renewal::base_cause` and `renewal::builds_over`.

A read after a restore, until a read took the own entry since the restore or a cause is held:

| The directory shows | Next cause | Taken |
|---|---|---|
| no entry | none | |
| an entry that doesn't verify, its record neither | `EntryUnverified` | no record; a receive key in it that verifies counts as in any other entry: compared after a restore (`App::check_key_after_restore`), judged at the first answer after a load (`App::check_shown_key`), and again when the app goes on |
| an entry that doesn't verify, its record S does | `EntryUnverified` for S = P or earlier; else as the rows below | S's record, as below |
| S = P, or S earlier than P | none | S's record, when under P and later than the one held, or at the same time with another body; nothing while a record is pending |
| S = L, L later than P, accepted | none | L, from that record |
| S = L, L later than P, refused | `CertificateRefused` | the refusal mark |
| S later than P, not L, refused | `CertificateRefused` | |
| S later than P, not L, accepted | `OtherCertificate` | |
| S with other keys | `OtherCertificate` | |

A renewal L listed, later than P and kept:

| Cause | L accepted | What is built |
|---|---|---|
| none | yes | L's record over the record held, or over S when it is under L; it goes |
| `EntryUnverified`, not gone on over | yes | nothing |
| `EntryUnverified`, gone on over | yes | L's record over the record held; it goes, and replaces the entry |
| `CertificateRefused` or `OtherCertificate`, S later than P and S no later than L | yes | L's record over S; P becomes L, S carries L, the next read settles none, and it goes |
| `CertificateRefused` or `OtherCertificate`, S later than L, or with other keys | yes | nothing |
| any | no | nothing; L is refused and marked |

The other inputs:

| Input | Next state | Told |
|---|---|---|
| a read that changes the cause to another | that cause | `RecordBaseUnread` for it |
| a read that settles the base | no cause; `rentry` goes with an entry that verifies, and with none while the app hasn't gone on | nothing |
| a read that leaves the cause, for another entry that doesn't verify too | unchanged | nothing |
| the second read, still `EntryUnverified` | gone on over: the record signed again unless the entry's verifies, a fresh key due if the entry's doesn't verify | nothing |
| an entry that doesn't verify after an answer with none, already gone on over | `EntryUnverified`, passed | `RecordBaseUnread` for it |
| a load, a cause held and not passed | unchanged | `RecordBaseUnread` for it, unless an event of it is retained, which the load hands to the host |
| a provider change followed | unchanged | nothing |
| an acknowledgement | unchanged | nothing |
| a restore | no cause, nothing gone on over; a fresh restore retains no event of it, and a restore in place keeps none of the store's | at its first read |

**Going on over an entry that doesn't verify** (`App::go_on_from_held_record`). It runs at the
end of a `receive` that reached the end of the feed, and, where a registration comes before
any feed, right before that (`App::read_before_registering`) or, for a restore the service
takes no key from before its record carries a listed renewal, before that record
(`App::take_listed_cert_ahead`). It runs too where a listing owed holds the feed and the
entry's record doesn't verify; the listing then counts the record in `record/accepted` for
the one the entry shows (`App::record_cert`). It reads the entry again and judges the
answer like any other. While the cause is still `EntryUnverified` and not gone on over:

| Step | If it can't be done |
|---|---|
| a receive key in the entry that verifies is judged as any registration of the app (Dispatch spec 3.6) | another copy's pauses the app, and nothing is signed |
| the fresh key is made due when the entry's doesn't verify and the newest key held is still the one of the first read (`kid`), in a commit of its own: a restore registers its own | |
| an app that publishes its record, and whose entry's record doesn't verify, reads its Homeserver copy and takes a later one, not noted as `accepted` | the copy can't be read, or is another one that can't be taken: the record waits for the next read |
| the record held is signed again, later than itself and than the time the entry's names, unless the entry's own verifies | a protocol's fixed expiry passed: none is signed, and the protocol's next change replaces the entry |
| one commit keeps the record with `went_on`; the delivery, the registration and the publication then go by their ordinary paths | nothing went; the next read does it |

What holds the place of a refused registration is read in one place
(`App::conflict_receive_key`), whichever step sent it: a rotation, a restore, the registration
after a move or after a loss. A key that can't be read, with a number above the newest
registered key, ends the attempt (`App::end_registration`): the key made stays held, without
its batch (`rk/<n>`), and no rotation is due until the next interval. Without such a number
the refusal names no key, and what was due stays due.

The gates: signing is closed until a read took the own entry since the restore, while a cause
is held that isn't gone on over, or while L is a renewal the app refused; sending is closed
for the last two. Two invariants hold: while a gate is closed for a cause, an
unacknowledged event of exactly that cause is retained or is told at the next load; and no
row makes a record pending whose sending the next unchanged read or a listed renewal can't
open.

### The base after a load

After a load the base the next record builds on is resolved again, once: before the first
operation on the record of any kind (`App::read_base_after_load`; a change, through
`App::own_record_body`; `App::retire_protocol`; `App::publish_record`), and
at a `receive` that has work on the record (`App::own_record_work_due`: a kept record to
send, or a renewal kept or listed and not taken). A `receive` without such work reads no
directory: nothing in it signs the record or takes a renewal while the base is due, and its
feed takes other devices' records in order, as `take_own_later` does. `App::base_read` is false until a directory answer
resolves the base, and
`App::load_read_due` says so, unless a restore's own first read is due, whose rule holds
instead (`App::record_base_known`).

Every step that takes a directory answer for the app's own entry goes through
`App::take_directory_cert`, which resolves the base after a load once the answer is taken
and classified, whichever step read it:

| Step | When it reads |
|---|---|
| `App::read_base_after_load` | the first operation on the record |
| the start of `receive` | a restore's first read, every read while a cause is kept (`rbase`), and the first after a load with work on the record |
| `App::read_before_registering` | a registration after a provider change, while the base is unsettled |
| `App::take_renewal_listed_elsewhere` | a renewal listed and not held |
| `follow_page_reader` | a collection reader's look for a listed certificate |

An answer that names a change at the Dispatch (`Listed::NotCurrentHere`) resolves nothing.
Four reads of the own directory take no answer for the entry and resolve nothing: the
receive key read (`App::own_directory_entry`), the look for the document a joined app's key
bundle parts need (`App::take_keys_after_join`), and the looks at the record shown
(`dispatch_holds` at a
conflict, `shown_record` for a renewal), which run only once the base is resolved.

The answer is taken as after a restore, deciding once at its start whether it settles the
base (`settling` in `App::take_directory_entry`): `take_published_base` takes a later record
under the certificate presented, and `App::settle_base` keeps any cause it leaves. The
base is resolved once the answer is taken (`App::base_after_load_taken`), but for an entry
that doesn't verify: it shows no base, so the read stays due until one does, whose record a
kept one is then compared with, or until the app went on. A cause holds the record and takes
the restore's own way out, a renewal the protocols run with built over the record shown
(`builds_over`), or going on over an entry that doesn't verify. A kept renewal the
newest `identity.json` lists is taken right then, on the base the answer settled; none is
taken before (`App::take_listed_renewal`), and the renewal judge (`App::judge_for_cert`),
like `App::record_gate`, refuses to sign while the read is due.

A record kept from an earlier run (`pending`) was built over the record the Dispatch last
accepted from the app (`accepted`). The Dispatch decides an `app.put` by time alone
(Dispatch wire 6.2), so the read compares the records themselves
(`App::take_published_over_kept`):

| The directory shows | The kept record |
|---|---|
| the kept record itself | accepted; its batch goes again as a no-op |
| the accepted record, or no entry | stays, and goes out by the ordinary delivery |
| any other record under the certificate presented, not ahead of the clock and not older than the accepted record | dropped; its changes against the accepted record held aside for their owners (`rheld/`, `rhelda`, with `RecordEditsHeld`), but for a member or the accepted kinds held aside or unsigned already, the newer edit, which stays (`hold_displaced`); and the record shown taken, in one commit |
| a record under another certificate, ahead of the clock, or older than the accepted record | as the restore's classification makes it |

A record the app sent and the Dispatch applied, its answer lost (P1), then replaced in the
same run by a further change built over it (P2) and kept, meets after the load a directory
that shows P1: neither P2 nor the accepted record, so P2 is dropped and its changes are held
aside for their owners, though no other device acted. Nothing is lost, and the owners are
told; the owner submits its change again.

Nothing is resent, merged or signed by the read, so nothing in a kept record (an expiry
past, a size over the operation's) can stop an operation after the load. Before the answer
is taken, a delivery's `409 conflict`, naming a record or not, returns its error and keeps
the batch as it is. A kept record also waits, and isn't sent, while the newest
`identity.json` lists another certificate than the one the app presents, which a kept record
carries too, since a renewal taken signs it anew: the Dispatch
refuses it, and a renewal the app takes builds it anew (Dispatch spec 4.2, "A kept record
waits for its certificate"). If no such renewal comes, it keeps waiting, and the reads go
on.

No host call meets that refusal while the read is due, since every path that signs the
record reads the base first or waits for it:

- the setters (`App::set_member_expiry`, `App::update_accepts`, through
  `App::own_record_body`), `App::retire_protocol` and `App::publish_record` read it first;
- `App::prepare_pending_members` signs only this run's unsigned edits, and a load holds an
  earlier run's aside;
- `App::take_listed_renewal`, the one caller of the renewal judge on the record held, defers
  while the read is due; `App::take_later` builds over a record the Dispatch holds;
- `App::deliver_pending_record`'s conflict merge returns the conflict's error while the
  read is due.

A read that fails fails the operation with its own error, and nothing of it is kept, a
withdrawal or a renewal near its expiry included; the read stays due. A directory that
can't be reached therefore stops the first own-record operation, an explicit publication
included, and a `receive` that has work on the record; a `receive` without such work goes
on.

A member change the read takes out of the feed's order is told in that order
(`OwedMemberChanges`, `mchgo`, written in the commit that takes the record): at the feed
item that delivered that record, whether the app still holds it or has signed a record
over it since, under that item's own wait for its protocols
(`App::tell_owed_member_changes_at`), or, when a read's walk reaches the feed's end without
meeting it, there (`App::tell_owed_member_changes`). One name a protocol: a later take adds
none, and keeps the newest record. Each read of the row keeps only registered names, each
once. Retiring a protocol drops its name in the retirement's commit. A backup carries no
row: a backup taken after a name was told carries its `MemberChanged` duty, as any duty; a
restore drops the row with the rest of the store's state but the outbox, and its own first
read, which sees the record unchanged, tells nothing, so a change owed and not yet told is not
told after a restore. The protocol calls owed (`owed/`) aren't the place for it: those are
calls into a protocol, which a backup carries, and this is a duty event to the host, which
it must not.

| Input | `base_read` | Next operation on the record |
|---|---|---|
| a join | true | built on the record held |
| a restore | true; the restore's own first read gates | refused until that read |
| a load | false | reads the entry first |
| a `receive` with no work on the record | unchanged, false | reads the entry first |
| a load resuming a restore's first read | false, not due | refused under the restore's rule, no read of its own |
| an answer taken, no cause | true | built on the base the answer settled |
| an answer taken with a cause | true | refused for the cause until its way out |
| an answer whose entry doesn't verify | false until one verifies or the app went on | reads the entry again; refused while it doesn't verify |
| a read that fails, or a call dropped before the answer is taken | unchanged | reads again |

### The provider change's loops

Every loop a read can enter while it follows a provider change, with its exits. A step
that answers "nothing to do here" (`Registering::NotHere` or `Listed::NotCurrentHere`:
the next service's newest `identity.json` removes or omits the app, or names another
generation) ends its loop.

| Loop | Each pass | Exits |
|---|---|---|
| `App::receive`, a read again after following | once | always |
| `App::provider_step`'s passes | follows one generation | `FOLLOW_PASSES` passes; a pass with nothing newer; a newer document that removes or omits the app (`ProviderStatus::Gone`) |
| `App::run_move_body` | one move step, which advances it or returns a status | a status; the move superseded (a later generation, a loss, another inbox); a newer document that removes or omits the app; an error while not superseded |
| `App::run_loss` | one loss step, or one page of an upload step, which advances it | done; the list step left for after the feed; superseded; a newer document that removes or omits the app, or names another generation; an error while not superseded |
| `App::loss_register`'s retry | one submit | accepted; a conflict without a registration; a conflict on the registration's own key |
| the loss's reply grants | one batch, those peers dropped | no peer left |
| the loss's re-sends | one protocol answered | every protocol answered |
| `App::read_old_feed_to_end` | one page, past the position | the end of the feed; a page that doesn't move past it (an error) |
| the feed's pages in a read, those looked through for the listed certificate included (`App::may_read_page`) | one page | the feed's end; `FEED_PAGES_PER_READ` pages, or the call's time budget once one is read |
| a received message's effect, on a conflict | one send of the effect, its records read again | applied; refused; `EFFECT_TRIES` conflicts, or a stale epoch (held for the next read) |
| a call the service answers with a timestamp to retry | one send | the retry's answer: one retry |
| the roster's pending removals, at a loss | one stored document, past its key | none left |

A `403 not_current` without a verified head to either directory read before the registration
at the next service (`read_before_registering` or `reregister`) counts as no entry there, and
the registration goes as the app's first call at that service (Dispatch wire 7.2). A refusal
with a verified head, or a refusal of the registration the app can't authenticate (a `403`
without a verified head), ends the read with that error, and the next read tries again, as
with a service that doesn't answer. Neither is a loop within a read.

Each "nothing to do here" answer is tested in the move and the loss loops, counting the
next service's directory reads: the read returns within two.

## Moves, recovery and push

`provider.rs` follows a cooperative move or a key change in place, and keeps that the app
isn't current any more; `recovery.rs` follows a provider loss and keeps the evidence for
uploads; `push.rs` holds the push registration. The peek (`peek.rs`) writes nothing.

| Key | Holds | Sensitive |
|---|---|---|
| `mv` | a move in progress: the signed freeze (none for a key change), the generation left, the step, the re-registration batch signed once | |
| `gens/<generation>` | a generation the app left: its origin and service key, and the last own `identity.json` taken there | |
| `loss` | a provider loss followed: the step, the old newest head, the cursor's time there, the declaration time, the new key's `n`, the batch of the current step, while the evidence upload has pages left the place it has reached (`evidence_sent`, a hash of all evidence up to there: when it matches no place any more, what the app held before it has changed, and the pages start over), the unverified items counted over the pages answered, the reply grants still to add back, every protocol's merged (at most `MAX_LOSS_REPLY_PEERS`, the first in key order) and how many past it were left out, shown in `RecoveryInfo::reply_peers_left_out`; and the original recipients in registration order and the number of their answers committed. Each answer advances that position with its writes. The last answer ends the step and clears the roster. A protocol added on restore receives no callback for this earlier loss | |
| `loss/list-input`, `loss/lists-pending` | The lost generation, destination, and descriptor of the immutable kept peers and denies. The pending value records the two acknowledged offsets and whether kept peers are owed. Each checked upload advances it in the same commit as the recovery step. A replacement list supplies current admission independently. | |
| `loss/list-remaining`, `loss/list-removed/lc/{kept,deny}/<pubky>` | Membership still recoverable from the original contribution and its individually observed removals. A complete signed list read after the last upload retires this fallback. | |
| `loss/list-observed`, `loss-list-parts/<bank>/<descriptor>/<list>/<page>` | Membership observed at the replacement and carried through restore is retired by its next complete read. The descriptors address bounded raw ID pages. The source, target and content hashes at `loss/list-staging` identify a resumable inactive bank. It becomes visible with the loss commit. | |
| `loss/list-restored` | `()`: the owed contribution came from a backup. When its upload is done, the host is told how many kept peers it sent that nothing verified, and the mark goes in that commit; otherwise a later loss counts its kept peers with no row as unverified. A list read after the upload, a loss and leaving remove it | |
| `loss/list-waits` | the device-clock time the owed list upload was refused for want of deny room. A read doesn't send it again for an hour after it, and `App::follow_provider` always does. It goes when the upload's entries change (an entry left out), when a removal of a deny entry is seen, when a renewed certificate is taken, when the upload is done, at a loss, and when leaving. A backup doesn't carry it, so a restored app tries once more | |
| `loss/list-held/lc/deny/<pubky>` | `()`: the copy's deny row for this peer is there only because the owed list upload carries it, which the new service's list read lacked. Leaving the entry out on a removal the feed shows, or one this app settled at the service, removes the row with the mark. Leaving it out with no removal at the service, as an app with `lists.read` alone does, keeps the row and notes a deny gap (`dgap`): the new service may hold the entry by now, from an upload not read yet or a page whose answer was lost, and the gap's list read keeps or removes the row. The row written again by a read or a write loses the mark. Each complete list read writes the marks again, and leaving removes them. A backup doesn't carry them, so after a restore such a row denies until the next list read | |
| `loss/list-left-out/{kept,deny}/<pubky>` | `()`: a kept peer or deny entry removed, by this app or by another whose change it saw, while a page of the owed list upload not yet accepted carried it; the pages leave it out, so the upload never undoes the removal. A backup carries these with the contribution, and a restore in place refuses a backup that lacks one the store holds. A list read after the upload, a loss and leaving remove them | |
| `loss-lists-finished` | The last generation whose final list submission received a checked answer. An older in-place restore cannot reopen that duty. | |
| `loss/opening` | the verified first identity document chained immediately after the recovery transition, replaced on a new loss and retained on a move | |
| `pending-roster/possible-members`, `pending-roster/removal/<version>` | while the opening is unavailable, the remaining possible original App IDs and the signed documents that first removed them. The opening keeps the documents it links to original members and clears the rest. A new loss clears both | |
| `loss/removed/<app>`, `loss/removal/<version>` | each original app explicitly removed and the signed successor at that version, shared by the apps it removed | |
| `retain-loss-uploads` | the host opted in to keeping the exact inputs of its ordinary loss evidence step | |
| `loss-checkpoint/<protocol>` | the protocol-local cutoff key registered by the host for future inventories. Retiring the protocol removes its registration. Each completed inventory keeps its original digests | |
| `loss-upload/<generation>/<body hash>/<details hash>` | an indexed inventory of one request of the evidence upload, the account, app, service key, signed loss generation and opening hash when known, with the checked result for that inventory | |
| `loss-data/<generation>/<hash>/<part>` | exact bytes of the ordinary upload or the record applications and omitted signed entries, indexed while pending and committed before sending; retained across later losses until the host releases this generation | sealed protocol data and signed entries |
| `ev/op/<hash>` | a kept `record.put` or claim entry, with its writer's certificate and its proof when held | |
| `ev/proof/<hash>` | a kept transition proof | |
| `lc/kept/<pubky>`, `lc/deny/<pubky>` | the app's copy of the kept peers and deny list, from the feed. A deny row is empty. A kept row is empty, or the byte 1 when a restore brought it back and nothing has verified it since; any other value reads as the byte 1: such a row doesn't admit, doesn't make a reply grant unneeded, and a cooperative move doesn't keep the peer again from it, while a provider loss still contributes it. A complete list read, a change to the peer's row in the feed or by this app, and a loss rewrite or remove it. A restore installs the backup's rows, marking every kept one, and on a restore in place keeps every deny row the store held. Rows of an earlier `lc/contact/` prefix have no reader: they are ignored, never removed, and a peer kept only there is no longer kept | |
| `lc/code/<hash>` | an invite code this app registered, from the feed | |
| `push` | the push setting: relay, device token, the service it is at, the push key, the handle, whether set, and any replacement in flight (requested rotation or relay change, or a restore's takeover that device sync can cancel); deleted by `App::unregister_push` or when the app stops being current | the device token |
| `push/devices` | the handles of the app's other devices and the push key they are bound to, from the host's device sync, merged into the handles this device sets | the handles |
| `gone` | the app isn't current any more, or its account is gone, and since when | |
| `display_read` | one original signed GET reserved for the host display transport, with the account, pinned service, generation, cursor and random receipt ID. The foreground holds own work until this installation receives its terminal outcome. The receipt and its service-health decision are released in the same commit. | |
| `service_health` | this installation's verified recovery notice and the first time and count of consecutive unanswered own requests. A qualifying notice and its duty commit together. An in-place restore at this service and generation preserves them. A fresh installation reads the service for itself. | |
| `erasing` | since when every try met an unsigned `404` and no published `identity.json`, the last try counted and how many were | |

- **A move** commits each step: `Seen` (the freeze verified and kept), `Read` (the old feed
  read to its end, its chain view saved), `Uploaded` (the evidence sent to the next
  service), `Switched` (`meta`, the cursor's generation, the chain view and the
  re-registration batch, in one commit), `Registered`; then `mv` goes. The old feed is read
  by its pages' `next`, apart from the verified chain position. Of the batches signed for
  the old generation, a pending receive key registration goes at the switch, since the
  newest key goes in the re-registration; `pending/record` is signed again. A kept
  `pending/effect` or `opq/<batch_id>` whose batch ID the old chain holds was applied: its
  outcome commits at the switch. Otherwise the effect goes, and its entry is read again;
  a kept `opq/` batch is signed again for the new generation, its bytes under a new wire
  batch ID, still kept under the ID it was first kept under. A
  frozen service's `410 moved` keeps them for the switch. A move the app never saw frozen,
  or a key change in place, didn't read the old feed to its end: its kept batches and
  effect stay unchanged and go again first, and the answer decides (original proofs or
  `409 conflict`: applied; `409 stale_generation`: signed again). Past 30 days less the
  clock tolerance from when it was kept, at the switch or at any later resend, or with no
  time kept, `409 stale_generation` decides nothing: a batch goes, reported as dropped,
  and an effect's entry is parked in the commit that drops the effect, never applied
  again, and the protocol is told (`EffectUncertain`).
- **A newer own `identity.json`** that names a later generation, a loss of the generation
  moved from, or another service than the freeze, supersedes a move or a loss at any step,
  a stuck one included: after a step fails at a service the app reads its `identity.json`
  from the Homeserver, gives the change up and follows the newer document.
- **A service that doesn't answer** (`service_health` holds an outage) may have been left for
  another one: a read of the feed asks the Homeserver for the own `identity.json` beside it,
  and follows a later generation if the read of the feed fails (Dispatch spec 12.6). When that
  document was last asked for, by any call, is held in memory only, so there is one such look
  every 10 minutes and one after a load.
- **A loss** starts in one commit, before any call: `meta`, a cursor and chain view from the
  start of the new sequence, `lc/lists_at` and `lc/too_large` removed, a fresh receive key with its registration batch, the
  registrations of the old service cleared, the kept writes judged against the old chain
  view as at a move (a kept batch holding an `attempt` goes instead of being signed
  again), `restore` (reconcile mode), and `loss`. Each step then commits as done; the
  protocol's re-send writes commit with their step, once. A registration another device
  of the app made first is adopted, and the record then goes alone. `pending/record` is
  signed again at the start, as at a move, and settles a record refused for a later one of
  another device. A protocol that answers
  the re-send step with an error leaves the loss at that step, to be asked again.
- **`gone`** stops every read; `push` goes with it. It is kept only once the newest verified
  own `identity.json` removes the app or doesn't list it, a `403 not_current` came while it
  lists the app with the certificate the app holds, or the account is erased: an unsigned
  `404` and no published `identity.json` at every try, counted at 5 tries at least 6 hours
  apart by the app's clock, which `erasing` times. Any answer the pinned service key signs, or a
  published `identity.json`, ends `erasing`. An erased account seen alive again, its
  `identity.json` published and listing the app, ends `gone`: its `push` setting is kept,
  no longer set, and the other devices' handles too; an app that isn't current drops both.

## Sending, admission, records and claims

| Key | Holds | Sensitive |
|---|---|---|
| `out/<msg_id>` | owed or permanently-refused outgoing message (deleted on acceptance or give-up): signed plaintext, sealed envelope (`apps_version`, checked content key), optional invite code (cleared on `403 not_admitted`), reply-grant owed flag, truncated last error (<= 512 bytes, omitted if over store size), `resend`, `envelope_sent`, `replay_until_ms` (see `## Rules for every change`; `envelope_sent` without `replay_until_ms` is corrupt), refusal timestamps and `UndeliverableReason` count (5 tries >= 7.5d apart over 30d, or 45d cap), attempt count, and `unreached` lane flag (`lane.rs`) | yes |
| `sent/<msg_id>` | accepted outgoing message (written atomically as `out/` deletes), kept 30 days (`SENT_RETENTION_MS`) from first acceptance for re-sends together with the earliest applicable `replay_until_ms` (cleared if first-try accepted after only verified refusals, see `## Rules for every change`) | yes |
| `outgone/<msg_id>` | give-up tombstone written with give-up duty or restore omission; causes `queue_stored` and re-sends to refuse (`WontDeliver::GivenUp`) for 30 days and while `out/`/`sent/` holds plaintext | |
| `outhold/<pubky>` | host recipient hold (`App::hold_queued` / `release_queued`); blocks delivery (including batch-queued messages) while replay deadlines still tick; backed up and kept in place (`App::withdraw_queued` gives up with `outgone/`) | |
| `outheld/<msg_id>` | protocol message hold (`App::hold_message` / `release_message`, kept apart from `outrheld/`); release may pass `ReplyGrantOnRelease::Withheld` (monotonically clears owed reply grant across `out/` and `opq/`). Deleted on terminal delivery commits (acceptance, refusal, give-up/withdrawal, batch drop) and leave; backed up as `held_messages` and kept in place (`App::withdraw_message` strips queued plaintext from `opq/` while keeping other batch work) | |
| `outrheld/<msg_id>` | restore hold (`App::restore_held_messages`, `AppEvent::MessagesHeldAtRestore`), written by `App::restore` for one-sided unheld deliveries and lifted only by `App::release_restore_hold` (with `ReplyGrantOnRelease`, leaving `outheld/` intact). Same terminal lifecycle as `outheld/`; backed up separately as `restore_held_messages` and kept in place | |
| `sentt/<time>/<msg_id>` | the time index for pruning sent messages | |
| `dir/<pubky>` | counterparty's signed directory (or stale stub if over value size), with Dispatch, generation, `identity.json` version, and staleness flag | |
| `rkn/<pubky>/<app_id>` | the highest receive key `n` seen for a counterparty's app | |
| `peer/<pubky>` | the version of the own `identity.json` a counterparty's Dispatch last named, and when the app last wrote there | |
| `peers_doc` | the own `identity.json` the deliveries to recent peers were last judged against, and the counterparties still owed it: each flush gives it to their lanes (`lane.rs`), and one whose delivery fails stays owed | |
| `lc/r/<base64url pubky>` | binary peer reply membership: schema byte, tag (`0` bare, `1` + 16B App ID, `2` + 32B invite hash; high bit `0x80` = unverified from restore), creation/observation/last-use BE `u64` ms. Cleared on provider loss; backed up with kept/deny lists when fitting (else deny-only or none). Legacy `lc/conv/` rows are ignored | |
| `lc/flag/<pubky>` | flagged sender copy from `GET /allow` (replaced atomically with `lc/kept/`, `lc/r/`, `lc/deny/`, `lc/code/`; never truncated, capped by `max_flags` = 1,000 default) | |
| `lc/list_position` | signed head of the last complete list applied to the copy of the lists, including an empty head: a kept, deny or reply change at or before it is covered by that read. A loss clears it; a restore installs the backup's. | |
| `lc/lists_at` | service time of last complete `GET /allow` snapshot; absent until populated, and cleared on restore, provider loss, `lists.read` renewal, `App::note_deny_gap`, or `list_read: false` gap (triggering a `dgap` + full refresh on next read) | |
| `lc/too_large` | service time of last oversized `GET /allow` (suppresses automatic `dgap` refreshes for `LISTS_TOO_LARGE_RETRY_MS`, 1 day; `allow_list()` still fetches; cleared on fitting refresh, provider change, restore, or `lists.read` renewal) | |
| `invite/<code_hash>` | the code of an invite code the app registered, to show it again | yes |
| `opq/<batch_id>` | signed pending batch keyed by initial ID (retaining `kept_ms`, base64 local writes, queued messages, and `cursor_seq` for record replacements) until answered or permanently refused (unsent `attempt` batches drop in reconcile mode, spec 12.4). Aggregate cap `MAX_KEPT_BATCHES_BYTES` (12 MiB) so provider changes carry them in one commit | the messages' |
| `opqm/<batch_id>` | index of a kept record replacement's `cursor_seq`, maintained with `opq/` to read furthest sent cursor without decoding batches | |
| `keptn` | monotonic creation counter (`queued_n`) ordering kept batch retries (ordinarily `KEPT_RESENDS_PER_WRITE` = 1 per write, or up to `KEPT_RESENDS_PER_READ` = 4 consecutive admission-only batches; `KEPT_RESENDS_PER_READ` = 4 per read; overflow returns `Refusal::KeptBatchesAhead`) | |
| `kb/<batch_id>` | terminal record of a settled/dropped `opq/` batch (app clock time, outcome, `msg_id`s, attempts) for `App::kept_batch`; pruned after `SENT_RETENTION_MS` (30 days) with `kbt/`, `kbm/`, `kba/` | |
| `kbt/<time>/<batch_id>` | the time index for forgetting those ends | |
| `kbm/<msg_id>` | index from `msg_id` to last kept batch (`App::delivery` `Kept`/`Failed`); deleted when delivery settles | |
| `kba/<claim_key>/<attempt_id>` | the batch kept last that carries this attempt, written in the commit that keeps it, for `App::kept_attempt` | |
| `colls` | registered collection/policy snapshot from last run; load additions set outside-feed `list_due` for affected protocols (spec 10.3); deleted on leave | |
| `list_due` | per-protocol owed collection listing (`(generation, seq)` or outside-feed, plus required `upload`/checkpoint cutoff position) set on join, restore, `missed`, chain checkpoint gap, widening certificate, new `colls`, capped `upload` (> `MAX_RECORD_MARKS`), or provider loss. Runs before retries/handoff (up to `LISTING_PAGES_PER_READ` = 8 pages/read, resuming via `list_at`); if a protocol lacks a scope key, fetches missing keys once, retries full-bundle request every `KEY_REQUEST_RETRY_MS` (1h) and own directory every `DOC_CACHE_MS`, reports `ListingWaitsForKey`, and gates only that protocol (via `order.rs`) while other protocols proceed. Exposed via `App::listing_owed` | |
| `told/<name>` | protocol `name`'s feed progress `(generation, seq)` (`order.rs`; absent at cursor), updated atomically with page/call/listing commits and reconciled at read start (`ProtocolOrder::settle_told`) ahead of first retained `owed/` or `list_due`. Must not exceed cursor/`chain.read_through`; deleted on leave | |
| `list_at` | in-progress pagination state for `list_due` / `App::list_collections` (cert, generation, finished collections, `since`, last key/policies); cleared on completion or new `list_due` obligation | |
| `listc/<collection>` | pagination state for an unfinished `App::list_collection` (one slot per collection name; reset if policies differ; deleted on completion or leave) | |
| `record_reader_renewal` | search cursor (service key, generation, listed cert, last feed position, wrapped flag, last verified chain item) while scanning for a signed renewal without advancing delivery cursor; deleted once offered or on leave | |
| `feed_at` | continuation position (and lowest held `seq`) when a read stops on `FEED_PAGES_PER_READ` / `AppConfig::call_budget_ms` or mid-read listing; cleared on feed end or cursor/generation change | |
| `rec/<key>` | held shared record write: 32-byte `blinded_key`, op/cert/proof, version/expected version, opened value or `Unreadable` (epoch) / `DoesNotOpen` (flagged) / `Refused` / `Unconfirmed`, service `applied` position, refused/competing write metadata (flagging rules), kept-over-delete signed delete (`taken`/`not_taken`/`unopened`), observation position, `gone` flag, and permanent-policy `live_in` generation (spec 10.3.1). Reopened via `reopen` when keys arrive | yes |
| `recc/<collection ID>/<key>` | collection index written atomically with `rec/<key>`: `live` flag, version, last-write time, read scope, value length (0 if unopened). Drives `App::movable` and listing omission checks (permanent = rollback, history = keep copy, pre-gap = `rcread/`) | |
| `rcare/<collection ID>/<key>` | index of records needing care (`App::records_needing_care`: unopened, unproved version, competing write, kept-over-delete, `rcdiv/`, plus history deletes awaiting files); maintained with `rec/`/`rcdiv/` and cleared on restore | |
| `rcare/<collection ID>` | count of `rcare/<collection ID>/` rows (absent when zero; mismatch is corrupt) | |
| `reopen` | flag set when a scope key arrives to reopen `Unreadable` records outside open page writes (up to `REOPEN_TRIES_PER_READ` = 2 per read, reporting `ReopeningOwed` on non-alarm failure, spec 3.5) | |
| `unconf/<key>` | a record whose followed refusal stayed unnamed because the Homeserver could not confirm the writer's standing: the refused write's `item_hash` and the own `identity.json` version held then. Re-read by key at the end of a full read (at most `RECORD_REREADS_PER_READ` per read) once `identity.json` is newer or confirmed by the latest Homeserver look (paced by `DOC_CACHE_MS`). Cleared when an answered read covering uploads settles or supersedes it (preserving it on older/overtaken writes and touching nothing on ordinary reads), when read absent by key, on missing read permission, when stale, or on leave/restore | |
| `recname/<key>` | the collection name of a record the app creates outside the protocol's collections, in a receive effect, until its write is answered | |
| `hw/<key>` | protocol's seen mark for a record, capped at `MAX_SEEN_MARK_BYTES` (256 KiB; oversized own writes refused, oversized peer/accepted own writes emit `RecordUncheckable`). Retained across deletes unless opt-in verified deletes (`mark_ends_at_delete`) clear it, until replaced, accounted for by a history file (spec 10.4), or cleared on leave (spec 8.2). Backups carry `seen_marks` best-effort in remaining restore commit room (dropping largest first, setting `seen_marks_incomplete` -> `AppEvent::SeenMarksIncomplete`, spec 12.4); own writes update marks without regression checking | the protocol's |
| `flag/<key>/<write>` | refused write keyed by signed item hash (version, writer, rule <= `MAX_REGRESSION_REASON_BYTES` = 256 B; capped at 8 per record, dropping lowest version first) | |
| `ocert/<app_id>/<cert_hash>` | a certificate of an own app, for checking its writes | |
| `claim/<claim_key>` | newest claim view, SETTLED proof, entry/read timestamps, protocol deadline, `deleted` flag (`ClaimPinDiffers`), plus `earlier` unresolved/duplicate summary across restarts/loss and replaced SETTLED retention metadata | |
| `clent/<claim_key>/<generation>/<step>` | signed claim entry and proof indexed by proof generation and step (retains lost-service entries for recovery uploads beside new generation's) | |
| `clloss` | generation ended by newest followed provider loss (`recovery_from`); absent before any loss | |
| `clseen/<claim_key>` | with `clloss`, newest generation showing the claim/view and `beside` state when a post-loss service diverges from a lost service's SETTLED view; removed with claim evidence | |
| `clstub` | flag set when feed passes an operation stub (`claims.read`) until active claims are marked in `clread/` (wire 7.5) | |
| `clread/<claim_key>` | claim marked for re-read after a stub (unfinished claims) or an `upload` transition (any held claim) (`claims.read`, wire 7.4.14, 7.5); when >= 5 are marked and read budget remains, it batches via claim list first, then reads up to `CLAIM_REREADS_PER_READ` (16) remaining marks oldest-first in the same read | |
| `rcread/<key>` | record marked for re-read by an `upload` transition (wire 7.4.14) or pre-gap listing omission, read oldest-first at read end (`RECORD_REREADS_PER_READ` = 16) once its protocol is level (`App::may_tell`) and removed on covering view/absence/scope refusal. Transitions exceeding `MAX_RECORD_MARKS` (1,000) total switch to `list_due` (gap omissions are unbounded) | |
| `rcdiv/<key>` | marks a record whose latest view showed `divergent` (written with `RecordDivergent`; `SharedRecord::divergent`); cleared on non-divergent view, newer write, provider loss, or restore | |
| `clcert/<app_id>` | listed claim-entry writer whose certificate is missing (bounded by app limit; stamped with checked doc version, fetched once per version from own directory at read end, removed once held or unlisted) | |
| `hist/<K>` | history `K` (spec 10.4): newest complete index root, latest `lost_before` (wire 3.14), or post-loss no-root generation; kept across in-place restore | |
| `histp/<K>/<page>` | opened index page of history `K` (written before its root; kept permanently if any file/key is absent from later roots); kept across in-place restore | |
| `histn/<K>` | active history-file write journal (file name, replaced/written root and page paths) for crash cleanup and orphan indexing; kept across in-place restore | |
| `histr/<collection ID>/<key>/<file>` | immutable local cache of record JSON from an opened/written history file (written before releasing copies/deleting; not backed up or uploaded); kept across in-place restore | |
| `histf/<K>/<file>` | presence, `whole` completeness, and `sealing` (epoch + nonce) metadata for cached `histr/` file rows (enables re-upload if Homeserver loses file, and clears accounted-for `hw/` marks); kept across in-place restore | |
| `clpage/<collection ID>/<after>` | readable membership from one bounded listing page, with its certificate, generation, sequence, next key and each shown write's application. The first page replaces the earlier pages. Omission applies only over this page's key range. | |
| `clwrite/<collection ID>/<key>` | a later feed write, own application or current record observation for this key. A completed feed read combines these observations with the listing that covers each key. An indeterminate member stays visible to the caller. Where it is a history record, the app can't say where that history's records are until it reads the record again (Dispatch spec 10.4). | |

Deleting the keys on a leave also removes `colls`, `record_reader_renewal`, `clpage/`, `clwrite/`,
`hist/`, `histp/`, `histn/`, `histr/`, `histf/`, `rec/`, `recc/`, `rcare/`, `hw/`, `recname/`,
`listc/`, `loss-upload/`, `loss-data/`, `loss/list-held/`, `loss-list-parts/`,
`loss/list-removed/`, `loss/list-left-out/` (and the single `loss/` keys `loss/list-restored`,
`loss/list-waits`, `loss/list-input`, `loss/list-remaining`, `loss/list-observed`,
`loss/lists-pending`, `loss-lists-finished`, `loss/list-staging`), `out/`, `sent/`, `sentt/`,
`outgone/`, `outhold/`, `outheld/`, `outrheld/`, `invite/`, `opq/` and `opqm/`, and the ends of
kept batches and their indexes (`kb/`, `kbt/`, `kbm/`, `kba/`): a left app flushes no outbox, so
nothing would prune them after. A restore replaces the namespace, these keys included, but
for the `out/` records and `hw/` marks its backup carries, and sets `list_due`. In place it leaves `out/`,
`sent/`, `sentt/`, `outgone/`, `holdend/`, `hist/`, `histp/`, `histn/`, `histr/` and `histf/` as they are, but for the rows of them that don't read. `rec/`, `clent/` and `claim/` hold the evidence of the shared state that
uploads carry (`App::shared_evidence`).

## What the app owes its protocol: restores and provider changes

### Delivering and retrying a call

Before the first callback, the app saves the call under `owed/` with every registered
protocol in `to`. For an ordinary feed-item callback, `hand_call` also writes
`asked/<seq>` and any listing or held-cursor obligation in that commit. A missed notice about a higher held cursor uses
`owed/<generation>/<seq>/<held>` so separate reports at one position can each complete.

Each owner commits its local writes, its position (`told/<name>`) and its removal from
`to` together. The last owner's commit removes the call. If an owner returns more than
`MAX_STEP_LOCAL_BYTES`, the app saves a `LocalWritesRefused` duty for that owner and
completes its part without applying its writes. An owner that returns an error or cannot
yet take the call stays in `to`. `App::owed_protocol_calls` counts the retained calls.

At the start of a read the app retries eligible calls in feed order. A protocol must
have reached the preceding item and completed listings due at or before the call.
Its later messages and collection writes wait, later calls stay queued, and records
marked by an upload stay in `rcread/`. Other owners can continue. If all owners are
waiting, the page stops. See `App::may_tell` in [order.rs](order.rs).

A resend or missed-entries call behind the cursor runs before those at the cursor,
even if a restored layer previously saw later items. For a call ahead in the current
sequence, the read delivers intervening items to its owners first. It skips the
retained item's original notification and retries the call on a subsequent read. If all
owners finish an ordinary feed item's call before the shared cursor catches up,
`asked/<seq>` prevents a duplicate callback. Synthetic higher-held-cursor notices
leave this marker available for the ordinary item.

### Deny list changes and gaps

A retained deny list change stops the feed for all protocols at its item.
All remaining owners must be ready before the app starts or resumes their callbacks.
Individual owners' local writes can survive a crash. The shared copy in `lc/deny/`
changes in the last owner's commit. If the app has lost `lists.read`, it applies a
verified change to its copy without invoking the callbacks.

If the writer's certificate lookup is temporarily unavailable, `DenyUnverified` keeps
the signed operation with the change. A later read retries the check. A temporary
failure keeps the barrier in place. A change proved invalid is removed and reported
as `DenyListChangeRefused`. If earlier history prevents verification, the app
discards the change. If it still holds `lists.read`, it records a deny list gap
(`dgap`) so owners can use the full list.

A retained change behind the cursor, including one from a sequence a provider loss
ended, could overwrite newer state. The app removes the change. If it still holds
`lists.read`, the same commit records a gap at the cursor. It first checks any
`DenyUnverified` operation as above. A
gap waits for every owner's outstanding work through its position. All owners receive
the same full list in a successful pass. If an owner fails, all receive the gap again.
A verified but unreadable answer gives them `list_read = false`. After a complete pass
the app clears the old baseline and attempts to save the list from the same answer.

### What a backup and restore carry

Once list recovery has finished, both backups carry the original loss window,
the protocol answers already committed and the remaining reply grants.
A pending reply grant batch keeps its signed bytes. After restore the client
asks only the remaining original recipients and submits the remaining reply grants.
A newly registered protocol first participates in the next loss.
The layered backup carries each protocol's local writes beside these answers.
An oversized answer keeps its unacknowledged refusal for that protocol. A restore
in place refuses an older snapshot of the same loss or a pre-loss backup while
answers or reply grants remain outstanding. Once those steps finish, a backup
from the lost generation can follow recovery from its own protocol state.

Both `App::backup` and `App::backup_layered` include outstanding resend and missed-entries
calls in `AppBackup::owed`, keyed by the suffix after `owed/` and with their remaining
owners. A backup omits deny list calls and `dgap`. Every restore with `lists.read`
records a new gap for all registered protocols at the restored cursor. Retained calls
through the cursor run before that gap. Calls ahead wait for their feed items.

Restore installs each protocol's layer, or clears its state if there is no layer.
It keeps valid backed-up calls for the registered owners they still name.

Both backups carry every duty event the protocols haven't acknowledged
(`AppBackup::duties`), with its owners, but the ones of the installation's own standing,
which the restored app learns again from its service: `RecoveryRequired`,
`RecoveryNoticeCleared`, `AccountGone` and a deny list gap's `LocalWritesRefused`.
`StoredEntryDropped` travels with the custody it reports, in the waiting entries. A duty
that doesn't read is counted (`duties_left_behind`). Every restore keeps each carried duty
for the protocols it registers, under a new ID on an empty store, and counts the rest in
`RestoreLeftBehind`. Delivery is at least once: a duty acknowledged after the backup was
taken comes back with each restore of that backup. Every backup is checked as a restore
onto an empty store before it is returned, so each one it hands out installs on a new
device; one whose duties don't fit that commit is refused with `Refusal::DutiesTooLarge`.

An in-place restore also carries the store's unacknowledged duties and retained calls in
the same commit that replaces the namespace.

- A resend present in both snapshots uses the store's value and the union of the
  remaining owners. An owner that answered after backup must answer again if restore
  replaced those writes. A store-only resend past the backup cursor is owed to every
  registered protocol. For an app holding `lists.read`, whole retained deny list calls with
  valid owners from the replaced store are dropped rather than carried, because restore owes
  a fresh deny list gap at the backup's position and the feed hands over later changes;
  without `lists.read`, valid deny calls stay carried for copy-only list updates.
- A missed notice keeps the authenticated time of the original page, including zero.
  Restore uses the installed layer's progress to decide which owners still need the
  notice. An owner named by the backup gets its backed-up notice. An independently
  retained owner keeps its own time. A higher held cursor can require a new notice.
- An in-place restore preserves the store's duty epoch (`dutye`) and redelivers
  unacknowledged duties (`duty/<id>`) with their existing IDs to their remaining
  registered owners. A duty the backup carries too is kept once, owed to the union of the
  store's and the backup's owners: an owner that acknowledged it after the backup is owed
  it again, as its layer went back to the backup's. `RegisteredElsewhere` of the store isn't
  kept: the restored app meets a registration after the backup again and tells it, and the
  backup carries the notice of an earlier one. The next counter (`dutyn`) is at least the stored counter and one
  past the highest carried duty counter. A wipe or a restore to another empty store
  starts a fresh random epoch at the first counter. `App::ack_events` rejects an ID
  from another epoch without acknowledging any duties.

### Invalid entries and size limits

A read validates the complete retained-call set before invoking callbacks. A bad
position, an invalid call for that position, an empty owner list, an unknown or
repeated owner, or a `DenyUnverified` operation that fails to parse or differs from the stored change
returns `StoreError::Corrupt`. The read leaves the calls in place.

Restore filters owners to its registered roster. It skips malformed retained calls,
calls or duties with no remaining owner, and a deny list call supplied in
`AppBackup::owed`. `RestoreLeftBehind` reports the counts of discarded calls and duties,
and of the unsigned record edits held aside that didn't read or fit the roster.
An in-place restore can count an ordinary duty whose value cannot be decoded. If
the epoch or counter is damaged, restore keeps readable duties under a new epoch. Retry
a transient store read failure.

If the backup fits the 32 MiB commit limit on its own, built onto an empty store, but
not beside what the store holds of the earlier installation, `Refusal::CarriedTooLarge`
reports how many duties and calls the store would add beyond the backup's own. The rest
of what a restore in place keeps is carried too, and isn't counted (such as deny entries beyond the backup's, recipient and message holds, deletion observations, put-back holds, kept record replacements and a refused certificate),
so both counts can be zero. The store stays intact. Acknowledge duties already handled or let protocols answer
pending calls, then retry. Restoring to an empty store uses only the backup. A backup
that exceeds the limit on its own returns `StoreError::TooLarge`. `App::backup_layered`
checks that the backup itself fits.

### Across provider changes

Moves, key changes and provider loss preserve outstanding duties and calls.
`App::feed_order` orders the current sequence by `seq` even across generations.
Calls from a sequence ended by loss come first, ordered by `(generation, seq)`. The
loss's deny list gap follows them. A call from a generation beyond the newest own
`identity.json` waits until the app follows it.

A resend call identifies the sender and acceptance interval. The counterparty can
answer at the current service. A missed-entries call identifies the original feed
position even after loss. A loss can also request resends that were already pending.
The receiver deduplicates them by `msg_id` (Dispatch spec 11).
