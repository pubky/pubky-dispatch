# App state in the store

The app layer keeps all of one app's durable state in the host's `StateStore`, namespace
`client/<app_id>` (the App ID in z-base-32). One record per key; no blob is rewritten whole.
Every value is `{"v":7,"d":<record>}` (`SCHEMA_VERSION`): any other `v` is corrupt. Two
kinds of list membership rows are the exceptions: `lc/kept/` and `lc/deny/` hold an empty
value, the key alone being the fact, but for a restored kept row's one-byte mark, and `lc/r/` holds the binary observation its row gives. A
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
  the wipe that leaves the ten prefixes, these four, `holdend/`, `hist/`, `histp/`, `histn/`,
  `histr/` and `histf/`, is every other prefix spelled out, about 235 KiB of deletes (`Tx::delete_all_but`).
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
- **A protocol batch can mark its first local keep.** `OpBatch::keep_id_at` stores the stable 16-byte ID under its own local key in the transaction that first records `opq/`. A batch can name several keys: the ID is stored at all of them in that transaction, or, with one of them in use, the batch is refused and nothing is stored. Ordinary retries keep that ID. A batch resealed after a definitive stale-epoch refusal replaces its earlier markers in the new batch’s first commit. The protocol can delete its markers with the applied batch’s local writes. Its backup layer determines which outstanding markers survive a restore.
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
| `cert/renewal` | a signed renewed certificate and its `cert.put` feed position, until the app takes or refuses it. A feed or directory position that lists the held certificate is saved with the listing identity, so reopening before adoption preserves the order of the widened record listing. A listed certificate the app holds no `cert.put` for, a renewal another device took whose `cert.put` the feed showed only as a stub once that device's record carried it, is taken at a read's start from the own record in the directory, under the renewal checks, as after a restore; a look that doesn't find it, or fails, is made again at most every `DOC_CACHE_MS` (10 minutes, in memory) while the listing lasts, and the read goes on; a `403 not_current` refusal of the app's record write makes the next read look at once. A take keeps a later renewal held from `cert.put` that renews the certificate taken; a record change kept under the earlier certificate is signed anew under the taken one, later than both, and delivered; the taken record is noted as accepted (`record/accepted`) and the published copy checked against it. A certificate the app's protocols can't run with, one holding a scope root no registered protocol owns or one a protocol's `check_own_certificate` refuses, is never taken, by any of these paths: the app keeps presenting the one it holds, so it still loads, and the held renewal that is it goes, with `CertificateRefused` (a duty event, for every protocol, naming the root or the protocol) and `cert/refused` in one commit | |
| `cert/evidence` | one replaced certificate of this app with `claims.write`, bounding certificate history to a single slot. Every adoption stores the latest replaced qualifying certificate, including before any claim evidence arrives; an adoption without that permission leaves the previous qualifying certificate in place. The slot is not pruned merely because no current claim evidence remains. Both backup forms carry it optionally as `cert_evidence`, absent in older backups. A restore verifies its identity signature, App ID, signing and bundle keys and `claims.write`; a fresh restore installs it. On the same installation the backup and live slots merge by `issued_at`, with an absent backup slot leaving the live one in place, so an older backup cannot erase a newer live certificate | |
| `cert/refused` | the hash of the newest renewed certificate refused as above: a read that finds it again, in the own record another device put, refuses it without a second event; deleted in the commit that takes a certificate. While the own `identity.json` lists it, no record is signed or sent under the certificate the app presents (the Dispatch refuses it): a change is refused with `Refusal::NotNow`, and a kept record or this run's unsigned edits wait. Read with the state at a load; one that doesn't read names nothing. A backup carries it (`AppBackup::cert_refused`) with its `CertificateRefused`, and a restore puts it back; in place, the store's own mark wins | |
| `record` | the app record the service holds or is being given (signed) | |
| `naming` | the identity's stable naming key (Dispatch spec 3.5) | yes |
| `naming-part` | an identity-signed key-bundle part sealed to this app, kept at join or restore and carried by both backup forms as `naming_part` (Dispatch wire 3.5, 7.4.11) | yes |
| `scope/<epoch>/<scope>` | one scope key | yes |
| `bundle` | `keys_through`, and when a full bundle was requested (the service's `requested` time), until no key is missing or the feed shows a part stored at or after that time, which asks again for a key still missing: at most once per such part (Dispatch wire 7.4.11). While it is requested, an entry that waits for a key fetches nothing: the answer comes as a part the feed shows. A backup carries it and a restore drops it, so the restored app's first read fetches and asks once if a key is still missing. So does the commit that takes a certificate, since the parts made for it can be read from then on. While a key is missing and none is requested, the service is given no later cursor, which would let it drop those parts | |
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
| `parked/<id>` | an entry stored locally and passed, keyed by its local ID, which never changes: the `seq` and generation it was read at, the opened plaintext, sender, certificate, acceptance time, original observed receipt, reason (waiting for protocol admission, an unverifiable sender, tried again once that sender's `identity.json` was read and then before the others, a quota or a store failure of the receive step, tried again; a scope key the receive step waits for, with its data epoch (`AwaitingKey`) and how many scope keys the app held when its step last ran (`keys_at`), tried again only once the app holds every key of that epoch its certificate is given and holds another number of keys than then, so a key the certificate is never given runs its step again only when a key comes; one whose step waits again for the same epoch stays stored as it is, its count brought up to date, with no event; one whose step ran while a reopening was owed (`reopen`), such as after a key its page or its own fetch took, keeps no count; none is tried while a reopening is owed, which its step may read, so its count stays and it is due once the reopening is done: at the retries at the start of a read, or, for one a fetch later in the read brought the keys of, at the end of a read that doesn't stop and owes no listing, at most `PARKED_RETRIES_PER_READ` there, so one whose key never comes costs a read nothing; an effect refused for good, over one batch, too large for the store to keep or commit, carrying an operation the app layer builds itself, or kept past the window in which its resend tells whether it was applied, not tried again; one the host released after such a window, `Released`, tried again). The host forgets any one (`App::forget_parked`) while no unacknowledged duty event names it or another entry stored for its message, and no kept effect (`pending/effect`) is one of theirs: in one commit with those entries, their `sretry/` counts and, unless none of them had its sender's standing checked and read as a message, its processed pair if none is kept, so a re-send stays a duplicate. Or the host releases an uncertain one (`App::release_parked`), in one commit that removes its processed pair, and marks it `released`, which it keeps whatever it is stored for again, through a backup and a restore, so each later run is handed over as released; a run of it that ends as a duplicate keeps a `ReleasedDuplicate` duty event. Entries stored as `Unverifiable`, `AwaitingKey` or `AwaitingAdmission` share one pool. Bounds include each incoming input atomically, run locally before every read even when halted, before a layered backup, and during restore installation (Dispatch spec 8.2): kept at most `MAX_UNVERIFIED_AGE_MS` (21 days) from acceptance on the highest verified service time, `MAX_UNVERIFIED_PER_SENDER` (64) per sender identity and `MAX_UNVERIFIED_TOTAL` (128) in all; one past a bound goes, accepted earliest, of its sender or, for the total, of the identity holding the most (of those holding as many, the one whose newest entry is newest), with its `sretry/` count and a `StoredEntryDropped` duty event in the same commit, at most `UNVERIFIED_DROPS_PER_COMMIT` (64) per upkeep commit; an incoming selection is indivisible. The entry a kept effect (`pending/effect`) belongs to is neither counted nor dropped until the effect settles. Entries stored for other reasons aren't counted | yes |
| `asked/<seq>` | A retained or completed callback for this feed item. True identifies a missed notice. A layered backup carries still-unpassed missed positions with the owners' local effects. | |
| `parkn` | where the retries of entries stored locally stand in their round: its number and the next local ID. The round covers the entries stored in an earlier round, each `parked/` record naming the round it was stored in; each read tries at most `PARKED_RETRIES_PER_READ`, in local ID order, and an entry stored later waits for the next round, so every entry is tried within two rounds | |
| `parkid` | the local ID the next entry stored locally takes: it only goes up, and is never below one past the highest `parked/` key, so no ID is used twice in one store. A backup carries it; a restore starts past the backup's, the one of the store it restores in place (past that store's `parked/` and `sretry/` keys when its counter doesn't read), and every ID a carried duty event names | |
| `retell` | after a restore that brought back entries stored for good: the next local ID to tell the protocol of again and the end of the restored IDs (Dispatch spec 12.4). Each step after the restore's commit keeps a `Parked` duty event for at most 64 of them not already named by a kept duty event, and moves the next ID past them in the same commit; the last step deletes it. A read finishes what a crash left | |
| `owed/<generation>/<seq>` | A pending resend, missed-entries or deny list change callback. `to` lists the protocols whose responses still need to commit. The last owner's commit removes the entry. See [callback delivery, restore and provider changes](#what-the-app-owes-its-protocol-restores-and-provider-changes). | |
| `dgap` | a gap in the deny list's history not told to every protocol yet (after a checkpoint past the cursor, a provider loss, a change whose writer the directory no longer lists, an upload transition that added to the lists after the complete list read, a deny entry an app with `lists.read` alone leaves out of a loss's owed upload while the copy holds its row for the upload (`loss/list-held/`), a restore, which notes one at the restored cursor in its own commit, whatever the backup held, after the namespace's delete takes the store's `dgap`, or a copy of the lists not known complete, as after a join, a renewal that added `lists.read` or a gap told without the list (`App::refresh_lists_if_owed`), or `App::allow_list`, which commits it on its own before it replaces the copy): the position the history is complete through, the earliest owed, and the protocols it is owed to (`to`), always every registered protocol, written with `lc/lists_at` deleted, by a restore with the namespace's delete, by every other writer in the same commit (`App::note_deny_gap`). Every protocol takes deny list changes and gaps, so a gap noted is owed to every registered protocol, also to one that took a gap still owed to another. Told after the owed calls, with one list answer for the whole pass: the lists read for it, or for the gap `App::allow_list` noted that call's own answer, kept in memory only and used once, while `lc/lists_at` and the copy's deny rows are still that answer's and its head is at or past the newest head seen and the verified chain (`App::take_own_lists`). Each protocol response goes in its own commit (`Protocol::deny_list_gap`); the gap remains owed to all throughout intermediate commits, so an interrupted pass starts again for all from a fresh answer; one that fails keeps it owed to every one of them, those told too, and the read holds, so the tell that takes the copy hands each protocol the list the copy is taken from; the final successful callback commit deletes it and, unless it told `App::allow_list`'s own answer, which the copy already is, invalidates `lc/lists_at`, and the copy of the lists is then taken from the same answer, best effort. Only that replacement can mark the baseline complete; a failed replacement leaves it unknown after reload. A gap owed to no protocol, or to one not registered, is a corrupt store. Whenever the copy is taken whole from a list read, every protocol gets that list as a gap: `App::allow_list`'s copy is followed by its gap's tell, from the same answer, or from lists read anew, which the copy is then taken from again. An answer that verifies but can't be read tells it without the list (`list_read` false): the commit in which every protocol takes it deletes `lc/lists_at` as well, so the next read owes a gap again: such a protocol is told `list_read` false at each read for as long as the answer can't be read. While it is owed the read hands nothing. It waits, and the read holds, while a call or a listing from at or before it, or a listing owed outside the feed, is kept for a protocol it is owed to; a protocol told less with nothing kept isn't waited for, since the feed isn't read meanwhile. After a checkpoint past the cursor its position is the last chain item verified before the gap, or the furthest any protocol was told if that is earlier. Every gap noted is told, also at a position a gap was told at before, whose list may predate what the new one covers; a gap told again hands each protocol the full list again, which sets the same state | |
| `departed/<app_id>` | another own app's departure verified in the chain, and its time | |
| `join` | the join step: the registration batch while it is owed, then `Registered` until the app asked for the key bundle parts stored before that registration and took those for its certificate, which its first read does; no cursor moves until then (Dispatch spec 3.5). The registration ends with its answer, or in the commit that follows a later generation, whose registration replaces it (Dispatch spec 12.5 step 4, 12.6 step 1) | |
| `pending/effect` | a received message's effect batch and its outcome writes, the keys of the processed pairs its step forgets (`forget`) among them, with the deadlines of the claims it writes, and the opened entry, to store it locally if the batch outlives the batch ID window; its local writes are kept in base64 (`kept_local`) | yes |
| `pending/record` | the `app.put` batch of a record no service has accepted yet: deleted in the commit that notes that record as accepted (`record/accepted`), whichever batch carried it, or that takes a later record of the app in its place, and signed again in the commit that follows a later generation. A registration there carries the record too; refused, it leaves this batch to the next read | |
| `pending/publish` | a publication is owed, for an app that publishes its record: written with `record/accepted`, and by a check that found the Homeserver copy missing or different when the repair's write failed, or when the copy is missing on an app whose devices share its keys and the call hasn't shown the app current (written back only once the Dispatch has: in a read, after its feed, or right after the Dispatch accepts the app's `app.put`); gone once the Homeserver copy is the newest accepted record, or a later one of the app's, which is never written over. While it is held every read tries the publication once, without waiting out `PUBLISHED_CHECK_MS`: right after a delivery the Dispatch accepted at the read's start, or else after its feed, once the feed shows the app current; a read whose owed listing waits for a key reads no feed, and publishes as a call outside a read does. A check counts against the interval only once what it found is committed | |
| `record/accepted` | the newest record the Dispatch accepted from the app, the one a publication writes: written in the commit that records an accepted `app.put` (a delivery, the join's registration, a re-registration at a new service), and never from a refused one. A `409 conflict` naming no record is an acceptance only when the Dispatch's directory shows it holds the very record; one whose directory shows a later record of the app, another device's, drops `pending/record` as superseded and, when the later record carries the certificate the app presents, takes it here and as `record`, in the same commit: the app's next record builds on it, so the dropped body is never signed again. One carrying a renewal another device took that the newest `identity.json` lists is first taken with that certificate, as after a restore, and then so; one under any other certificate, which only a faulty Dispatch shows, is never taken: `pending/record` is dropped alone. A backup carries it apart from `record`, which may hold a record whose `app.put` was refused or never answered, and a restore takes it from there, never from `record` (none from a backup without it); the record held then goes to the Dispatch only with the next change, signed anew, and is never published before the Dispatch accepts it. A provider loss deletes it until the new service accepts the re-registration | |
| `alarm` | the alarm that stopped the app, deleted in the commit that follows a later generation | |
| `pause` | the pause of a copy another copy of the app took over from: the number of the key that copy registered and when this one learned of it (`Pause`), written with the duty event that tells the host, in the commit of the page or answer that showed it. A `leave` the service hasn't answered goes in the same commit. No call ends the pause but a restore, whose commit deletes the namespace. A load reads it before any request. Whether the app looked at its own directory entry since the load isn't kept: each load looks again (Dispatch spec 3.6) | |
| `restore` | after a restore: the backup's highest `n`, whether its own key is still to register (`key_open`: until the service answers that registration or the feed shows it, every registration the app doesn't know is its own), whether a read took the app's own directory entry since (`key_checked`), whether that entry showed a key of the backup (`key_current`, for the held cursor's verdict). While it is present the app is in reconcile mode; it goes when reconciliation ends with the restore's checks done (its key registered, and `rpage` gone), and no registration is judged by the restore rule after. No protocol can end reconciliation before then. Before the key check the app reads its directory: it takes the own `identity.json` there if newer than the backup's, and the certificate that lists from its own record, under the renewal checks, so a renewal another device of the app took since, whose `cert.put` is a stub by then, is taken at the first read | |
| `hcur` | the last restore's check of the cursor the service holds (Dispatch spec 12.4 "The held cursor"): the backup's committed position, when the restore ran, and the verdict (`HeldCursor`), settled at the first page that isn't a frozen service's read once the own `identity.json` was confirmed after the restore, `Unknown` at once if a batch is sent first whose cursor move goes past the backup's position or isn't, with it, of the current sequence; written in the restore's commit and in one before the settling page's items are handled, and deleted with `restore` when reconciliation ends with the restore's checks done. A clean verdict turns ahead when a later page reports a cursor ahead of the furthest position the app committed or sent, for an app whose devices don't share its cursor, and reads unknown once the backup's generation is no longer of the current sequence | |
| `rfrom` | the hash of the backup the store was restored from last, over its bytes, in base64url: written by every restore in its one commit, absent in a store no restore wrote, and carried by no backup. `App::restore` of the same backup goes on with the store as it is, as `App::already_restored` says, when the app isn't paused, stopped on an alarm, left or gone, every record of the namespace and every duty event and owed call read, and the load succeeds; else it restores (Dispatch spec 12.4). `App::restore_from_store` always restores | |
| `rpage` | after a restore, until a read reached the end of the feed with the restore's own key registered: written in the restore's commit, deleted in the commit of the first page that shows nothing more to follow and is processed to its end (not stopped, nor cut short by a listing or the call's budget). That commit also keeps the one duty event that tells the host of the first of them. Every registration the restore takes lies before that end, so each was met, and the chain decided the continuity from the backup's position, which it leaves open only on a page with more to follow (Dispatch spec 8.3, 12.4 step 2.4). While it is held the restore's checks aren't done, so `App::end_reconcile_for` refuses. | |
| `hgap` | The sequence and highest held cursor handed to the protocols as a missed notice. A layered backup installs this progress with their effects. Each still-owed higher report at the same comparison position has a separate `owed/<generation>/<seq>/<held>` entry. | |
| `leave` | a leave in progress or done, committed before a publishing app deletes its Homeserver record: from then on nothing is published, across a restart too. A two-step leave calls `leave` only once the delete is made; an immediate leave calls it whatever the delete's outcome, the call's mode deciding, so also after a two-step leave whose delete failed | |
| `service_time` | the highest comparable service time verified, its key, and the optional offset from the latest stamped answer | |
| `protos` | the registered protocol names, written by a join, a restore or `App::retire_protocol`. Retirement commits the smaller roster, removal of the outgoing owner's feed position and expiry policy, and any signed app record owed for its advertised kinds together. A load checks the complete stored roster before writing | |
| `p/<name>/...` | the local state of the protocol `name` (`LocalWrite`): every write a protocol hands over, through a callback, a batch (`OpBatch::for_protocol`), `App::protocol_commit` or `App::forget_processed`, is qualified where it enters the app, and kept so in `pending/effect` and `opq/`, so one protocol's writes, a `DeletePrefix` of its whole key space included, never reach another's | the protocol's |
| `rcd` | the protocols that ended the reconcile mode under way (`App::end_reconcile_for`); the mode ends, and `rcd` goes, when the last registered protocol ends it. `App::end_reconcile_for` writes nothing and refuses (`Refusal::NotNow`) while the last restore's checks aren't done: its own key isn't registered, or `rpage` is held, as until a read reaches the end of the feed. An unverified continuity (`chain_gap`) holds nothing: the last protocol's call ends it with the mode, in the same commit. Deleted in every commit that starts the mode: a restore (with the namespace), the commit that starts a provider loss, and the read's commit that continues from a checkpoint with continuity unverified, so every protocol reconciles again | |
| `rexp` | each registered protocol's expiry policy: `Never`, `At` a writable absolute time, or `Lifetime` a positive duration. Absolute deadlines remain fixed; each new record resolves lifetimes from its exact `updated_at`, capped by the current identity's `record_max_age`, and signs the earliest finite expiry. The policy map, record and pending `app.put` commit together. An exact retry keeps its bytes; conflict and certificate re-signing resolve policies again. An unchanged lifetime setter preserves policy and finishes delivery: accepted and pending records keep their bytes, while an unaccepted restored record is signed anew with the saved policies. Removal clears that protocol's policy. A renewal the app takes signs each member with the ask its protocol gives with it (`Protocol::member_for`), in the commit that takes the certificate, and no ask for a member removed; a record taken as it is from another device clears the asks of members absent from it. An unusable sibling policy refuses signing. A policy-only renewal keeps the valid caller's ask; a member setter instead keeps its requested member and ask atomically in `rmem` and `rexp`, so protocols can each replace or withdraw their members in turn. A backup carries the policies (`record_expiries`); restore validates owner, bounds and unique owner names before replacement (Dispatch spec 4.2, wire 3.2) | |
| `rmem` | unsigned member edits, at most one per registered protocol. A present null removes the member; an absent name leaves it unchanged. Each edit has an explicit policy in `rexp`, written in the same commit. The optional `_changes` member keeps requested accepts, each edited owner's previous policy and whether it requested a renewal even with the same body. A verified time read of the same run can finish these changes. Only the run that saved them signs them: a load moves the row to `rheld/` and `rhelda`, puts each edited owner's previous policy back in `rexp`, and keeps `RecordEditsHeld` for the owners in the same commit. When a draft's own deadline has passed, the read restores its previous policy and reports the refusal once. Every member edit is written with the policy it changes: a row with a member and no policy for it is corrupt. The map is bounded by the operation byte cap, and each setter checks the resulting record's JSON and minimum operation size before retaining it. Every signature checks the exact resolved finite or null expiry against the operation cap; a lapsed sibling's future expiry is not invented for the unsigned check. Every local signature applies the edits, including after a record conflict, before a renewed certificate's protocol callbacks, and during retirement of another owner. The record and pending `app.put` commit deletes applied edits; an unanswered delivery then retries the exact signed bytes. The desired-state accessor reports pending edits separately from the held signed record and publication result. Backups carry them as `record_members`, with `_changes` as `record_changes`, and under them what `rheld/` holds, in the same form; a restore validates owners, unique names, matching policies, form and size, each edit on its own, and installs them in `rheld/`, never here. A restore in place holds the store's own aside over the backup's, and keeps the store's own held record, with its `rexp`, as the base when it is newer than the backup's under the same certificate. After a restore no record is changed, signed or published until the first read took the directory's record of the app as the base, when it verifies under the certificate presented and is newer or another body at the same time, and finished the restore's key check (`App::record_base_known`, `App::take_published_base`). A newer local signature establishes newer intent independently of delivery; it is not called publication. Retirement waits for the retiring owner's edit to be signed (Dispatch spec 4.2, 12.4) | |
| `rheld/<protocol>` | the unsigned record edit of a registered protocol held aside at a load or restore: the member asked or its removal, the expiry policy asked, and whether a renewal was asked. One key a protocol, so each is read, written and cleared alone, and each is written once: a load's hold writes only what it newly holds. No signing code reads it: the protocol reads its entry (`App::held_record_edit`), submits it again with the ordinary setter, and clears it (`App::clear_held_record_edit`), the only call that deletes it; a later unsigned edit of the same protocol held aside replaces it, and a protocol isn't retired while it has one. Written by a load, from `rmem`, with `RecordEditsHeld` in the same commit for the entries the store didn't hold already; an edit of a protocol not registered at that load is kept under its key, untold. Written by every restore, from the backup's unsigned edits and, in place, the store's own over them, with one `RecordEditsHeld` in the same commit for all it holds, in place of those the store kept. Read and carried only as fits now: entries of registered protocols that decode and that one record takes. One that doesn't is skipped by a load, a backup and a restore, never their error; its own read fails with `InvalidData`, and its clearing deletes the key undecoded. A restore counts the entries it leaves behind, the store's and its `rmem`'s, in `RestoreLeftBehind`. Carried by a backup as unsigned edits (Dispatch spec 4.2) | |
| `mchgo` | the member changes the read after a load took out of the feed's order (`OwedMemberChanges`): the record taken and the protocols owed its change, one name a protocol, written in the commit that takes the record and told at that record's feed item or at the feed's end ("The base after a load"); a retirement drops its protocol's name, a backup carries no row, and a restore drops it | |
| `rhelda` | the accepted kinds an unsigned edit asked, held aside as `rheld/` holds a member's: read as those a registered protocol owns (`App::held_accepts`), cleared by `App::clear_held_accepts`, told and carried with the members | |
| `rbase` | after a restore, or at the read after a load ("The base after a load"), why a read didn't take the record the Dispatch holds for the app as the base the next record builds on (`RecordBaseCause`): its entry doesn't verify, or the record is under a renewal the app refused or under another certificate. Written with `RecordBaseUnread` when the cause is new or changes; deleted once a read takes a base, and only then: going on over an entry that doesn't verify (`rentry`, `App::go_on_from_held_record`) passes the gates and leaves the row. While it is present and not passed, every change of the record and every publication is refused (`Refusal::NotNow`), no renewal is taken but one built over a record under a later certificate with the app's keys. While it is present at all, each read reads the directory again. A load with the row present, not passed, and no `RecordBaseUnread` of its cause pending tells it again. Kept apart from `restore`, which reconciliation's end removes; not carried by a backup: every restore reads its base anew | |
| `rentry` | the app's own directory entry didn't verify, and none that does was read since (`UnreadEntry`): the kid of the newest receive key held when that was first read (`kid`), and whether the app went on over it (`went_on`). Written in the commit that first writes `rbase` as `EntryUnverified`; `went_on` in the commit of `App::go_on_from_held_record` that keeps the record signed again (`pending/record`, `record`), after the one that makes the fresh key due (`rotation`) while `kid` is still the newest, so each goes once, however often the directory answers badly and however often the app loads. Deleted in the commit of a read whose entry verifies as a whole, and of one with no entry while the app hasn't gone on: once it has, an answer with no entry leaves it. Another entry that doesn't verify leaves it, and so does a provider change. Not carried by a backup; a restore clears it with the rest of the store | |
| `duty/<id>` | a duty event (`AppEvent::is_duty`) with its remaining protocol recipients, written in the commit of the change it reports, until the host acknowledges it (`App::ack_events` or exact `App::ack_event_with`); one per entry stored for good, kept batch or `attempt` dropped, kept batch refused for good, outbox message given up, protocol call whose local writes were over the bound (`LocalWritesRefused`), record write whose mark was over its bound (`RecordUncheckable`), record a view first showed divergent (`RecordDivergent`, in the commit that writes `rcdiv/<key>`, kept after the mark is removed), recovery notice raised or cleared (`RecoveryRequired`, `RecoveryNoticeCleared`), alarm ended (`AlarmEnded`, in the commit that deletes `alarm`), what a restore left behind (`RestoreLeftBehind`), unsigned record edits held aside at a load or restore (`RecordEditsHeld`, for the protocols it names), a base left unread after a restore or a load (`RecordBaseUnread`, in the commit that writes `rbase` with a new cause, or `rbasee` with another entry that doesn't verify), a member change the read after a load took, owed until its protocol may be told (`MemberChanged`, in the commit that removes its name from `mchgo`), restored lists not yet verified or left out of a backup, in the restore's commit and in a provider loss's (`ListsUnverified`), entry waiting for sender standing, a key or admission that was dropped past the shared bounds or failed a recipient check when tried again (`StoredEntryDropped`, with its exact message identity, waiting reason, original observed receipt and stable notice ID, without payload or any claim that another copy/effect is absent), released entry that ran as a duplicate (`ReleasedDuplicate`), or account taken as erased (`AccountGone`, in the commit that writes `gone`, and removed unacknowledged in the commit that takes the account back). Only acknowledgements remove them, apart from that: nothing bounds them for a host that never acknowledges | |
| `dutyn` | the counter the next duty event takes; it only goes up in one store, and a restore in place keeps it | |
| `dutye` | the store's event epoch, random, chosen once when the store starts empty (the first join, or a restore onto a store without one); every duty event ID carries it with its counter | |

Deleting the keys on a leave removes `keys`, `naming`, `naming-part`, `rk/`, `scope/`, `parked/`,
`held/`, `pending/`, `p/` (every protocol's), `duty/`, `owed/` and `told/`, and marks `leave`.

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
| `out/<msg_id>` | a message whose delivery is owed or was refused for good, deleted in the commit that records its acceptance or gives it up; queued alone, with the answer of the batch that carried it, or again from its stored signed plaintext (`App::queue_stored`, with a replay deadline): its signed plaintext, signed once, the envelope sealed for one try with its `apps_version` and retained content key (checked against its key commitment and exact signed plaintext before use), the invite code its tries present, if any, cleared with the undeliverable mark once a request that presented it is answered `403 not_admitted` (Dispatch spec 11), whether it still owes the reply grant, the last failure's text cut to 512 bytes at a character boundary (and left out of a record the store refuses for its size with it: a failure's text never decides whether the message stays queued), whether it is a re-send, its `envelope_sent` flag and optional `replay_until_ms` (absent on an untried message queued by this store, committed from the device clock right before the first transport append unless already set by a restore, `App::queue_stored`, or a re-send, cleared when an item with no earlier deadline is accepted in the try that first sent it with every earlier append a verified refusal (`401 stale_timestamp`, `409 stale_key`, `409 identity_needed`), and enforced on every later try; an item with `envelope_sent` set and no `replay_until_ms` is refused as corrupt), when it was refused for good, and when a delivery was first and last refused in a way that may lift, why the last answer refused it (`UndeliverableReason`), with the answers counted at least 7.5 days apart; a failed one goes after the sent-message retention; an undeliverable one when a try is answered so again 30 days after that first answer and 5 answers were counted, or at the first flush 45 days after it in any case; how many tries of it ended (a try cut short counts none), and whether its recipient's servers gave no answer in the last one (`unreached`, absent when they did): those have places of their own in the next flush (`lane.rs`) | yes |
| `sent/<msg_id>` | a message the recipient's inbox accepted, written in the commit that records the acceptance and deletes `out/<msg_id>`, kept 30 days from its first acceptance for re-sends, with the replay deadline of the outbox item it came from unless an item with no earlier deadline was accepted in the try that first sent it with every earlier append a verified refusal (`401 stale_timestamp`, `409 stale_key`, `409 identity_needed`), the earliest of those it was accepted from: a re-send queued from it goes only by that deadline, and is given up past it | yes |
| `outgone/<msg_id>` | a message whose delivery the app gave up, in the commit that gives it up and keeps its give-up duty event, or that a restore left out: `App::queue_stored` and both explicit and provider-loss re-sends refuse it (`WontDeliver::GivenUp` for the public re-send) until the time it holds, 30 days on, and while an outbox item or sent copy still holds its plaintext; removed when pruning after that time once both copies are gone. | |
| `outhold/<pubky>` | a counterparty whose messages the host holds (`App::hold_queued`), until `App::release_queued`: no delivery of a message to it is tried, a first one or a re-send, those a kept batch puts in the outbox once it settles included; a held message's replay deadline still runs. Carried by a backup; a restore in place also keeps the store's own; deleted on a leave. `App::withdraw_queued` gives those messages up instead, with `outgone/` marks, removing every retained queued copy and its delivery index in the same commit | |
| `outheld/<msg_id>` | a message a protocol holds (`App::hold_message`, its own kinds only), written only while its delivery is owed (in the outbox, not refused for good, or in a kept batch's messages and neither known nor given up), until `App::release_message`: no delivery of it is tried, as for `outhold/`. Kept apart from `outrheld/`: releasing one leaves the other in place. A release may withhold the reply grant the item owes (`ReplyGrantOnRelease::Withheld`): the outbox item, and the copy a kept batch holds of it, are written without the owed grant in the release's commit, and a try only ever narrows what an item owes, so nothing brings it back. Its life is the delivery's: deleted in the commit that ends it (the acceptance; a refusal for good; every commit that keeps its give-up duty event: a give-up, a withdrawal, a restore leaving it out past its budget; the drop of the kept batch that would queue it, unless the outbox or another kept batch the commit keeps holds it), and by nothing else, so a message queued again after its delivery ended starts unheld and one queued again while it is owed, by `App::queue_signed` or `App::queue_stored`, stays held. Carried by a backup (`held_messages`) for a message of its outbox owed a delivery, and a restore refuses a backup whose mark names another; a restore in place also keeps the store's own of the messages the restored outbox owes; deleted on a leave. `App::withdraw_message` gives the message up instead, removing its queued plaintext from every kept batch with its delivery index, while retaining the unrelated operations, local writes and messages; acceptance, permanent refusal and each give-up remove those producers too, before their temporary sent or give-up records can expire | |
| `outrheld/<msg_id>` | a message a restore newly held (`App::restore_held_messages`, `AppEvent::MessagesHeldAtRestore`), written by `App::restore` for each delivery only one of the backup and the store it replaces still owed that neither already held (`outheld/` or `outrheld/`), until `App::release_restore_hold`: no delivery of it is tried, as for `outhold/` and `outheld/`. Kept apart from `outheld/`: `App::release_restore_hold` lifts only `outrheld/` (and may withhold the reply grant via `ReplyGrantOnRelease::Withheld`), leaving any `outheld/` hold in place; `App::release_message` leaves `outrheld/` in place. Its life is the delivery's, deleted by the same terminal commits as `outheld/` and on a leave. Carried separately by a backup (`restore_held_messages`) for a message of its outbox owed a delivery, and a restore refuses a backup whose mark names another; a restore in place keeps the store's own of the messages the restored outbox owes | |
| `sentt/<time>/<msg_id>` | the time index for pruning sent messages | |
| `dir/<pubky>` | a counterparty's directory as signed, the Dispatch, generation and `identity.json` version it was read under, its versions, and whether it is read again before the next send; for a directory over the store's value size, only its stub: the Dispatch, generation, versions and read time, no apps, always stale, so each send reads it again and a provider loss since is still found | |
| `rkn/<pubky>/<app_id>` | the highest receive key `n` seen for a counterparty's app | |
| `peer/<pubky>` | the version of the own `identity.json` a counterparty's Dispatch last named, and when the app last wrote there | |
| `peers_doc` | the own `identity.json` the deliveries to recent peers were last judged against, and the counterparties still owed it: each flush gives it to their lanes (`lane.rs`), and one whose delivery fails stays owed | |
| `lc/r/<base64url pubky>` | a peer's reply membership. Binary: the schema byte, then a tag, 0 for membership alone (an app grant whose first writer isn't known) and nothing after it, 1 for an app's grant followed by its 16-byte App ID, 2 for an invitation's followed by its 32-byte code hash; then the grant's creation time, the time of the observation, never before it, and the last use when known, never before the creation, each a big-endian `u64` of milliseconds. The tag's high bit (`0x80`) marks a row a restore brought back that nothing has verified since, as for a kept row; the backup carries the observation without it. A provider loss clears every row. A backup carries these observations, the kept and denied peers and the signed head of the last complete read when they fit; otherwise it carries the deny entries and their positions alone, or none when those don't fit either, and the restored app reads the lists first. Rows of an earlier `lc/conv/` prefix have no reader: they are ignored, never removed, and the app grants again where a grant is owed | |
| `lc/flag/<pubky>` | a flagged sender in the app's copy of the lists, from `GET /allow` only, which replaces it with `lc/kept/`, `lc/r/`, `lc/deny/` and `lc/code/` in one commit; kept whole, as the answer holds it, bounded by the transport's answer cap and the store's batch size as the other lists are (at most `max_flags`, 1,000, at the default limits), and never cut, since a cut list would read a flagged sender as not flagged | |
| `lc/list_position` | signed head of the last complete list applied to the copy of the lists, including an empty head: a kept, deny or reply change at or before it is covered by that read. A loss clears it; a restore installs the backup's. | |
| `lc/lists_at` | the service time of the `GET /allow` answer the copy of the lists was last replaced from, written in that commit; absent until the first, after a restore, from the commit that starts a provider loss, which keeps `lc/flag/`, from the commit of a renewal that adds `lists.read`, from the commit of every gap noted (`App::note_deny_gap`, `App::allow_list`'s own commit before it replaces the copy) and from the commit that tells a gap without the list; while it is absent the copy isn't known to be complete, and a read by an app with `lists.read` notes a deny list gap at the cursor (`dgap`), outside a move or a loss in progress, and tells it after the owed calls, the copy taken from the same answer: the copy and the protocol are set from one list. `App::allow_list` commits a gap at the cursor first, then replaces the copy, so whatever stops between them the protocol is owed the list | |
| `lc/too_large` | the service time of the last `GET /allow` answer whose lists didn't fit one commit, in a commit of its own; while it is less than `LISTS_TOO_LARGE_RETRY_MS` (a day) old by the highest service time verified, which each read's page moves on, a read doesn't note the gap a copy not known complete owes; a gap owed is still told with the lists read for it, which tries the copy once more; `allow_list()` always fetches them; a refresh that fits, a provider change (the commit that switches the service, or that starts a loss), a restore and a renewal that adds `lists.read` remove it | |
| `invite/<code_hash>` | the code of an invite code the app registered, to show it again | yes |
| `opq/<batch_id>` | a batch of operations, signed and kept before it is sent, under the batch ID it was first kept under, whatever batch ID its body carries once signed again, with what its answer settles and, from its first send on, when that left (`kept_ms`, absent while never sent): the protocol's local writes, kept in base64 as in `pending/effect`, and the signed messages it puts in the outbox; it goes with its answer or a refusal for good, and stays through anything else, except that one never sent that holds an `attempt` goes unsent, reported as dropped with its attempts, when it would be sent while the app may not attempt (reconcile mode, Dispatch spec 12.4). All of them together take at most `MAX_KEPT_BATCHES_BYTES` (12 MiB), so a provider change carries them in its one commit: `submit_batch` keeps no batch past it, and a record replacement a move or a key change in place would keep with no room left is dropped, of unknown outcome. A record replacement's batch keeps the cursor move its first send carried (`cursor_seq`) | the messages' |
| `opqm/<batch_id>` | the cursor move (`cursor_seq`) of a kept record replacement, written with its `opq/` entry and removed when the batch ends, so the furthest position sent is read without decoding kept batches | |
| `keptn` | the next creation number of a kept batch (`queued_n` in `opq/`, written in the commit that keeps the batch): kept batches go in that order, whether sent before or not, so no write overtakes an earlier one. A write sends one kept batch again before its own, or up to four that only change the admission lists (`KEPT_RESENDS_PER_WRITE`); with more kept, its own is kept unsent behind them (`Refusal::KeptBatchesAhead`) | |
| `kb/<batch_id>` | the end of a batch kept under `opq/`, written in the commit that applies or drops it: when (app clock), applied or dropped and why (refused for good with its code, dropped never sent, or dropped once sent, uncertain), and the `msg_id`s and attempts it named; `App::kept_batch` answers it until `SENT_RETENTION_MS` (30 days) from that time, and the next `flush_outbox` after forgets it with `kbt/` and the `kbm/` and `kba/` entries still naming it | |
| `kbt/<time>/<batch_id>` | the time index for forgetting those ends | |
| `kbm/<msg_id>` | the batch kept last that queues this message, written in the commit that keeps it: `App::delivery` answers `Kept` while the batch is kept, `Failed` with the drop's time once it is dropped; every delivery completion removes the index with every retained copy of that message | |
| `kba/<claim_key>/<attempt_id>` | the batch kept last that carries this attempt, written in the commit that keeps it, for `App::kept_attempt` | |
| `colls` | the collections the protocols registered when the app last ran, each member of one with its name, its policy family and its policy's hash, written by a join, a restore, and a load that finds other ones: that load owes each protocol that gained a member a listing (`list_due`) outside the feed, in the same commit (Dispatch spec 10.3), and none for a member lost. Without the row every collection is new. Deleted on a leave | |
| `list_due` | a listing of the collections is owed: after joining, a restore, a `missed` item (one whose times don't parse too), a gap in the chain before a checkpoint, in the commit that takes the checkpoint and notes `dgap` for it, unless the same read listed every collection first, with no page from before the checkpoint and none held as the listing began, a certificate taken (a renewal, or the listed one from the own record) that reads a collection of the protocol the one before didn't, in the commit that takes it, a load whose protocols register a collection, or policies of one, that they didn't before (`colls`), an `upload` transition that would mark more records than `MAX_RECORD_MARKS`, in the commit that passes it, or a provider loss, in the commit that ends the app's own steps of it. While it is owed nothing is handed to the protocol: a read lists before it retries entries stored locally or owed calls, and a read that ends owing one doesn't retry the entries waiting for a key at its end, and an item that owes it mid-read ends the page there, the read listing and then reading on from the item; `missed` items side by side share one listing. A read lists at most once: a later item that owes another ends it, and the next read lists first. A listing that fails ends the read there. It stays while the certificate lacks the key, at the current data epoch, of a scope that reads a collection, even after fetching the key bundle: the read then reads no feed and hands nothing over, reports `ListingWaitsForKey`, asks for the full key bundle again once `KEY_REQUEST_RETRY_MS` (an hour, in memory) has passed since it last asked, reads its directory entry for a newer own `identity.json` at most once in `DOC_CACHE_MS` (in memory), at each read until one is answered, while a stored part is for a certificate or a data epoch the one held doesn't name, and still deletes retired keys, rotates and flushes a due cursor move; the read after the key arrives lists. The `upload` member holds the position a page must cover to count: the latest capped upload's or the checkpoint's after a gap in the chain, whichever is later, or null. Each page must cover that position at its own sequence in the current service generation before its records, omissions or continuation count. An earlier or unordered page leaves the cursor and duty where they are across reopen. A read asks for at most `LISTING_PAGES_PER_READ` (8) listing pages; a listing that needs more ends the read before any entry, `list_at` keeping how far it got, and the next read goes on from there. It names, per protocol, the listing of that protocol's readable collections that is owed, and the feed item that owes it, (generation, `seq`), or none for one owed outside the feed (a join, a restore, a gap in the chain, a certificate taken, a load that finds new collections): each protocol once, the earliest item standing, outside the feed before any. One owed outside the feed is made at the start of the next read; one a feed item owes is made for a protocol once its position (`told/<name>`) has reached that item, told through everything before it, and that protocol stays right before the item meanwhile: one in step with the item is listed in the same read, a protocol that fails the item's own call included, as with one protocol; one behind it once it has taken what comes before. A certificate taken at a feed item owes it outside the feed to the protocols in step with the item, and at the item to those behind it. A protocol's listing that waits for a scope key while another protocol can go on doesn't end the read: it takes that protocol's own position as its place, or that of a deny list gap owed before it in the same sequence (`dgap`; the gap a provider loss leaves waits for no listing of the next sequence, unless it took in a gap in the chain of that sequence), which holds that protocol there even at sequence zero, where no earlier numeric position exists; the listing itself remains a prerequisite in the central order gate. Retained calls remain explicit prerequisites there too, including at zero; listings precede calls at the same item, and a deny list gap waits for every prerequisite through its position. A read fetches missing listing keys once before checking those prerequisites, including when only one protocol waits, so a shared gap never prevents acquiring the key. The full key bundle is asked for again, and the read reports `ListingWaitsForKey` and reads the feed for the others. The commit of a protocol's last page takes its name out and writes its position. `App::listing_owed` reads it, for a protocol to tell that its copy may be incomplete | |
| `told/<name>` | how far protocol `name` has been told, (generation, `seq`): everything the read covered at or before it that was for that protocol (`order.rs`). Absent for a protocol at the cursor, as after a join or a restore. A protocol is told an item only when its position has reached it; one that doesn't take an item, a call it fails or one kept for it, stays right before it, and is told nothing later, while the read goes on for the others. Written in the commit of what moves it: a page's, a kept call's, a listing's, and with `feed_at`. A read's start sets it by what is kept (`ProtocolOrder::settle_told`): right before the first call (`owed/`) or listing a feed item owes (`list_due`) that names the protocol, at the cursor or further when none does, so a restore, a provider change and a crash leave it right. A read that stopped on its pages goes on from `feed_at`, or from the position of a protocol behind that with a feed item next, never before the cursor. One that lags behind what was committed only starts the next read further back: what the read meets again is not handled twice (`seen/`, `proc/`, `asked/`, the record's version, a kept call's `to`). A position past the cursor and `chain.read_through` is corrupt. Deleted on a leave with `owed/` | |
| `list_at` | how far an owed listing, or an unfinished `App::list_collections`, got: the reader certificate, generation, collections listed to their end, the lowest `seq` a page of it was read at (`since`), 0 if the app held a record as it began, and the last key of the collection being listed, each collection with the policies it is listed under, in the commit of each page it takes; deleted with `list_due`, and in the commit of every new obligation that sets `list_due`, so a listing owed again starts from the beginning: a renewal taken between reads that widens the certificate lists the collections a listing under way had listed to their end | |
| `listc/<collection>` | the reader certificate, generation and last key reached by an unfinished `App::list_collection`, with the policies it listed. There is one place for a collection's name: a call under other policies starts from the beginning and takes it, so two unfinished listings of one name under different policies start each other over. The position is saved with each qualified page; deleted by the call that reaches the collection's end, and by a leave | |
| `record_reader_renewal` | the current service key, generation, listed certificate and last feed position searched for its signed renewal, and whether the search already began again at the feed's start, and the last chain item verified on the pages searched with its service time, which the next one is checked against, while an owner waits for a properly scoped listing, a listing for the scope key made for that certificate, or a restored app for the certificate its receive key needs. A later search resumes here without advancing the delivery cursor or the chain view. Written in the commit of each page; deleted once the matching renewal found was offered to the app, or the app leaves. | |
| `feed_at` | where a read that its budget stopped went on to (`FEED_PAGES_PER_READ` pages, or `AppConfig::call_budget_ms` once a page or item is processed), or one that stopped for a listing a `missed` item or a gap in the chain owes (a second one, or a listing past its pages), with the lowest held `seq` of that read: in the commit after the page it stopped on; the next read of the same generation goes on from there instead of the cursor, so the entries held behind the cursor don't take each read's budget again. Deleted by a read that reaches the feed's end, and passed over when the cursor is past it or the generation changed | |
| `rec/<key>` | the shared record write the app took: its required 32-byte `blinded_key` from the signed operation, the operation, certificate and proof, its version, signed expected version and whether a verified stub or proof gave its version, the opened value, or why it isn't open: its key not held yet (`Unreadable`, its data epoch read from the operation), or not opening with its key held (`DoesNotOpen`, flagged); the write's application at the service (`applied`, an upload's position for one taken from a recovery upload); and the refused write it follows, or another write a view shows at the held version, with its checked version and signed expected version, application and item hash, verified original time when known, matching proof when available, delete status, and whether the refusal names its writer: one refused only for the certificate the service shows or a missing date names nobody and reads as not flagged, and for a copy kept over a delete the signed delete with its certificate, which the app uploads in the copy's place, and what the checks said of it: `taken`, so the record is deleted; `not_taken` for want of its date or of the writer's certificate; or `unopened`, its key not held yet, and opened when a fetch takes the key; the per-key observation position that selected the current application, and whether a covering read found the application the next write builds on absent (`gone`), so that write creates the record. A value whose key isn't held is opened again from the kept operation when a fetch takes a scope key, and whenever the same write is read again; one that doesn't open with its key isn't tried again; neither is tried at every read; at a permanent policy, the newest generation the app saw the record live in (`live_in`, Dispatch spec 10.3.1 "Absence") | yes |
| `recc/<collection ID>/<key>` | the index of the records the app holds, by the opaque ID of their collection, written with `rec/<key>` in one commit. It says of the record whether it is `live`, held with a copy or with a write that may be a delete and waits for its key, and not held as a delete; its version; when it was last written, if the service said so; its read scope; and the length of its value, 0 for one that isn't open. Reading one collection reads only the records its rows name. `App::movable` goes by the rows alone and opens no record: what moves is decided by the record itself. A listing page checks its key range for omitted records that are `live`: a permanent one that was held live is a rollback, one that belongs to a history keeps its copy, if the app has one, and any other from before the checkpoint of a gap in the chain, whose delete may never come, is read again by its key (`rcread/`). The store is corrupt if the row doesn't read, its record is missing, or the record disagrees with the row | |
| `rcare/<collection ID>/<key>` | a record the app holds that needs care (`App::records_needing_care`), as `()`: its value isn't open, only the service's word gives its version, its next write builds on another write than the one held, it is a copy kept over a delete, or its latest view shows divergent uploads. Also one held as a delete without a copy, in a collection with a history: it only waits for a history file that accounts for it (Dispatch spec 10.4), and `App::records_needing_care` leaves it out. Written with the `rec/<key>` or `rcdiv/<key>` that makes it so, in one commit; removed in the commit that takes a write or a view with none of these left, after the collection's protocol observed the value. A provider loss clears the divergent marks alone, so such a record stays listed until a view of it is taken at the next service. A restore removes the rows with the records, and the listing it owes writes both again. The store is corrupt if a row's record is missing or of another collection | |
| `rcare/<collection ID>` | how many rows the collection has under `rcare/<collection ID>/`, written with them; absent for none, so a collection where nothing needs care is known by one read. The store is corrupt if it is zero or differs from the rows | |
| `reopen` | the records held `Unreadable` are owed a reopening: written in the commit that takes a scope key, which reopens nothing itself. The reopening runs only while no page's writes are open, after each page's commit and at the start and end of a read, so a record a page takes `Unreadable` before an item of the same page brings its key opens too. It commits as a listing does, a commit whenever one more record might not fit, and only the last removes the mark. A reopening that fails keeps the mark, is reported (`ReopeningOwed`) and is made again at the next try, at most `REOPEN_TRIES_PER_READ` (2) tries a read, the rest left to the next read; it doesn't fail the read, which goes on from the store as committed (Dispatch spec 3.5), but for an alarm it raises, or a failure once one is raised: that ends the read, so nothing is handed over or sent after it | |
| `unconf/<key>` | a record whose followed refusal stayed unnamed because the Homeserver could not confirm the writer's standing: the refused write's `item_hash` and the own `identity.json` version held then. Re-read by key at the end of a full read (at most `RECORD_REREADS_PER_READ` per read) once `identity.json` is newer or confirmed by the latest Homeserver look (paced by `DOC_CACHE_MS`). Cleared when an answered read covering uploads settles or supersedes it (preserving it on older/overtaken writes and touching nothing on ordinary reads), when read absent by key, on missing read permission, when stale, or on leave/restore | |
| `recname/<key>` | the collection name of a record the app creates outside the protocol's collections, in a receive effect, until its write is answered | |
| `hw/<key>` | the protocol's mark of what the app has seen in a record, at most `MAX_SEEN_MARK_BYTES` (256 KiB). A longer one is never kept: an own write whose mark won't fit is refused before it is built; another app's write leaves the mark held as it is and keeps a `RecordUncheckable` duty event; an own write found over the bound once taken deletes the mark held and keeps the same event. The app's own delete leaves the mark held as it is: what the app saw stays seen (Dispatch spec 8.2), so another app's write that brings the record back without it is checked against it. So the mark of a deleted record is kept with no expiry at every own app, the deleting one included, until a later own write, or another app's write that is taken, replaces it, a history file accounts for it (Dispatch spec 10.4), or a leave clears the store: for a protocol whose mark is the record's whole value, a delete doesn't remove that content from the deleting device, nor from a backup. Every backup carries the marks as stored (`AppBackup::seen_marks`), read in the same moment as the rest, and every restore, onto an empty store or in place, installs them in place of the store's own, as the last writes of its one commit and in whatever room the rest leaves (Dispatch spec 12.4 "Seen marks"): no size check counts them, and nothing is refused or left out for them. Those that don't fit are left out, largest first, the lowest key on a tie: the backup's check leaves them out and sets `seen_marks_incomplete`, and so does one whose entry doesn't read, which the backup skips; a restore of such a backup, or one that can't fit them all itself, raises `AppEvent::SeenMarksIncomplete` once for each registered protocol; after it, a record without a mark is checked as new. A backup without `seen_marks` and `seen_marks_incomplete` is refused, and so is one with a mark over the bound or a record named twice. A write by this app, from this device or another, is never checked against the mark, also when the feed or a view shows it before its answer, and is marked from the value written; one this device can't read yet, waiting for its scope key, leaves the mark as it is until the record reopens with the key, and is marked from its value then | the protocol's |
| `flag/<key>/<write>` | a write the app refused, by its item hash, which its writer signed: with the version it was last shown at, the app it names and the rule, cut to `MAX_REGRESSION_REASON_BYTES` (256 bytes); the same write shown again replaces its entry, and a record keeps at most eight, the one shown at the lowest version dropped first | |
| `ocert/<app_id>/<cert_hash>` | a certificate of an own app, for checking its writes | |
| `claim/<claim_key>` | the newest claim view, the proof that shows it SETTLED, the newest entry's time, the time of the first read without entries and of the last one that showed an attempt unresolved, the deadline the app computes and whether a read found the claim deleted since that view (`deleted`: an attempt the view shows open is orphaned, and `ClaimPinDiffers` isn't raised at each such read), kept until the evidence's retention ends. Once the claim started anew, after a provider loss or once the service deleted the one before, also what still counts of the one before (`earlier`): the attempts left open or `unknown` that the view doesn't show, and whether one it doesn't show was `failed` by an app other than its owner (`possibly_duplicate`), both while the view isn't SETTLED; and of SETTLED evidence the view replaced, until when it stays and whether it had a deadline pinned, which keeps the evidence for good where the app computes none | |
| `clent/<claim_key>/<generation>/<step>` | a signed claim entry and its proof, by the proof's generation and the claim's step before it: the steps start anew after a provider loss, and an entry of the lost service stays, as evidence for the uploads, beside the next one's. Of a claim started again at the same service, the newer entry of a step stays | |
| `clloss` | the generation the newest provider loss the app took ended (the `recovery_from` it followed), written in the commit that takes the loss. Absent before one | |
| `clseen/<claim_key>` | with `clloss` only, written in the commit that keeps a claim's view or entry, or that a read found it deleted: the newest generation whose service showed the claim, and the one whose service showed the kept view. While the kept view is a lost service's SETTLED one and a service since the loss shows the claim otherwise, also what that service showed (`beside`), which a missing claim is judged by: the view, its times and `deleted`, as in `claim/`. It goes once such a service shows the claim SETTLED, and counts for nothing after a newer loss. A claim without a row was last seen before the loss. Removed with the claim's evidence, which stays until the service may delete the claim as `beside` shows it | |
| `clstub` | the feed showed the stub of an operation since the claims the app follows were last marked: written with the page that passes the stub, by an app with `claims.read`, and removed in the commit that marks them (Dispatch wire 7.5) | |
| `clread/<claim_key>` | a claim to read again, with the device time it was marked: one the app holds and doesn't hold as finished (SETTLED with every attempt `done` or `failed`), after a stub, or one the app holds that an `upload` transition in the feed lists (Dispatch wire 7.4.14), by an app with `claims.read`, in the commit that passes the transition, again if already marked, so these marks are bounded by the claims the app holds; read at the end of a read: with five or more marked, first from the list of claims, which answers for a tombstone and for a claim whose listed view is the one held, with the entry of each of its steps (Dispatch wire 7.4.8, 7.5); the rest one by one, at most `CLAIM_REREADS_PER_READ` (16) per read, oldest mark first. Removed in the commit of any read of the claim, one from the list and a `404` included, or when its evidence goes | |
| `rcread/<key>` | a record an `upload` transition in the feed lists, changed or divergent (Dispatch wire 7.4.14), or one held from before the checkpoint of a gap in the chain that a listing left out, with that checkpoint as its position, to read again, with its verified feed position and the device time it was marked, in the commit that passes the transition, again if already marked; read at the end of a read that didn't stop, at most `RECORD_REREADS_PER_READ` (16) per read, oldest mark first, with `GET /records/{key}`, and removed after a covering view of this key, a current hosted absence covering the upload, or a lasting read-scope refusal. An earlier, unordered or wrong-key answer keeps the mark for a later read. A mark stays unread, and takes no place among the 16, while its record's protocol (every protocol, for a record the app can't place) is behind the read, not told through everything it covered (`App::may_tell`): the others' marks are read meanwhile, no read says `more` for it, and it is read at the end of the first read that protocol is level with. A transition leaves at most `MAX_RECORD_MARKS` (1,000): one that would mark past them, counting those held, removes them and sets `list_due` instead to list the registered collections through the newest marked position. A listing after a gap has no such bound: it marks each record it left out that the app holds from before the checkpoint, and after such a removal the listing owed marks again those still held so | |
| `rcdiv/<key>` | the latest view the app read of a record it holds shows `divergent`, judged after the view's write and only for the key asked for: `RecordDivergent`, a duty event, was kept once, in the commit that writes it, and `SharedRecord::divergent` reads it; removed by a view that doesn't, by a newer write taken, the app's own or one from the feed, and in the commit that starts a provider loss. A restore, in place or from a backup, replaces the marks: the listing it owes reads the records again, and a view that still shows a record divergent raises the event again, with a new ID. A restore in place also keeps the unacknowledged ones, so one divergence may come with two IDs. | |
| `clcert/<app_id>` | a writer of kept claim entries whose certificate the app doesn't hold in standing, one the own `identity.json` lists (so at most the app limit), written in the commit that keeps the entry, with the document version it was last looked for at (0 before the first look); at the end of a read that didn't stop, the own directory is read once when a mark is owed a look at the current version, and only certificates that verify with the identity's key and that the document gives a standing are kept; removed once the certificate is held or the document no longer lists the writer, and stamped with the version when the directory didn't show it; a failed read keeps it owed | |
| `hist/<K>` | of the history whose record's key is `K` (Dispatch spec 10.4): the newest index root every page of which the app keeps, by its name, with its JSON; the latest `lost_before` of the roots the app read (Dispatch wire 3.14); and the generation lost with a provider after which the app found no root at the Homeserver, which with no history record at the Dispatch says that nothing had moved before the loss; written only while the app keeps neither a root, a `lost_before` nor a page, and gone with the first root kept. A restore in place leaves the row: with a root, a `lost_before` or a page, records have moved, also where there is no history record | |
| `histp/<K>/<page>` | an index page the app opened, by its name, written before the `hist/<K>` whose root names it. A commit that keeps a later root removes each page whose files that root names all, with every key the page has for them; a page with a file or a key no later root names stays, so a file once known is known for good. A restore in place leaves these rows | |
| `histn/<K>` | while this app moves records of the history whose record's key is `K`: the name of the history file it writes, the paths of the root and pages whose place an index with that file takes, and those of the roots and pages this app wrote to list it. Written before the file is. The next step that finds the row removes those that the current index doesn't name, and takes them out of the row. Then the row goes if an index lists the file or the file isn't there. A file that no index lists is read and listed. While the app can't read it yet, for a missing key or a later version, the row stays and the app writes no other file. A path that isn't one of a root or page of this history makes the row a damaged one, and nothing is removed. A restore in place leaves the row | |
| `histr/<collection ID>/<key>/<file>` | what a history file that the app opened, or wrote itself, has of the record at `key`: the value's JSON, with the key and the read scope of the history record. It is there to show what moved without the Homeserver, and is no copy of a record at the Dispatch: no upload and no backup has it. A look-up takes it in place of reading that file. The rows of a file are written in one commit, before the app lets go of a copy for that file and before it sends its own delete of a record in it. They never change. A restore in place leaves them | |
| `histf/<K>/<file>` | the device has `histr/` rows of this file of the history whose record's key is `K`, written with them. `whole` says that it has them all: `false` after a restore in place that had to delete one, until the app reads the file again. `sealing` is the data epoch and the nonce that its bytes were sealed with. Where the Homeserver lost the file, the app writes it again with them from the `histr/` rows, and only if that gives the same bytes. The same commit removes the seen mark of each record in the file that the app holds nothing of, where the current index lists the file and its value goes back on nothing the mark has, and tells the protocol so. A restore in place leaves the row, so what only the backup brought back of such a record stays | |
| `clpage/<collection ID>/<after>` | readable membership from one bounded listing page, with its certificate, generation, sequence, next key and each shown write's application. The first page replaces the earlier pages. Omission applies only over this page's key range. | |
| `clwrite/<collection ID>/<key>` | a later feed write, own application or current record observation for this key. A completed feed read combines these observations with the listing that covers each key. An indeterminate member stays visible to the caller. Where it is a history record, the app can't say where that history's records are until it reads the record again (Dispatch spec 10.4). | |

Deleting the keys on a leave also removes `clpage/`, `clwrite/`, `hist/`, `histp/`, `histn/`, `histr/`, `histf/`, `rec/`, `recc/`, `rcare/`, `hw/`, `recname/`, `out/`, `sent/`,
`sentt/`, `invite/`, `opq/` and `opqm/`, and the ends of kept batches and their indexes (`kb/`,
`kbt/`, `kbm/`, `kba/`): a left app flushes no outbox, so nothing would prune them after. A restore replaces the namespace, these keys included, but
for the `out/` records and `hw/` marks its backup carries, and sets `list_due`. In place it leaves `out/`,
`sent/`, `sentt/`, `hist/`, `histp/`, `histn/`, `histr/` and `histf/` as they are, but for the rows of them that don't read. `rec/`, `clent/` and `claim/` hold the evidence of the shared state that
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
