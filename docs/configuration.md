# Configuring and running the Pubky Dispatch

## Running

```sh
pubky-dispatch --config /etc/pubky-dispatch/config.toml
pubky-dispatch check-config --config /etc/pubky-dispatch/config.toml
```

- `run`, the default command, starts the service. It needs a database (`database.url` or `PUBKY_DISPATCH_DATABASE_URL`) and a key store (`keys.path`), applies pending schema migrations, and stops on `SIGTERM` or Ctrl-C. On the signal it stops taking requests, lets those under way finish, ends the work they started, closes the database and exits 0. A start that fails exits 1, its error logged first.
  - **Shutdown deadline.** From the signal, or from the service ending on an error, the process has a deadline to exit: 30 seconds (the 25-second longest feed wait plus 5), plus 4 times `database.lock_timeout_ms`, plus 6 times `database.acquire_timeout_ms`; 100 seconds with the defaults. A signal during startup starts it too, and startup then stops before it opens a listener. If the process is still running then, held by a request whose client stopped sending, a stalled database call, startup work or a log write that can't go out, it exits with status 1, without finishing that work; a stop that finished first keeps its own status. The `graceful shutdown timed out` warning it logs is best effort: the exit waits at most 1 second for it, so it comes at most 1 second after the deadline, and without the warning when the log can't be written. A request cut off this way gets no answer, and its client retries it as after any lost connection. Give the supervisor a stop timeout longer than the deadline, such as systemd's `TimeoutStopSec`, so it doesn't kill the process first.
- `check-config` checks a file and prints it with every default written out, `database.url` included: give the database password through `PUBKY_DISPATCH_DATABASE_URL`, not the file, where the output goes to logs.
- `check-marks` judges every account against its mark, as the service does, and lists the accounts and marks that need attention after a database restore or before a failover; it writes nothing (Checking marks after a restore, below).
- `retire <identity> <generation>` retires a lost generation of one identity, one-way, so its notice says the loss is permanent; it runs only while the service is stopped (Retiring a generation, below).
- `change-service-key` makes the next service key and keeps the current one for the accounts that still name it; it runs only while the service is stopped (Changing the service key, below).
- `--config` may also be given as `PUBKY_DISPATCH_CONFIG`. Without a file, every setting takes its default.

### Container

```sh
docker build -t pubky-dispatch .
docker run -p 127.0.0.1:9090:9090 \
  -e PUBKY_DISPATCH_DATABASE_URL=postgres://dispatch:...@db/dispatch \
  -v dispatch-keys:/var/lib/pubky-dispatch/keys \
  pubky-dispatch
```

The image runs as a non-root user. Its default configuration, [`docker/config.toml`](../docker/config.toml), listens on every interface inside the container and keeps the key store in the `/var/lib/pubky-dispatch/keys` volume; mount your own file at `/etc/pubky-dispatch/config.toml` to change it. That file sets no `server.origin`, so the command above runs only the operator listener: to serve the API, set `origin` in the file you mount and publish port 8080 behind TLS. Before serving accounts, give the mark store at `/var/lib/pubky-dispatch/keys/accounts` a volume of its own. See "Backing up and restoring the key store" below. A distroless image has no shell, so probe health from the orchestrator over HTTP, and give the container a stop timeout longer than the shutdown deadline above.

## The configuration file

The file is TOML. Every section and setting is optional, and unknown settings are refused, so a misspelt name fails at start. [`config.example.toml`](../config.example.toml) lists every setting with its default.

### `[admin]`

The operator listener.

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:9090` | address of the operator listener |

It serves:

- `GET /health/live`: `200` while the process runs.
- `GET /health/ready`: `200` when every readiness check passes, `503` otherwise, with a JSON body `{ "ready", "checks", "trusted_time" }`. The checks are `database`, `keys` and `marks`; `marks` fails while the mark store can't be read, as when its volume isn't mounted ([Starting the mark store](#starting-the-mark-store)). Without trusted time (`"trusted_time": false`) the service isn't ready: it refuses every API request with `503 unavailable` ([Without trusted time](#without-trusted-time)), and `pubky_dispatch_time_refusals_total` counts them.
- `GET /metrics`: metrics in the Prometheus text format.

The listener isn't authenticated. Keep it on a private network.

### `[server]`

The API listener.

| Setting | Default | Meaning |
|---|---|---|
| `origin` | none | the Dispatch origin, exactly as `identity.json` names it in `inbox.url`: `https://` and a lower-case host, with an optional port, no path or trailing slash. Requests sign it (Dispatch wire 3.3 and 7.1). Without it the API listener stays off |
| `listen` | `127.0.0.1:8080` | address of the API listener; terminate TLS in front of it |
| `allow_insecure_origin` | `false` | allow an `http://` origin, for development only |
| `proxy.trusted` | `[]` | reverse proxies whose `proxy.header` the service believes, as addresses, each taken as that one host, or networks, such as `10.1.2.3`, `::1` or `10.0.0.0/8`; an entry that is neither refuses the configuration |
| `proxy.header` | `x-forwarded-for` | the header those proxies append the client's address to |

The service checks `origin` at startup. Write the port without leading zeros.
For IPv6, use a DNS name in `origin`, such as `https://dispatch.example`.
The listener can still bind to an IPv6 address.

**HTTP/2.** Let the proxy that terminates TLS offer HTTP/2 to clients, for example in nginx with `http2 on;` from version 1.25.1 on, and with `listen 443 ssl http2;` before it. An app's requests and its long poll then share one connection; without it, each request beside another costs the round trips of a new one. The proxy must wait longer than the long poll's 25 seconds for an answer (`proxy_read_timeout` in nginx) and end the request to the service when the client gives it up. Do not set its limit of concurrent streams per connection below 100 (`http2_max_concurrent_streams` in nginx, 128 by default): a request that waits for a free stream may still be sent after the app gave it up. A program that runs many identities over one connection holds a stream for each long poll; it should use a connection per identity (see `docs/app-host-guide.md`). The service's own listener needs no change.

**Large requests.** The body of a recovery upload can have 16 MiB, that of a hand-over 12 MiB and that of a batch 4 MiB (Dispatch wire 7.1). Let the proxy accept 16 MiB (`client_max_body_size 16m` in nginx, 1 MB by default), or those above its limit fail.

**Web pages.** A web page of any origin may call the service and read its answers (Dispatch wire 7.1). That includes a page opened by anyone who can reach the service, so an API listener on a private network or on localhost isn't kept from web pages by its place in the network; signed calls still need a valid signature. The service sends the CORS headers itself, and there is no setting for it. Let the proxy pass `OPTIONS` requests on, and don't let it add an `Access-Control-Allow-Origin` of its own: browsers refuse an answer with two values. An error the proxy makes itself, such as a `502`, carries none of these headers, so a page sees a network failure instead of the status. The operator listener sends none either.

A request's network source, which the limits on failed authentications, public reads and new accounts count by, is an IPv4 address or an IPv6 /64 (Dispatch wire 7.2). Behind a trusted proxy it is the nearest address in the header that isn't a trusted proxy; otherwise it is the connection's peer. A web page's requests count against its visitor's network source, so a page can use up all three limits for that source, which then gets `429` answers (Dispatch wire 7.1, 9.4).

Account and app endpoints include `GET /v1/{id}/account` and `POST /v1/enroll`; `PUT /v1/{id}/identity` and the public `GET /v1/{id}/identity`; `POST /v1/{id}/ops`; `GET /v1/{id}/feed`; `GET /v1/{id}/claims/{key}` and `GET /v1/{id}/claims`; `GET /v1/{id}/apps` and `POST /v1/{id}/apps/{app_id}/revoke`; `PUT /v1/{id}/peers`; `POST /v1/{id}/inbox`; `GET /v1/{id}/directory`; `GET` and `POST /v1/{id}/apps/{app_id}/keys`; `POST /v1/{id}/apps/{app_id}/leave`; `GET /v1/{id}/allow`; `GET /v1/{id}/records/{key}` and `GET /v1/{id}/records`; `POST`, `GET` and `DELETE /v1/{id}/connect`; `POST /v1/{id}/recovery/admission` and `POST /v1/{id}/recovery/upload`; `PUT` and `GET /v1/{id}/handover`; `POST /v1/{id}/erase`; `PUT /v1/{id}/push`, whose registrations receive webhooks for notifying entries and for connect requests when the account enables them. The freeze, the export and the import (the cooperative move) are answered `503 unavailable` until they land. `GET /v1/{id}/apps` fills `recovery` once the account has recovered from a provider loss. The sweeps of Dispatch wire 9.1 run once a minute at a request to the account, with one part not yet: forgetting a deleted key doesn't check that the account isn't frozen, since freezes aren't served (it comes with the cooperative move).

### `[log]`

| Setting | Default | Meaning |
|---|---|---|
| `format` | `json` | `json`, one object per line, or `text` |
| `filter` | `info,sqlx::postgres::notice=warn` | a `tracing` filter, such as `info,pubky_dispatch=debug`; `PUBKY_DISPATCH_LOG` overrides it |

Logs never hold message content: no envelopes, sealed values, record bodies, signatures or keys.

### `[limits]`

Limits, quotas and rates, under their Dispatch wire 9.2 names, with the wire format's defaults. The defaults are for one identity on a shared service; an operator may raise them. The service refuses a file that breaks the wire format's rules:

- `app_limit` is between 1 and 255;
- `max_claim_age_ms` (400 days) and `batch_proofs_ms` (30 days) may be raised but not lowered, since apps rely on them;
- `claim_share_percent` and `sender_share_percent` are between 1 and 100;
- `flag_after` may be 0, which turns sender flags off;
- the other limits are at least 1.

`max_deny` is not a setting: the deny list holds at most 10,000 entries at every service, so a user's deny list always fits the service they recover at (Dispatch wire 9.2). A file that names it is refused as an unknown key.

**New accounts.** `new_accounts_per_source_per_min` (60) is how many accounts one network source may create a minute. Enrollments past it get `429 rate_limited`, and signers send them again by themselves. An account that exists is never refused by it, nor is an identity that takes over the mark of an account the service lost. Many users can share one address, as behind a mobile carrier, so raise it for a service that expects many sign-ups from one network. Behind a reverse proxy that `proxy.trusted` doesn't name, every client has the proxy's address and shares this one limit.

**Sender flags** (Dispatch wire 9.4) are off by default: `flag_after` is 0, so no refusal is counted and `GET /v1/{id}/allow` answers an empty `flagged`. With `flag_after = 3`, a sender whose own rate limits refused it three times shows there, and apps create nothing new for its messages. Hits don't expire. Setting `flag_after` to 0 keeps the hits already counted. When you raise it above 0, senders with at least that many hits show up in `flagged` again. One burst can be enough: with `notify_per_min` at 20, a sender's 23rd notifying message to one account within a minute is its third refusal. Turn flags on only if your users' apps let them see a flagged sender. The rate limits, a sender's share of the inbox and the user's own deny list work the same either way.

**Chain stub retention** (Dispatch wire 7.4.4 "Checkpoints", 9.1) is on by default. At each request to an account from a verified caller, the service signs a checkpoint and drops the chain stubs behind it that no current app needs. A stub goes once every current app's cursor has passed it or once it is `cursor_hold_ms` old (30 days). It is never cut inside a batch, the head never goes, and nothing goes while the account's state is behind its mark. A checkpoint is signed once `checkpoint_behind` stubs (1,000) may go past the last one, at the newest of them, or, with `checkpoint_at_head`, at the head once that many chain items were added since. The batch records whose proofs are gone go with their stubs. The settings:

- `chain_retention = false` keeps every stub and signs no checkpoint;
- `checkpoint_behind` and `cursor_hold_ms` set the two thresholds;
- `retention_per_request` (1,000) bounds the work: one request reads at most that many stubs, without their documents, and drops and deletes at most that many. It must be at least `checkpoint_behind` and 8, a batch's most items, so a batch at the start of a request's read is always whole in it.

Retention catches up a bounded amount at a time. At an account with a long chain, the first request signs a checkpoint once 1,000 of its oldest stubs may go. It then drops those stubs, and each later request drops the next ones, oldest first, once `checkpoint_behind` more may go, until it reaches stubs a current app still needs. Those are the stubs past the lowest cursor of a listed app that isn't revoked or departed, and every stub while a registered app hasn't moved its cursor, as long as they are younger than 30 days. What goes is each stub's envelope and chain hash, and the item's document where it was still kept. Current records, claims and key bundle parts keep their own operations and proofs, so they read the same. An app reading from behind the oldest kept stub gets pages that carry the checkpoint and show no stub before it, and it continues as Dispatch wire 7.4.4 says: from the checkpoint, or in reconcile mode.

A configuration that raised `checkpoint_behind` above 1,000 must raise `retention_per_request` with it: the service refuses to start otherwise, naming `retention_per_request`.

Values the wire format fixes aren't configurable: the envelope cap (64 KiB), the sealed value cap (256 KiB), 64 conditions per operation, 8 entries per batch, 128 hand-over parts (a 12 MiB `PUT /handover` body), 1 MiB export chunks, feed pages of at most 500 items and 1000 positions, the 25-second long-poll and the 5-minute timestamp window.

### `[trusted_time]`

Trusted time (Dispatch spec 10.1, Dispatch wire 7.3).

| Setting | Default | Meaning |
|---|---|---|
| `required` | `true` | without trusted time, refuse every request with `503 unavailable`. With `false` the service takes its wall clock as trusted, right or wrong: see [Without trusted time](#without-trusted-time) before turning it off |
| `drift_ppm` | `100` | the monotonic clock's drift bound, in parts per million |
| `max_sample_age_ms` | `86400000` (24 hours) | the oldest sample that still gives trusted time |
| `max_uncertainty_ms` | `300000` (5 minutes) | the largest uncertainty trusted time may have; at most 5 minutes |
| `max_disagreement_ms` | `300000` (5 minutes) | how far the wall clock may be from trusted time before the service uses trusted time and alerts; at most 5 minutes |
| `sample_interval_ms` | `900000` (15 minutes) | how often the service samples its time source; at most an hour |
| `retry_interval_ms` | `10000` | how long it waits after a failed sample |

The `pubky_dispatch_trusted_time_available` metric shows whether the service has trusted time, and `pubky_dispatch_time_disagreement_alerts_total` counts the times its wall clock disagreed with trusted time.

#### Without trusted time

**What stops.** Every API request is answered `503 unavailable`: sending and receiving messages, reads, record writes, claims, approvals and revocations. Webhooks wait too, and one that waits longer than a minute is dropped. `GET /health/ready` answers `503` and `GET /health/live` stays `200`, so an orchestrator takes the service out of rotation without restarting it. An unknown route is still answered `404` and a body over its limit `413`. Nothing is lost: apps and signers send the same requests again later. A user can't revoke an app at this service until it has trusted time again.

**When.** In three cases:

- the service starts while too few of its time servers answer. With working servers the first sample is taken within seconds, and requests are refused only until then;
- the service has had no sample for `max_sample_age_ms`, 24 hours by default. Until then a running service keeps trusted time by itself, so a shorter outage of the time servers stops nothing;
- the uncertainty of its trusted time, the sample's own plus the drift since, is above `max_uncertainty_ms`, 5 minutes by default.

**How many servers must answer.** `trusted_time.roughtime.min_agreeing` of them, and their answers must agree: by default 2 of the 3 configured servers. One failing server stops nothing; a second one does, 24 hours later or at the next start.

**The way out.**

1. Don't restart a service that still has trusted time while its servers fail: the restart gives up a sample that is still good. Check `pubky_dispatch_trusted_time_available` first.
2. See which servers fail in `pubky_dispatch_roughtime_answers_total` and the log, and check that outgoing UDP to their ports is open.
3. Once you know servers that do answer, put them under `trusted_time.roughtime.servers`, beside the failing ones or in their place, and restart. The service asks again every `retry_interval_ms` and serves from the first sample on.
4. As a last resort set `trusted_time.required = false` and restart. The service then follows the machine's wall clock, and a wrong clock dates messages, expiries and claims wrongly for good, since an account's time never goes back. After a provider loss, apps count a fixed 35 minutes in which the lost service may still have authorized an attempt (Dispatch spec 12.6). That is long enough only for services with trusted time. Turn it on again as soon as the servers answer.

**Don't suspend the machine, and don't restore it from a memory snapshot, while the service runs.** Trusted time is the last sample plus the time counted by the machine's monotonic clock, and that clock may stand still meanwhile. The service then runs behind true time, without noticing, until its next sample, up to `sample_interval_ms` later. Stop the service first and start it afterwards, so that it takes a new sample before it serves.

#### `[trusted_time.roughtime]`

The service samples trusted time from Roughtime servers (RFC 10049), asking all of them at once over UDP.

| Setting | Default | Meaning |
|---|---|---|
| `servers` | three public servers, listed in [`config.example.toml`](../config.example.toml) | each `{ name, address = "host:port", public_key = base64 Ed25519 key }`; an empty list means no time source |
| `min_agreeing` | `2` | how many checked answers must agree for a sample; at most the number of servers |
| `timeout_ms` | `2000` | how long to wait for one server's answer |
| `attempts` | `2` | how many times to ask one server per sample, each with a fresh nonce; at most 5 |
| `alert_after_ms` | `3600000` (1 hour) | how long a server may keep failing before the service alerts |

Every answer is checked before it counts:

- its version is one the request offered, RFC 10049 version 1 or the earlier draft `0x8000000c`;
- its nonce is the request's;
- the server's long-term key signed the delegation, and the delegated key signed the answer;
- the Merkle path leads from the request to the signed root;
- the midpoint lies within the delegation's validity.

Each checked answer vouches that true time lies within its midpoint plus or minus its radius. The sample is the window where at least `min_agreeing` of those intervals overlap. So a minority of wrong or hostile servers can't move it, and a server that disagrees with the others is logged. The sample's uncertainty is half that window plus the time the queries took.

Choose servers run by independent operators, and review the list before production: the public keys are pinned here, and a server that rotates its long-term key stops counting until the key is updated.

**Server health.** Every answer is counted by outcome in `pubky_dispatch_roughtime_answers_total{server,result}`:

- `verified`;
- `refused`, an answer that arrived and failed a check;
- `timeout`;
- `unreachable`.

When a server's samples keep failing for `alert_after_ms`, the service raises one alert:

- an `error` log line with `alert = "roughtime_server_failing"`, the server and the outcome;
- the gauge `pubky_dispatch_roughtime_server_alert{server}` set to 1;
- `pubky_dispatch_roughtime_alerts_total{server}` counted.

The alert clears when the server is verified again. A refused server most often rotated its long-term key: check its published key and update the pinned one. Act on the alert while the other servers still agree: once fewer than `min_agreeing` do, the service stops serving when its last sample is `max_sample_age_ms` old, or at its next start. A Prometheus rule:

```yaml
- alert: PubkyDispatchRoughtimeServerFailing
  expr: pubky_dispatch_roughtime_server_alert == 1
  annotations:
    summary: "Roughtime server {{ $labels.server }} has failed for over an hour"
- alert: PubkyDispatchNoTrustedTime
  expr: pubky_dispatch_trusted_time_available == 0
  for: 1m
  annotations:
    summary: "The service has no trusted time and refuses every request"
- alert: PubkyDispatchStateBehindMark
  expr: increase(pubky_dispatch_mark_refusals_total[5m]) > 0
  annotations:
    summary: "An account answers the recovery notice: state signed for it was lost"
```

The last rule fires on any request answered with the recovery notice, `503 recovery_required` (Dispatch wire 7.6): the account's state is behind its mark or beside it, its mark is lost, or its mark bounds it (No restore and continue, below). The service also writes an `error` log line with `alert = "behind_mark"`, the account and the notice's reason, once for each account while the process runs, for the first 1,024 accounts.

### `[database]`

PostgreSQL 14 or later. The service database role needs the `TEMPORARY` database privilege. Each writing connection opens with a temporary table, which compares the first and last values of the rows a request touches. It holds them whole and uncompressed, documents included, since compressing them took longer than the rest of a request that drops large documents. Space usage grows with the rows touched in that transaction, to about twice their documents' size. PostgreSQL clears these entries at commit.

| Setting | Default | Meaning |
|---|---|---|
| `url` | none | the connection URL; `PUBKY_DISPATCH_DATABASE_URL` overrides it, and keeps the password out of the file |
| `max_connections` | `16` | most connections in the request pool. The keyed section that signs an answer once its request's transaction has ended (a commit, or a refusal before the lock) takes one of them for a moment, so a request uses up to two in turn, never two at once. The first goes back to the pool only after sqlx's return-to-pool check, a ping, so a keyed section with every other connection taken may wait that one round trip. The service also opens two more, outside the pool: one for the change listener that wakes feed long-polls, and one that holds the database for the one process (Topology, below). With `snapshot_readers`, size PostgreSQL's `max_connections` for `max_connections + snapshot_readers + 2` |
| `acquire_timeout_ms` | `5000` | how long a request waits for a free connection |
| `lock_timeout_ms` | `10000` | how long a request waits for its account's lock before it gives up with `503 unavailable`. An account's requests wait for each other without a database connection: at a time, one active transaction of the account and at most one request waiting for its lock hold one, and a connection still being cleaned after a commit or a disconnect can overlap with them briefly. Waiting for a free connection comes on top (`acquire_timeout_ms`). It is also how long an enrollment's account creation waits for an erasure of the identity still committing, and how long a push key's owed row waits for a start or a sweep holding it, each answered `503 unavailable` past it |
| `migrate_on_start` | `true` | apply pending schema migrations at start, once the process holds the database (Topology, below). Either way the service then checks that the database has this build's schema, every migration applied as this build has it, and refuses to start otherwise. The check reads the migration history in `_sqlx_migrations`, so with `false` the service role still needs `SELECT` on that table. The executable has no separate migrate command: with `false`, the first start on a new database and the first start of a build with new migrations are refused until the migrations are applied. For example, start once with `true` under a role allowed to change the schema |
| `snapshot_readers` | `4` | most reads at once that run after the account's lock on a snapshot of the state under it (`GET /allow`, a `GET /claims` or `GET /records` page), each on a connection of its own on top of `max_connections`; a request waits for one before it takes the lock |
| `connect_retry_ms` | `30000` | how long the service keeps trying to reach the database at start, while it refuses connections or is still starting up, before it exits. It covers the request pool only: the change listener connects once the pool is up, without this retry, and a failure there stops the service |

`divergent_uploads` bounds each record's uploads by `limits.max_divergent_uploads` in code, not by a `CHECK`, since the limit is configurable (Dispatch wire 9.2); an export carries at most 8 for a record (10.3), so with a value above 8 a record can hold more than the next service's import takes.

### `[push]`

#### If push delivery stalls

If the warning `push deliveries: claiming rows` repeats and the counter
`pubky_dispatch_push_webhooks_total` stops increasing while work is queued,
check the database error in the warning. The claim query has a 2-second
statement timeout. The worker normally checks for expired rows every second,
even when claims fail. Once the queue stops growing, expiry can bring claim
times back down within about a minute. A flat counter alone can also mean there is no work or
the Dispatch is waiting for trusted time.

The counter records attempts by `result` (`delivered`, `unresolved`, `refused`,
`timeout`, `connect`, `redirect`, `status`, `late` or `internal`). Delivery logs
contain counts and failure kinds. Keep `reqwest` and `hyper_util` at `info`
or above in `log.filter` because their debug output can include relay hostnames.

#### Registration and settings

| Setting | Default | Effect |
|---|---|---|
| `enabled` | `true` | Accept registrations and send webhooks. When disabled, registration returns `400`, the worker sends nothing and new deliveries are not queued. Previously queued deliveries remain eligible only until their original deadline. |
| `concurrency` | `16` | Maximum simultaneous attempts. The service treats zero as one. Choose more than eight to leave slots for other accounts when one account has eight slow deliveries. |

Each app registers an HTTPS relay URL and up to eight handles. The Dispatch
generates a push key for each registration. The account's apps can register at most eight handles at
the same relay host between them. Exceeding the limit returns `400`. The URL
uses port 443 and contains no user information. At registration, the system
resolver has 5 seconds to resolve the host, and every address must be public
(Dispatch wire 8.1).

#### Delivery and retries

A `notify` entry queues one webhook per registered handle of each target app.
An accepted new connect request also queues webhooks when
`policy.connect_requests.push` is enabled, for each current app with
`lists.read`, at most once per app per 60 seconds of service time. The queue write shares the transaction that accepts the entry or
connect request. Delivery starts after commit (Dispatch wire 8.2).

- A `2xx` response completes delivery. A failed attempt can retry 20 seconds
  later. At most three attempts can start within a minute of the entry or
  connect request. Each ends within 10 seconds of its claim, so the last
  attempt ends at most 70 seconds after the entry or request.
- A crash can leave a claimed row available again when its 30-second lease
  expires. The interrupted attempt counts toward the three. A relay that
  already accepted the webhook can receive it again.
- Each attempt signs a fresh nonce and the current trusted service time with
  the registration's push key. Without trusted time, eligible rows wait until
  time returns or their original minute expires. Replacing the registration
  or removing a handle removes its queued deliveries. A row goes unsent if
  the key or handle no longer matches, the key is awaiting deletion, or the
  account's current identity document no longer names this service.
- Preparation has the first 5 seconds after claim. If it misses that deadline,
  the attempt fails before sending. The HTTPS connection, including a fresh
  DNS lookup, has the remaining 5-second budget. Every resolved address must
  be public. The connection uses a checked address, verifies the TLS hostname
  and follows no redirects.

#### Database clock and capacity

Keep the PostgreSQL clock synchronized by slewing it. Queue times, leases
and deadlines use this clock across service-host failovers. A forward step
of more than 20 seconds can let another worker claim a row whose attempt is
still running. A step beyond the one-minute window can expire queued rows
before delivery.

Free slots go first to accounts with fewer deliveries in flight, then to older
due rows. Attempts run independently. One slow app can occupy all eight of
its account's slots. Admission also matters across accounts. With 16 slots and about 190 accounts whose relays do not answer,
another account's webhook can miss its one-minute window.

A database claim counts due and in-flight rows, uses `FOR UPDATE SKIP LOCKED`
and has a 2-second statement timeout. In local measurements, claiming took
about 20 ms at 25,000 queued rows and 60 ms at 100,000. At about 2 million
due rows, claims timed out for all accounts. Queue growth is bounded by the
one-minute delivery window, up to eight handles per target app per entry,
`limits.notify_per_min` per sender identity, and the connect-request wake-up limit.

While signing, each attempt holds a shared lock on the registration, with a
1-second lock wait. This keeps replacement and deletion from racing with key
use. Up to one quarter of `database.max_connections` (at least one) can hold
registrations. Queue operations use one additional connection. A pool of at
least four leaves connections for requests. Attempts continue while the
worker waits on its queue statements.

### `[keys]`

| Setting | Default | Meaning |
|---|---|---|
| `path` | none | the directory of the key store |
| `backup_retention_days` | none | the age in days of the oldest database backup kept; the mark store keeps each erasure's record that long, and unset keeps it for good (Erasure and restores, below) |

## Storage and durability

The service keeps its state in two places, and they are backed up differently.

- **The database** holds every account's state. Every request to an account runs in one transaction that locks the identity, then the account, so one account's operations are serialized, and a request either commits whole or leaves no trace. An enrollment holds the identity's lock from the mark's write through the account's creation, and an erasure from its record through the deletion, so the two never interleave. An answer carrying a `seq`, a transition proof or a signed head goes out only once its commit is durable (Dispatch spec 6.5). The service refuses a database with `fsync` off or `synchronous_commit` off, and runs its transactions at READ COMMITTED whatever isolation level the database gives new sessions. With synchronous replicas, use `synchronous_commit = on` or `remote_apply`, so a commit is durable on every replica that could be promoted; never promote an asynchronous replica to serve writes.
- **The key store** holds the **service key**, the key the service's enrollments answer and every answer it can't tie to an account is signed with (Dispatch wire 7.1), the **earlier service keys** a key change kept, each of which still answers the accounts whose newest `identity.json` names it (Dispatch spec 12.5; wire 7.3, Table 2), and one push key for each push registration (Dispatch wire 8.1). Beside it, in `accounts/`, lies the **mark store**: for each identity the service holds an account for, its mark, the newest head it signed for it, the service key the account is answered with, and the account's creation time; the retirements of generations; the completed records of erasures and their pending attempts; and the store's own identity record, which covers them together (Dispatch wire 7.3, "Accounts and marks", "The store"). A push key signs only its registration's webhooks; the database holds its public half and its ID. An app holds at most one registration, so the key store holds at most `limits.app_limit` push keys per account (32 by default), times the accounts, plus those of the requests under way: a key a start minted and no registration took, or one a request let go, is deleted when the request ends, even when its client hangs up first. A push key the service lets go, at a replacement, when its app stops being current, at a recovery in place or at an erasure, is owed deleting in the same transaction and deleted after the commit; one minted for a start is owed deleting before it is generated, until the committed registration names it, so a failure or a crash leaves no key behind for good: one whose deletion failed goes at the next sweep and at start. Keep the key store on a disk that database backups don't cover, and back it up as "Backing up and restoring the key store", below, says: losing the service key loses the key every client pinned. Every state is judged against its mark at every request (Dispatch wire 7.3, Table 1), so after a database restore the accounts whose state went back answer the recovery notice instead of serving a history that lost acknowledged writes. The layout under `keys.path`:
  - `service-key`: the service key's secret seed, made at the first start;
  - `earlier/<public key in hex>`: each earlier service key's seed, kept by `change-service-key`;
  - `next-service-key`: the next key's seed, only while a key change is unfinished;
  - `keys/<id>`: the push keys;
  - `accounts/store-id`, `accounts/marks/<identity>`, `accounts/retired/<identity>.<generation>`, `accounts/erasures/<identity>`, `accounts/erasure-attempts/<identity>`: the marks, retirements, completed erasures and unresolved erasure attempts;
  - `lock`: the one-process lock (Topology, below).
- **Erasure and restores.** An erasure records its authenticated attempt in the mark store before deletion, commits the deletion and its exact outcome receipt together in PostgreSQL, then publishes a completed erasure record in the mark store before answering success (Dispatch wire 7.3, Table 3). An attempt alone never authorizes deletion or a not-hosted confirmation. A restart reconciles matching receipts; a definitive rejection withdraws the attempt, while a missing or uncertain outcome remains `503 unavailable`, without a head. Neither account presence nor absence resolves uncertainty after a restore. The signer can resolve it with a fresh authenticated erasure that repeats the current creation-time and document-hash checks; an absent account is bound by the pending attempt. No operator approval is needed. The receipt is removed after the attempt is durably resolved; failed receipt cleanup is retried in bounded pages at startup. Keep pending attempts with the mark store, outside database backups, just like completed records. A database restored from a backup taken before an erasure brings the account back; the service erases it again before anything is served or signed for it: at start, before the API listener opens, for every identity an erasure's record names, and at every request for the identity, its enrollment included, and before a queued webhook of it is signed, so one restored under a running service goes too. Only an account created at or before the erasure's record is erased again: an enrollment after an erasure creates its account, and its mark, later than the record. A mark the erasure left behind, at a crash between the deletion and the mark's, is deleted at the next request for the identity or at start. Set `keys.backup_retention_days` to the age of the oldest database backup you keep, with a margin: above the age at which your backup job actually deletes a backup, and counting WAL archives kept for point-in-time recovery as backups. The mark store forgets an erasure's record that much later, and never less than a day after it, by trusted time, at start and at each erasure, once the marks it covers are gone; 0 is refused. Keep every backup younger than that, or a restore from an older one serves an erased account again. Unset, the mark store keeps every erasure's record for good: it then grows by one small file per erased identity, all read when the service starts and held in memory. A store rebuilt after its loss holds no record either: an erased account a later restore brings back then fails stop as one that lost its mark, never serves, and stays until its signer erases it again (Dispatch wire 7.3, under Table 1).
- **Recommended retention.** Keep PostgreSQL backups and WAL archives for 30 days, set `keys.backup_retention_days = 35`, and keep request logs for 14 days. The five days of margin cover a backup job that deletes late. These are recommendations: the service leaves the setting unset.
- **Backing up and restoring the key store.** Its parts are treated differently, so that no restore can quietly undo a mark or an erasure. Restore with the service stopped, and only by merging, never by putting an older copy in place of the directory:
  - **The service keys** (`service-key` and `earlier/`): back them up, encrypted, after the first start and after each key change. The service refuses to start when a file in `earlier/` doesn't read as the key its name gives. Without `service-key` the service makes a new key at its next start. Accounts whose marks hold a key kept in `earlier/` keep working; every account on the lost key signs nothing and answers `503 unavailable`, as for any key the store lacks (Dispatch spec 12.5; wire 7.3, Table 1). Copy it back before the service starts.
  - **Push keys** (`keys/`): back them up with the service key. To restore, copy back a missing key file only if the database names it as a push registration's; never one the database no longer names, which a request deleted or still owes deleting, and never in place of a file that is there.
  - **The mark store** (`accounts/`: the marks, the retirements and the erasures' records) is never restored from a backup: it lies apart from the state a backup restores (Dispatch wire 7.3, "The store"). A restored mark is older than the one it replaces, and an older mark restored together with an older database passes every check: the very rollback the mark is there to catch; erasures' records restored older forget erasures. `accounts/` lies inside `keys.path`, so a snapshot of the key store's volume rolls it back with the keys: mount a volume of its own at `<keys.path>/accounts` (or make it a symbolic link to a directory on one) that has no snapshot restore, is replicated synchronously if replicated, and is left out of the key store's backups. Make the service depend on the volume's own mount point: with systemd, name it in `RequiresMountsFor=` (systemd does not follow a symbolic link, so name the link's target). A file in `accounts/` that no writer makes, in name or content (a stray file such as `.DS_Store` included, or a retirement of generation 0), makes the mark store unreadable, apart from a mark file that doesn't read as a mark, which is a lost mark: every account then answers `503 unavailable` until the file is moved out or fixed. An unmounted or emptied `accounts/` has no `store-id`, or a new one: the service then can't read the mark store, and answers every account `503 unavailable` while it can't (Dispatch wire 7.3, Table 2), or, for a store rebuilt with a new identity, finds every account's mark lost, and every account answers the recovery notice `mark_lost` until its signer starts a new generation (Dispatch spec 12.6).

#### Starting the mark store

What the service does at a start depends on `<keys.path>/accounts` and on the database (Dispatch wire 7.3, "The store"):

| `accounts/` | Database | At the start | Readiness `marks` |
|---|---|---|---|
| absent | empty | a new store is made | ok |
| empty, or only a file system's `lost+found` (a new volume), or a store half made | empty | the store is made there | ok |
| empty, `lost+found` only, or half made | not empty | none is made: every account answers `503 unavailable` until the volume that holds their marks is mounted | fails |
| empty, `lost+found` only, or half made | can't say | none is made | fails |
| holds anything else, and no readable store | any | none is made: every account answers `503 unavailable` until it is fixed | fails |
| a readable store | any | the store is used, and each account judged against its mark | ok |
| absent | not empty | a new store is made, and every account answers the recovery notice `mark_lost` | ok |

The database is empty here when it holds nothing that the mark store holds a counterpart of: no account, no receipt of an erasure, and no push key owed deleting. The last two can stay after the last account is erased, until the service has settled them against the mark store.

The log names the reason when no store is made, with what made the store unreadable. The same holds without `server.origin`, when the API is off. So a new service takes a new volume at `accounts/` as it is, but for its owner and permissions (Topology, below).

The last row stays ready on purpose. After a real loss of the mark store, the accounts' users must reach the service to start a new generation: a service taken out of rotation would lock them out.

**Bringing a new store onto a volume after a real loss.** Where the store is lost and a new volume takes its place, the database isn't empty, so the service makes no store on the volume. Only once you know the old store can't be had:

1. Stop the service and unmount the new volume.
2. Remove the empty mount point `<keys.path>/accounts` with `rmdir`, which refuses a directory that holds anything. Where `accounts` is a symbolic link, remove the link.
3. Start the service without the volume: for this start, take it out of the unit's `RequiresMountsFor=` or the container's mounts, so nothing makes `accounts/` again. The service finds none and makes a new store there.
4. Once `GET /health/ready` shows `marks` as `ok`, stop the service. What users did meanwhile is in this store, and moves with it.
5. Move the new store aside: `mv <keys.path>/accounts <keys.path>/accounts-new`.
6. Make `<keys.path>/accounts` again as an empty directory, or the symbolic link, and mount the new volume. Check that it is mounted, with `mountpoint` for example.
7. Copy the store onto the volume with its owner and permissions, `cp -a <keys.path>/accounts-new/. <keys.path>/accounts/`, then run `sync`, and remove `<keys.path>/accounts-new`.
8. Put the volume back into the unit or the container's mounts, and start the service. It uses the store on the volume.

The directory under the mount must stay empty. A store left there has the same identity as the one on the volume, so whenever the volume isn't mounted the service would take it for the real one: readiness would pass, with every mark, retirement and erasure's record since missing.

### Topology

One process serves: the service runs as a single active process on its database and its key store, and nothing else writes to either. It enforces this at start: it takes an exclusive lock on `<keys.path>/lock` before it reads the key store, and a session-level advisory lock in the database, held on a connection of its own, before it migrates or serves anything. A second process on the same key store refuses to start at once.

**Embedding the service.** Remove the call to `Service::with_lock_freshness` (now available only in tests or with `test-util`), the call to `Store::hold_instance_lock` and its keeper. `Service::start` takes the database lock itself. For migrations or custom settings, call `Store::lock_for_service`, run any migrations under the lock as the executable does, pass the returned store to `Service::new`, then apply settings and call `Service::started`. Run `TrustedTime::run_sampler` with your time source from the start, since the service refuses every request until it has a sample ([Without trusted time](#without-trusted-time)). Call `TrustedTimeConfig::validate()` on your `TrustedTimeConfig` first: the executable refuses to start with a tolerance or an uncertainty past 5 minutes, which the apps' loss window rests on, but `TrustedTime::new` doesn't check them. `Service::start` checks that the database has this build's schema and refuses to start otherwise; on the other path `Store::migrate` checks the same, or call `Store::check_schema` if you migrate by other means. If your keeper still holds the lock, either path waits 25 seconds and returns `StoreError::InUse` for your own session. Direct writes through a `Store` bypass the guard. Never commit transactions, run migrations or create accounts through your own store while the service serves that database. If the keeper cannot confirm the lock while serving, another process may hold it. The keeper immediately exits the whole host process with status 1 without running destructors so no request or background task can commit again. Run the service in a process you can restart. Share one `Arc<Service>` and keep its Tokio runtime running while serving. For file keys, take `FileKeyStore::lock_dir` before opening the directory and hold it while serving.

Before closing the database or stopping Tokio, await `service.shutdown()`. It refuses new requests, lets accepted ones and the work they started end with the lock still confirmed, closes the service's own connections, then stops the lock keeper and waits for it. A lock lost during that wait ends the process, as it does while serving. Drop or finish the request futures you hold first: an accepted request left unpolled holds the shutdown up. If you still own the reserved `ServiceStore`, await its `shutdown()` instead. The service (or the `ServiceStore` before it) alone owns the keeper. Dropping it without `shutdown()`, a cancelled `Service::start` included, refuses new work and keeps the lock until the work already accepted has ended; a lock check that fails meanwhile stops the keeper rather than the process.

What the lock guarantees, for the executable and an embedder alike: it stops a second process from *starting* to commit. A commit already sent when a process stops, or when only the keeper's session is lost between checks, may still land after another process has taken the lock: the lock and the commit are on different sessions, and a connection closed at shutdown isn't waited for once its commit is sent. A check counts as overdue on either clock: the monotonic one (a stalled process) or the wall clock set forward (a suspend, a stopped VM or a restored snapshot). While the keeper is armed, either ends the host process, even with the lock intact. Two things to avoid: dropping the service from an exit hook or a log callback that runs while the keeper is deciding to exit, which waits on the keeper; and parking the Tokio runtime that ran the service's work before `shutdown()` returns, which leaves that work, and so the shutdown, waiting.

**The database lock.** The service never terminates a database backend, its own or another's. Instead the lock's session asks the server to close it soon after its client is gone, so its lock goes with it:

- `idle_session_timeout` 15 s: a session whose client sends nothing, such as one whose connection a network fault froze, is closed 15 seconds after its last statement ended;
- over TCP, keepalives after 5 quiet seconds, one a second, up to 15, with `tcp_user_timeout` 15 s: on Linux a session whose peer stopped answering, keepalives or data, is closed about 15 seconds after it last heard from it; a server on another system ignores the user timeout and closes it on the keepalives, after about 20 seconds. Over a Unix socket these don't apply (they read 0); the socket of a process that is gone closes at once, and the idle close covers one that sends nothing;
- `statement_timeout` 5 s.

The service asks its session every 5 seconds whether it still holds the lock, so a live session is never idle for long. An answer confirms the lock only as of the moment its check was sent. The service stops, with an `error` log line, at the first check that gets no answer within what is left of 10 seconds since the last confirmed check was sent, or finds the lock gone (a database restart, a failover), or that starts, or gets its answer, more than 10 seconds after it: the lock may have been free in that gap and another process may have held it, so the service doesn't take it again and serve on. Time is read on two clocks, and a gap on either counts: the monotonic clock sees a stalled or stopped process; the wall clock also sees a system suspend, a stopped VM or a restored snapshot, once the host has set it again. A wall clock set forward only stops a healthy service, the safe direction; one set back is ignored. So, while its timers run, it serves without a confirmed lock for at most 10 seconds, and the server closes a session that stopped answering only after that, at 15 seconds: another process can't take the lock from a session of a process still serving. Run the service under a supervisor that starts it again, such as systemd with `Restart=on-failure`: a start waits up to 25 seconds for the lock, longer than the server takes to close an earlier run's session, and then refuses, naming the session that holds it (its backend pid, address and start time), saying that the database didn't answer, or with the database's error. When a failed lock check stops the service, it exits still holding the lock if its session lives, so another process can't take it while this one could still answer.

What this needs, and what it can't tell apart:

- PostgreSQL 14 or later (`idle_session_timeout`), over TCP or a Unix socket (above).
- A direct connection to PostgreSQL, or a pooler in session mode: a pooler in transaction mode hands a session's statements to any server connection, so the lock no longer belongs to one session, and two processes could both hold it.
- After a database restart or a failover another process can take the lock at once, and this one stops at its next check: the two serve together for up to 10 seconds. A failover must stop or fence the old primary first: a process whose checks still reach an old primary that runs on keeps its lock there.
- A paused process can't run its checks. When it resumes, it is stopped by the first of its timers that fires: at once for a pause its monotonic clock counted (a stopped process, a stalled runtime), and within one check, 5 seconds, for one only the wall clock counted (a system suspend, a stopped VM). Until then it serves, new requests included, while another process may hold the lock by then. A pause the wall clock doesn't show either, such as a restored snapshot whose clock the host hasn't set again yet, is caught only by the checks: within 10 seconds.
- A copy of a running process, such as a restored snapshot of its host, has no usable lock connection of its own: it stops within 10 seconds of starting to run (at its first check when the server refuses its connection at once; when its packets are dropped and its clocks show no gap, when that check gets no answer), serving new requests until then, and its restart finds the original's session holding the lock and is refused. A copy that keeps the original's address, its TCP connection and its clocks in step can't be told apart from the original by any session lock.
- A start can be refused once by its own leftover session: a try that timed out after it was granted the lock leaves a session that holds it until the server closes it. The next start, after the supervisor's restart, takes the lock.
- The key store's lock is taken on the directory at start: never replace or rename `keys.path` under a running process.

The supported deployment:
- **The database** with a synchronous standby (`synchronous_commit = on` or `remote_apply`, so a commit is durable on every node that could be promoted); never an asynchronous replica promoted to serve writes (Storage and durability, above).
- **The key store** on a volume of its own, attached to the host that runs the process. On failover, stop the old process (or make sure its host is down), move the key store's volume to the new host, and start the process there; the locks refuse a start while the old process still holds them.
- **One process, no replicas of it**: requests, the sweeps and the push worker all run in it. Scale it up, not out.

**The key store's storage**, as a baseline for a first deployment:
- a dedicated volume, mounted only on the service's host and never shared between hosts (a network file system's locks can't be trusted to keep two processes apart);
- encrypted at rest by the platform, such as the provider's volume encryption or LUKS, with the encryption key outside the volume;
- the directory owned by the service's user, with the permissions the service creates: `0700` for its directories and `0600` for its files, readable by no one else;
- left out of the host's general backups and snapshots; the key store is backed up on its own (Storage and durability, above).

The service holds no per-account key in a KMS: the keys are files on that volume, read into memory by the one process.

### No restore and continue

Stop the service before restoring its database or switching to a replica. On restart, the mark's time floor keeps the first answers for an account at or above the time shown before the restore. The service reserves up to one minute past the time it selects for a request. If the database commit fails, the reservation survives. The first stamp after restart can then be more than one minute ahead of the last answer and stay there until the clock catches up. If the database switches under a running process, the instance-lock check may take up to ten seconds to detect it.

Restoring a database backup, failing over to a replica that may lag, or replaying an incomplete log is a loss of committed state (Dispatch spec 6.5). The service never continues from it under the same generation:

1. The marks stop the affected accounts on their own, and the readiness answer stays up for the others: their requests answer the recovery notice, `503 recovery_required`, with the generation and the reason (`behind`, `fork`, `mark_lost`; Dispatch wire 7.6).
2. Find them with `pubky-dispatch check-marks` (Checking marks after a restore, below).
3. Bring back a state at or past every mark if one exists: restore a newer backup, or fail over to a database that holds it (Choosing a database to fail over to, below), and the accounts serve again. For each account where none exists, retire the lost generation (Retiring a generation, below), so its notice says the loss is permanent.
4. Tell their users, by whatever means you reach them outside the service, that a provider loss must be declared. Their signers see the notice, and declare it here or at another service: the account starts a new generation, under the same service key. The notice is how they learn it; a note sent any other way is optional context that starts nothing.
5. Never serve the lost generation again.

Database backups are for disaster recovery only: after a restore, every account whose state went back takes the steps above.

### Checking marks after a restore

`pubky-dispatch check-marks [--replica <url>] [--all]` finds the accounts of step 2 above. It reads the configuration file as the service does, and then, per account, its mark, then its chain head, generation, creation time and held `identity.json` from the database, the service key and the mark store's erasures' records from `keys.path`, and judges them as the service does at a request (Dispatch wire 7.3, Table 1). It writes nothing: the database is read on one connection whose session is read only (so it also works against a hot standby), with no durability check, no migration and no instance lock, and the key store is read without creating, locking or changing a file. It can run beside the running service: a mark moves only after its head is committed, and the check reads each mark before its head, so a running service never shows as `behind`. After the accounts it judges every mark that no account has. It needs `server.origin` set, and fails without it: the origin tells the serving accounts.

Each line gets one state:

| State | Meaning |
|---|---|
| `healthy` | the state is at or past the mark |
| `staged` | a staged account at its (0, 0) mark |
| `bounded` | a staged account holding no chain, whose mark records a head |
| `behind` | the state is behind the mark: of an earlier generation, at a lower `seq` in the same generation, or at a lower count in the selected account lifetime (`head_count` below `mark_count`): a write the service acknowledged is missing, a chain item or any other, such as an inbox entry, a cursor move or a peer's `identity.json` |
| `fork` | the chain hash disagrees at the marked position, or the account lacks the matching tag at `mark_count`. A database can report `fork` even when its `head_count` is higher. Choose a database that retains the acknowledged history. |
| `mark_lost` | the account's mark is missing or doesn't read as a mark |
| `unknown` | the account lifetime cannot be determined, for example when a mark is unreadable and the database has no account for it. Keep the mark in place. Check the authoritative mark store and rerun `check-marks` against a database that holds the account before promoting a replica. |
| `lost` | a mark that records something acknowledged, a head or a count above 0, with no account and no erasure's record covering it: the database lost the account |
| `leftover` | a mark an erasure's record covers, with no account; the service deletes it |
| `erased_again` | an account created at or before an erasure's record; the service erases it again |

`healthy` and `staged` need no attention; every other state does, serving or not, since a database to fail over to must hold what the service signed for every account.

A healthy account can have committed writes waiting for its mark to advance. The database retains up to 1,024 newer tags. It reserves the last slot for a commit that can advance the mark. A staged account with 1,023 uncovered changes can therefore still accept its first valid identity document. At that limit a request that would record another change returns `503 unavailable` and rolls back. Once the authoritative mark store is writable, a public `GET /v1/{id}/identity` on the healthy account covers its committed position. Retry the write. The next counted commit keeps the tag at the covered position and discards older ones.

It prints JSON lines: one object per line that needs attention (every one with `--all`), with `account`, `hosted`, `serving`, `state`, the notice's `generation` and `permanent` where it gives one, `retired` (the generations retired for the identity, ascending), `head_seq` and `mark_seq`, `head_count` and `mark_count`, `head_tag` and `mark_tag` (the counts' tags, in hex), and `named_key` and `mark_key` (the service key the newest `identity.json` names at this origin, where the key store holds it, and the one the mark holds, in hex); then one `{"summary": ...}` line with the database read (`configured` or `replica`), the number of accounts, of serving ones, of lines that need attention, of each state, and `service_keys`: for each key the store holds, the current one first, its `key`, whether it is `current`, and how many accounts name it in their newest `identity.json` (`documents`) and how many marks hold it (`marks`), a mark that reports no line, such as one an enrollment left without an account, included. An account serves under any key the store holds. It prints no secret key material and no document. The exit code is 0 when nothing needs attention, 2 when something does, and 1 when the check itself failed (the reason on stderr).

**Choosing a database to fail over to.** `--replica <url>` (or `PUBKY_DISPATCH_REPLICA_URL`) checks the same key store against that database instead of the configured one. Prefer the variable when the URL holds a password: a command line is visible to other users of the host. A standby still applying the primary's log can read as `behind` or `lost` until it has caught up: run the check again once it has, or once the primary has stopped. An exit code of 0 means the candidate passed every account's mark check, including ordinary writes acknowledged for healthy accounts (Dispatch spec 6.5). Check the recovery-enrollment and webhook limitations before resuming either operation after a restore. See [Known issues](known-issues.md). The accounts a candidate leaves behind need their signers to start a new generation (Dispatch spec 12.6), as in the steps above; pick the candidate that leaves none, or the fewest.

### Changing the service key

`pubky-dispatch change-service-key` changes the service key (Dispatch spec 12.5). The outgoing key is kept in `earlier/`: each account goes on being answered with the key its newest `identity.json` names, its proofs and heads with it, for as long as it needs, and its webhooks go on. An account moves to the new key when its signer enrolls again, which answers with the new key, and delivers the next generation naming it, with the `recovery_from` of the version before it (null, or the generation an earlier loss declared lost: a `recovery_from` naming the generation that ends declares that generation lost instead), and naming the outgoing key in `service_keys` for the proofs the account keeps (Dispatch wire 3.3, 7.4.2). The account keeps everything: its creation, state, sequence, chain, cursors, unread entries and kept proofs; its later items, proofs and heads are the new key's, and its mark takes the new key once the delivery is durable (Dispatch wire 7.3, Table 3). Telling signers to follow is outside the service.

To change it:

1. Back up the key store's service keys (above).
2. Stop the service. The command takes the key store's lock, `<keys.path>/lock`, and refuses while the service holds it.
3. Run `pubky-dispatch change-service-key`. It reads the configuration file as the service does, needs only `keys.path`, and prints one JSON line with the new key, `service_key`, in hex. A failure exits 1, with the reason on stderr.
4. Back up the key store's service keys again, and start the service.
5. Watch the accounts move with `pubky-dispatch check-marks --all`: its summary lists, for each service key, how many accounts name it in their newest `identity.json` (`documents`) and how many marks hold it (`marks`), and each line names the account's `named_key` and `mark_key`.

Each step is durable before the next: the next key is written to `next-service-key`, the current one is copied to `earlier/`, and `next-service-key` is renamed onto `service-key`. What a crash or a failure leaves depends on how far the change got:

- Before `next-service-key` is durable, nothing changed: the service starts with its key, and the command, run again, starts the change afresh with another next key.
- From then until the rename is durable, `next-service-key` stays: the service refuses to start, with `a service key change is unfinished: run change-service-key again`, and running the command again finishes the change with the same next key.
- Once the rename is durable, the change is done, whether or not the command printed the key: the service starts with the new key. The command prints the key only then.

If the command printed nothing, run `pubky-dispatch check-marks` before running it again: its summary's `service_keys` lists the current key first. Running the command after a finished change changes the key once more.

Keep an earlier key while anything names it: an account whose newest `identity.json` names it, or whose mark holds it, is answered with it until it follows (Dispatch spec 12.5; wire 7.3, Table 2). Nothing in the service drops one. To drop one:

1. Stop the service.
2. Run `pubky-dispatch check-marks --all`, and go on only if its summary's `service_keys` entry for that key shows `documents` 0 and `marks` 0.
3. Remove `<keys.path>/earlier/<that key in hex>`, and start the service.

No serving account moves onto an earlier key once the change is made: a key change in place, and the start a failing or bounded account takes, name the key enrollments answer, the current one. A staged account is answered with the key in its mark, the one its signer pinned: its first document, a recovery's included, names that key, which stays the earlier one until the signer enrolls again and the mark takes the current key. Keep the backup of a removed key for as long as a restore of the database from before the change could bring back an account that names it. A key removed while an account's newest `identity.json` still names it fails safely: the key store opens without it, the account is judged as behind a store that can't be read, and every request of that account, its signer's enrollments included, is answered `503 unavailable`, signed with the current key; nothing is committed or signed for it with another key, and nothing it holds is lost. `check-marks` reports it in state `unknown`. A staged account whose mark alone holds the removed key takes the current key at its signer's next enrollment, as after a key change. Copying the file back from the backup, with the service stopped, serves the account on as before.

### Retiring a generation

`pubky-dispatch retire <identity> <generation>` records that the generation of one identity is lost for good (Dispatch spec 6.5, "Retiring a generation"). Until then a failing account's notice isn't permanent: the operator may still bring back a state at or past the mark, and the account then serves again. Retire only once no state at or past the mark can be brought back, from any backup or replica: the step is one-way. Nothing removes a retirement, not an enrollment, not an erasure; only a mark store rebuilt after its loss holds none (Dispatch wire 7.3, Table 3).

What it does: from then on the identity's requests answer the recovery notice with `permanent: true`, and the reason the account had (`behind`, `fork` or `mark_lost`; `behind` for a lost identity). The signer still declares the loss and starts a new generation, here or elsewhere; the retirement counts only up to the retired generation, so the new one serves. The retirement lies beside the marks in `accounts/retired/`, apart from the backups, so it holds where the mark itself is lost.

It refuses, and records nothing, unless:

- the generation is above 0;
- the identity is lost (no account, and a mark that records a head or a count, no erasure's record covering it: `lost` in `check-marks`), or its account fails stop and its newest `identity.json` names this service (`serving` in `check-marks`, and `behind`, `fork` or `mark_lost`). A healthy account is refused, and so is every staged one, such as a move's target, bounded or failing: its ways out stay the abort and the erasure (Dispatch wire 7.3, Table 2);
- the generation given is the one the retirement is of: the mark's, or the account's where the mark is lost. It is the `generation` `check-marks` reports for the line, and a refusal for another names it.

It reads the configuration file as the service does (it needs `server.origin`, `keys.path` and the database), and runs only while the service is stopped: it takes the key store's lock, `<keys.path>/lock`, and refuses while the running service holds it, since the service reads the retirements when it starts. Under the lock it judges the identity as `check-marks` does, reading only, then records the retirement durably. Start the service again afterwards. It prints one JSON line: `account`, the generation `retired`, `already_retired` (`true` when that generation was retired already: nothing changed, and the exit code is still 0), and the `notice` the identity's requests now get. A refusal or a failure exits 1, with the reason on stderr.

## Known limits

- **The identity document grows with every certificate renewal.** Each renewal adds an entry for the earlier certificate to `identity.json`. A removed app keeps its closed entries until the signer purges the app or drops entries for size (Dispatch wire 3.3). The service takes a document only within the 256 KiB body caps of `PUT /identity` and `POST /enroll` (Dispatch wire 7.1), and a move's enrollment, which carries the document encoded twice, reaches its cap first: with renewal every half lifetime, after about 1.9 years at the 255-app limit and about 17.5 years at 32 apps. The signer warns above three quarters of either cap. If a removal would exceed a cap, the signer raises `IdentityNearLimit` and drops the earliest closed entries of removed apps while dropping makes the needed room; if a future move's enrollment still exceeds its cap even with all eligible entries dropped, the signer drops only what makes the removal's own delivery fit and still signs the removal with `IdentityNearLimit`. It refuses a removal with `IdentityTooLarge` only if its own `PUT /identity` delivery exceeds the 256 KiB cap (Dispatch spec 19, question 26). A handful of apps stays far from it for decades.
- **A signer hand-over grows with it.** It carries the full certificate, up to 3,592 bytes, for every certificate the document references, the earlier ones of its renewals included (Dispatch wire 3.12); a signer's backup carries the same (Dispatch wire 3.13). The largest state the other limits allow fits `max_handover_parts`, 128 envelopes and about 8 MiB (Dispatch wire 9.2), within the 12 MiB body cap of `PUT /handover`: the service stores one hand-over of up to that size for an account, until the next `identity.json` version it takes.

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `pubky_dispatch_http_requests_total{call,status}` | counter | requests handled, by call and HTTP status; `call` is `preflight` for a browser's preflight (Dispatch wire 7.1) and `unknown` for a request without a route |
| `pubky_dispatch_http_request_seconds{call}` | histogram | time to handle a request, in seconds |
| `pubky_dispatch_failed_authentications_total` | counter | requests whose authentication failed, from any source; `limits.auth_failures_per_source_per_min` limits them per network source |
| `pubky_dispatch_push_webhooks_total{result}` | counter | completed webhook attempts, by delivery or failure outcome |
| `pubky_dispatch_build_info{version}` | gauge | always 1 |
| `pubky_dispatch_trusted_time_available` | gauge | 1 with trusted time, 0 without |
| `pubky_dispatch_trusted_time_uncertainty_ms` | gauge | the uncertainty of trusted time |
| `pubky_dispatch_time_samples_total{result}` | counter | time samples, `ok` or `error` |
| `pubky_dispatch_time_disagreement_alerts_total` | counter | readings where the wall clock disagreed with trusted time beyond `max_disagreement_ms` |
| `pubky_dispatch_roughtime_answers_total{server,result}` | counter | Roughtime answers by outcome: `verified`, `refused`, `timeout`, `unreachable` |
| `pubky_dispatch_roughtime_server_failing_ms{server}` | gauge | how long the server's samples have been failing; 0 when healthy |
| `pubky_dispatch_roughtime_server_alert{server}` | gauge | 1 while the server has failed for `alert_after_ms`, 0 otherwise |
| `pubky_dispatch_roughtime_alerts_total{server}` | counter | alerts raised for the server |
| `pubky_dispatch_time_refusals_total` | counter | requests refused with `503 unavailable` because the service has no trusted time (Dispatch spec 10.1) |
| `pubky_dispatch_mark_refusals_total{reason}` | counter | requests answered with the recovery notice (Dispatch wire 7.3, 7.6), by its reason: `behind`, `fork`, `mark_lost`; any increase means state signed for an account was lost, or its mark bounds it (No restore and continue, above) |
