//! Push delivery (wire 7.4.7, 8.2). Notifying entries and connect requests queue webhooks
//! for their target apps' handles. Delivery starts after the transaction commits.
//!
//! - **Fair across accounts:** at most `push.concurrency` attempts run at once, as a stream,
//!   not in rounds: as one ends, the next due row is claimed, so a relay that never answers
//!   holds one slot, not the others' turn. An account has at most 8 rows in flight at once,
//!   (`store::push_queue`), so one account's slow relay leaves the other slots to the
//!   others.
//! - **One attempt** claims a due row, leased so no other process sends it in an overlap, and
//!   holds its registration while the webhook is signed: the registration must still name the
//!   row's push key and handle, the key must not be owed deleting, and the account must still
//!   serve at this service (its newest `identity.json` names it). Otherwise the row goes
//!   unsent, and the registration stays as it is. A service with `push.enabled` off claims
//!   nothing. The body is made at each attempt: `ts` is the service time when sent, and the
//!   nonce is fresh, since a relay refuses a `ts` more than 5 minutes off and a nonce it saw
//!   in the last 10 (8.3), so an attempt sent again after a timeout the relay did take must
//!   not repeat one. It is signed with the registration's push key, never the service key.
//! - **One deadline:** an attempt ends within 10 s of its claim, 20 s before its lease does.
//!   Its hold, key loads and signing get the first 5 s, and past them the webhook isn't sent
//!   and the attempt fails; the connection gets the next 5 s. Attempts keep running while the
//!   worker waits on its own statements (the claim, the drops, the settles), so their
//!   deadlines and holds don't wait for those. At most a quarter of the request pool's
//!   connections hold registrations at once, and the worker's own statements take one more,
//!   so requests keep the rest.
//! - **Connecting:** the relay's host is resolved again, refused if any address isn't public
//!   (`check_addresses`, as at registration), and the connection goes to an address checked,
//!   on port 443, with TLS checking the host name, never through a proxy the environment
//!   names. Redirects aren't followed. The connection, resolution included, has 5 s.
//! - **Outcomes:** any 2xx is a delivery and the row goes. Anything else, a redirect or a
//!   timeout is a failure, retried 20 s later, at most 3 attempts, each claimed within 1
//!   minute of the entry, so the last ends at most 70 s after it; then the row goes.
//! - **Without trusted time** nothing is sent: `ts` would be a time the service doesn't
//!   trust (Dispatch wire 7.3). The rows wait, and go once their minute has passed by the
//!   database's clock, which needs no trusted time.
//!
//! Logs and metrics hold counts and failure kinds only: never a handle, a relay URL, a key
//! or anything of a message.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::stream::{FuturesUnordered, StreamExt};
use pubky_dispatch_core::{
    enc::b64,
    http::{header, sign_webhook, webhook_body},
    net::{UrlUse, check_addresses, check_url},
};
use tokio::time::Instant;

use pubky_dispatch_core::records::IdentityDoc;

use super::{Resolver, Service};
use crate::{
    keys::ServiceSigner,
    store::{HeldRegistration, PUSH_LEASE_MS, PUSH_RETRY_MS, QueuedPush, StoreError},
};

/// How long one connection may take, resolution included (Dispatch wire 8.2: 5 s).
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long an attempt may take from its claim, everything included: the first 10 s of its
/// lease, while its row counts as in flight (`store::push_queue`), and 20 s before the lease
/// ends, so no other process claims the row while it runs in an overlap.
const ATTEMPT_DEADLINE_MS: i64 = 10_000;
const _: () = assert!(ATTEMPT_DEADLINE_MS <= PUSH_LEASE_MS - PUSH_RETRY_MS);
const _: () = assert!(ATTEMPT_DEADLINE_MS <= PUSH_LEASE_MS - 5_000);

/// How long after its claim an attempt may still send: the deadline less the connection's
/// time, so the connection ends by the deadline.
const SEND_BY: Duration =
    Duration::from_millis(ATTEMPT_DEADLINE_MS.unsigned_abs()).saturating_sub(ATTEMPT_TIMEOUT);

/// How long the worker waits for due rows when it found fewer than it can send, and how
/// often rows past their minute are dropped.
const POLL: Duration = Duration::from_secs(1);

/// The client builder shared by production webhook delivery and routed tests.
fn relay_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        // No proxy from the environment (`HTTPS_PROXY` and the like): a proxy would resolve
        // the host itself, and the connection would go to an address never checked.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // Every attempt has its own time and nonce and resolves the host again (Dispatch wire
        // 8.2). By default a request that an HTTP/2 relay refused is sent again as it was. The
        // service alone is built without HTTP/2, but not beside a crate that asks for it.
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .timeout(ATTEMPT_TIMEOUT)
}

/// Typed resolution error returned by [`RelayDnsResolver`] so [`Service::post`] preserves
/// exact [`Failure::Unresolved`] vs [`Failure::Refused`] classification across
/// [`reqwest::Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayResolveError {
    /// The relay host failed to resolve.
    Unresolved,
    /// The relay host resolved to an empty list or a non-public address.
    Refused,
}

impl std::fmt::Display for RelayResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved => f.write_str("relay host failed to resolve"),
            Self::Refused => f.write_str("relay host resolved to a non-public address"),
        }
    }
}

impl std::error::Error for RelayResolveError {}

/// Per-attempt DNS resolver for production webhook deliveries (Dispatch wire 8.2): resolves
/// the host via the service's [`Resolver`] and checks every returned address with
/// [`check_addresses`] before hyper opens a TCP connection.
struct RelayDnsResolver {
    resolver: Resolver,
}

impl reqwest::dns::Resolve for RelayDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let addresses =
                resolver(host)
                    .await
                    .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
                        Box::new(RelayResolveError::Unresolved)
                    })?;
            check_addresses(&addresses).map_err(
                |_| -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(RelayResolveError::Refused)
                },
            )?;
            let targets: Vec<SocketAddr> = addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 443))
                .collect();
            let addrs: reqwest::dns::Addrs = Box::new(targets.into_iter());
            Ok(addrs)
        })
    }
}

/// Lazily cached shared production webhook client (Dispatch wire 8.2): caches the first
/// successfully built [`reqwest::Client`] while retrying initialization on later attempts if an
/// earlier build failed, never permanently disabling webhook delivery.
pub(super) struct WebhookClientCache {
    client: parking_lot::Mutex<Option<reqwest::Client>>,
}

impl WebhookClientCache {
    pub(super) fn new(resolver: Resolver) -> Self {
        Self {
            client: parking_lot::Mutex::new(build_webhook_client(resolver)),
        }
    }

    pub(super) fn get_or_build(&self, resolver: &Resolver) -> Option<reqwest::Client> {
        self.get_or_build_with(|| build_webhook_client(resolver.clone()))
    }

    fn get_or_build_with(
        &self,
        build: impl FnOnce() -> Option<reqwest::Client>,
    ) -> Option<reqwest::Client> {
        let mut slot = self.client.lock();
        if let Some(client) = slot.as_ref() {
            return Some(client.clone());
        }
        let client = build()?;
        *slot = Some(client.clone());
        Some(client)
    }
}

/// Build the shared production webhook client (Dispatch wire 8.2): TLS configuration and root
/// certificates are constructed once, while `.pool_max_idle_per_host(0)` disables connection
/// pooling so every attempt resolves DNS and checks addresses afresh.
pub(super) fn build_webhook_client(resolver: Resolver) -> Option<reqwest::Client> {
    match relay_client()
        .https_only(true)
        .dns_resolver(Arc::new(RelayDnsResolver { resolver }))
        .build()
    {
        Ok(client) => Some(client),
        Err(error) => {
            tracing::warn!(%error, "failed to build shared webhook client");
            None
        }
    }
}

/// Classify a [`reqwest::Error`] from a webhook POST, walking its error source chain to
/// recover [`RelayResolveError`] failures before falling back to timeout or connect errors.
fn classify_request_error(error: &reqwest::Error) -> Failure {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(error);
    while let Some(err) = source {
        if let Some(resolve_error) = err.downcast_ref::<RelayResolveError>() {
            return match resolve_error {
                RelayResolveError::Unresolved => Failure::Unresolved,
                RelayResolveError::Refused => Failure::Refused,
            };
        }
        source = err.source();
    }
    if error.is_timeout() {
        Failure::Timeout
    } else {
        Failure::Connect
    }
}

/// Send one signed webhook POST through `client` and classify its HTTP or transport outcome.
async fn send_webhook_request(
    client: &reqwest::Client,
    url: reqwest::Url,
    signature: &str,
    body: Vec<u8>,
) -> Result<(), Failure> {
    let answer = client
        .post(url)
        .header("content-type", "application/json")
        .header(header::SIGNATURE, signature)
        .body(body)
        .send()
        .await
        .map_err(|error| classify_request_error(&error))?;
    let status = answer.status();
    if status.is_success() {
        Ok(())
    } else if status.is_redirection() {
        Err(Failure::Redirect)
    } else {
        Err(Failure::Status)
    }
}

/// Await `work`, a statement of the worker's own, while still running the attempts under
/// way, keeping those that end in `ended`: so an attempt's deadline and its registration's
/// hold don't wait for the worker's statements, which may wait for a connection.
async fn polling<T, A>(
    work: impl Future<Output = T>,
    attempts: &mut FuturesUnordered<A>,
    ended: &mut Vec<A::Output>,
) -> T
where
    A: Future,
{
    tokio::pin!(work);
    loop {
        tokio::select! {
            out = &mut work => return out,
            Some(done) = attempts.next(), if !attempts.is_empty() => ended.push(done),
        }
    }
}

/// Where webhooks connect in tests: the plain-HTTP listener a checked address maps to.
#[cfg(any(test, feature = "test-util"))]
pub type RelayRoute = Arc<dyn Fn(IpAddr) -> Option<SocketAddr> + Send + Sync>;

/// Why an attempt failed: all that is logged of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The host didn't resolve.
    Unresolved,
    /// The host resolved to an address that isn't public, or the URL fails its checks.
    Refused,
    /// The relay didn't answer within 5 s.
    Timeout,
    /// No connection, or the request failed.
    Connect,
    /// A 3xx answer, which isn't followed.
    Redirect,
    /// Another answer that isn't 2xx.
    Status,
    /// The attempt's time to send ran out first: its registration's lock, the database or
    /// the key store was slow.
    Late,
    /// The push key couldn't be read, the database failed, or trusted time was gone.
    Internal,
}

impl Failure {
    fn kind(self) -> &'static str {
        match self {
            Self::Unresolved => "unresolved",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Connect => "connect",
            Self::Redirect => "redirect",
            Self::Status => "status",
            Self::Late => "late",
            Self::Internal => "internal",
        }
    }
}

/// What a run of [`Service::deliver_pushes`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushRound {
    /// Webhooks a relay took (2xx).
    pub delivered: usize,
    /// Attempts that failed, retried or not.
    pub failed: usize,
    /// Deliveries that went unsent: their registration changed, or their time ran out.
    pub dropped: usize,
}

/// A webhook to `handle` at `relay_url`, sent at `sent_at_ms` with `nonce`, signed with the
/// push key `signer` (Dispatch wire 8.2): its body and its `Dispatch-Signature`.
fn signed_webhook(
    signer: &ServiceSigner,
    relay_url: &str,
    handle: &str,
    sent_at_ms: u64,
    nonce: &[u8; 16],
) -> Option<(Vec<u8>, String)> {
    let body = webhook_body(handle, sent_at_ms, nonce);
    let signature = sign_webhook(signer, relay_url, &body).ok()?;
    Some((body, b64(&signature)))
}

/// A test's route: the listener each checked address maps to, over plain HTTP, at the
/// first one's port.
#[cfg(any(test, feature = "test-util"))]
fn routed(
    route: &RelayRoute,
    mut url: reqwest::Url,
    addresses: &[IpAddr],
) -> Result<(reqwest::Url, Vec<SocketAddr>), Failure> {
    let targets: Vec<SocketAddr> = addresses.iter().filter_map(|ip| route(*ip)).collect();
    let port = targets.first().map(SocketAddr::port);
    if port.is_none() || url.set_scheme("http").is_err() || url.set_port(port).is_err() {
        return Err(Failure::Connect);
    }
    Ok((url, targets))
}

/// An isolated test relay uses only literal loopback sockets, even when the original
/// relay URL contains an IP literal. Every address must have an explicit local route.
#[cfg(any(test, feature = "test-util"))]
fn routed_loopback(
    route: &RelayRoute,
    mut url: reqwest::Url,
    addresses: &[IpAddr],
) -> Result<(reqwest::Url, Vec<SocketAddr>), Failure> {
    let targets: Vec<SocketAddr> = addresses
        .iter()
        .map(|ip| route(*ip))
        .collect::<Option<_>>()
        .ok_or(Failure::Refused)?;
    if targets.iter().any(|target| !target.ip().is_loopback()) {
        return Err(Failure::Refused);
    }
    let target = targets.first().ok_or(Failure::Refused)?;
    if url.set_scheme("http").is_err()
        || url.set_ip_host(target.ip()).is_err()
        || url.set_port(Some(target.port())).is_err()
    {
        return Err(Failure::Refused);
    }
    Ok((url, targets))
}

impl Service {
    /// Send due webhooks until `shutdown` resolves (Dispatch wire 8.2): a run of
    /// [`Service::deliver_pushes`], then another a second after it finds nothing left.
    /// One process runs it per database. In an overlap in a restart or failover, each row is
    /// still sent by one at a time.
    /// It also ends at the first round after [`Service::shutdown`] has begun; only a round
    /// under way holds the shutdown up.
    pub async fn deliver_pushes_until(self: Arc<Self>, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        while !self.store.is_closing() {
            tokio::select! {
                () = &mut shutdown => return,
                _ = self.deliver_pushes() => {}
            }
            tokio::select! {
                () = &mut shutdown => return,
                () = tokio::time::sleep(POLL) => {}
            }
        }
    }

    /// Send due webhooks until none is due and none in flight (Dispatch wire 8.2): rows past
    /// their minute go, with or without trusted time, and then, with it, due rows are claimed
    /// and attempted, at most `push.concurrency` at once, a free slot claiming the next at
    /// once.
    pub async fn deliver_pushes(&self) -> PushRound {
        let mut round = PushRound::default();
        let Some(_work) = self.store.begin_work() else {
            return round;
        };
        // A service that sends no pushes claims and sends nothing: the rows wait, and go
        // unsent once their minute has passed, at the first run of a service that does.
        if !self.push_enabled {
            return round;
        }
        let mut dropped_at: Option<Instant> = None;
        let mut attempts = FuturesUnordered::new();
        // Attempts that ended while the worker waited on the database, to settle.
        let mut ended = Vec::new();
        loop {
            if dropped_at.is_none_or(|at| at.elapsed() >= POLL) {
                dropped_at = Some(Instant::now());
                let dropped =
                    polling(self.store.drop_stale_pushes(), &mut attempts, &mut ended).await;
                match dropped {
                    Ok(gone) => {
                        round.dropped += usize::try_from(gone).unwrap_or(usize::MAX);
                    }
                    Err(error) => tracing::warn!(%error, "push deliveries: dropping stale rows"),
                }
            }
            let free = self.push_concurrency.saturating_sub(attempts.len());
            // Nothing is sent without trusted time: `ts` would be untrusted (Dispatch wire 7.3).
            if free > 0 && self.time.read().trusted {
                // Before the claim, so each deadline ends before its lease does.
                let claimed_at = Instant::now();
                let claim = self.store.claim_pushes(free);
                match polling(claim, &mut attempts, &mut ended).await {
                    Ok(claimed) => {
                        for push in claimed {
                            attempts.push(async move {
                                let outcome = self.attempt(&push, claimed_at).await;
                                (push, outcome)
                            });
                        }
                    }
                    Err(error) => tracing::warn!(%error, "push deliveries: claiming rows"),
                }
            }
            while let Some((push, outcome)) = ended.pop() {
                let settle = self.settle(&push, outcome, &mut round);
                polling(settle, &mut attempts, &mut ended).await;
            }
            if attempts.is_empty() {
                break;
            }
            // The next attempt to end frees a slot; without one within a second, rows due
            // meanwhile are looked for.
            tokio::select! {
                Some(done) = attempts.next() => ended.push(done),
                () = tokio::time::sleep(POLL) => {}
            }
        }
        if round != PushRound::default() {
            tracing::debug!(
                delivered = round.delivered,
                failed = round.failed,
                dropped = round.dropped,
                "push deliveries"
            );
        }
        round
    }

    /// Record how `push`'s attempt went: the row goes, or is retried 20 s later.
    async fn settle(
        &self,
        push: &QueuedPush,
        outcome: Result<bool, Failure>,
        round: &mut PushRound,
    ) {
        let failure = match outcome {
            Ok(delivered) => {
                if delivered {
                    round.delivered += 1;
                    metrics::counter!("pubky_dispatch_push_webhooks_total", "result" => "delivered")
                        .increment(1);
                } else {
                    round.dropped += 1;
                }
                if let Err(error) = self.store.finish_push(push.id).await {
                    tracing::warn!(%error, "push deliveries: dropping a row");
                }
                return;
            }
            Err(failure) => failure,
        };
        round.failed += 1;
        metrics::counter!("pubky_dispatch_push_webhooks_total", "result" => failure.kind())
            .increment(1);
        tracing::info!(
            kind = failure.kind(),
            attempt = push.attempts,
            "push deliveries: a webhook failed"
        );
        if let Err(error) = self.store.fail_push(push.id).await {
            tracing::warn!(%error, "push deliveries: scheduling a retry");
        }
    }

    /// `push`'s registration, held while its webhook is signed, if it may be sent: the
    /// registration still names its push key and handle, the key isn't owed deleting, and
    /// the account still serves at this service, its newest `identity.json` naming this
    /// service's origin and a service key it holds (Dispatch wire 3.7). `None` otherwise:
    /// nothing is sent, and the registration stays as it is.
    async fn sendable(&self, push: &QueuedPush) -> Result<Option<HeldRegistration>, Failure> {
        // Held, so the key can't be owed deleting, and so deleted, until the signature is
        // made (`store::push_queue`).
        let held = self
            .store
            .hold_push_registration(push)
            .await
            .map_err(|error: StoreError| {
                tracing::warn!(%error, "push deliveries: reading a registration");
                Failure::Internal
            })?;
        let Some(held) = held else {
            return Ok(None);
        };
        let identity = held
            .identity
            .as_ref()
            .and_then(|doc| IdentityDoc::verify(doc, &held.identity_key).ok());
        // The key the account's newest document names may be one the service changed from,
        // which it keeps for the accounts that haven't followed yet (Dispatch spec 12.5).
        let serving = identity.as_ref().is_some_and(|doc| {
            doc.inbox().url == self.origin
                && self.keys.signer_for(&doc.inbox().service_key).is_some()
        });
        if !serving {
            return Ok(None);
        }
        Ok(Some(held))
    }

    /// One attempt of `push`, claimed at `claimed_at`: `Ok(true)` delivered, `Ok(false)`
    /// not to be sent ([`Service::sendable`]). It ends within 10 s of its claim: what comes
    /// before the connection has until 5 s, past which nothing is sent, and the connection
    /// has 5 s.
    async fn attempt(&self, push: &QueuedPush, claimed_at: Instant) -> Result<bool, Failure> {
        let send_by = claimed_at + SEND_BY;
        let signed = tokio::time::timeout_at(send_by, self.signed(push))
            .await
            .map_err(|_| Failure::Late)??;
        let Some((relay_url, signature, body)) = signed else {
            return Ok(false);
        };
        // Checked again: the worker may poll this attempt late, while it claims or settles.
        let now = Instant::now();
        if now > send_by {
            return Err(Failure::Late);
        }
        let deadline = claimed_at + Duration::from_millis(ATTEMPT_DEADLINE_MS.unsigned_abs());
        let post = self.post(&relay_url, &signature, body);
        tokio::time::timeout_at((now + ATTEMPT_TIMEOUT).min(deadline), post)
            .await
            .map_err(|_| Failure::Timeout)?
            .map(|()| true)
    }

    /// `push`'s webhook, signed while its registration is held: the relay URL to send it
    /// to, its `Dispatch-Signature` and its body. `None` when it isn't to be sent.
    async fn signed(
        &self,
        push: &QueuedPush,
    ) -> Result<Option<(String, String, Vec<u8>)>, Failure> {
        // A hold keeps a connection of the request pool: a few at most (`push_holds`).
        let _turn = self
            .push_holds
            .acquire()
            .await
            .map_err(|_| Failure::Internal)?;
        // A webhook of an account a restored database brought back after its erasure is
        // never sent: the account is erased again first (Dispatch spec 6.5). Only an identity
        // an erasure's record names is looked up.
        if self
            .marks
            .erasure(&push.account)
            .await
            .map_err(|_| Failure::Internal)?
            .is_some()
        {
            // The first row of Table 1 erases such an account again (Dispatch wire 7.3).
            let (found, _) = self
                .judge_at_step_two(&push.account)
                .await
                .map_err(|_| Failure::Internal)?;
            if found.is_none() {
                return Ok(None);
            }
        }
        let Some(held) = self.sendable(push).await? else {
            return Ok(None);
        };
        let signer = self.keys.signer(&push.push_key).await.map_err(|failure| {
            tracing::error!(%failure, "push deliveries: a push key");
            Failure::Internal
        })?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| Failure::Internal)?;
        let reading = self.time.read();
        if !reading.trusted {
            return Err(Failure::Internal);
        }
        let (body, signature) = signed_webhook(
            &signer,
            &held.relay_url,
            &push.handle,
            reading.base_ms,
            &nonce,
        )
        .ok_or(Failure::Refused)?;
        Ok(Some((held.relay_url.clone(), signature, body)))
    }

    /// POST a webhook through a test [`RelayRoute`] over plain HTTP.
    #[cfg(any(test, feature = "test-util"))]
    async fn post_routed(
        &self,
        route: &RelayRoute,
        host: &str,
        url: reqwest::Url,
        signature: &str,
        body: Vec<u8>,
    ) -> Result<(), Failure> {
        let addresses = match host.parse::<IpAddr>() {
            // An address literal was judged by `check_url`.
            Ok(ip) => vec![ip],
            Err(_) => (self.resolver)(host.to_owned())
                .await
                .map_err(|_| Failure::Unresolved)?,
        };
        self.check_relay_addresses(&addresses)
            .map_err(|_| Failure::Refused)?;
        let (url, targets) = if self.isolated_relays {
            routed_loopback(route, url, &addresses)?
        } else {
            routed(route, url, &addresses)?
        };
        let client = relay_client()
            .https_only(false)
            .resolve_to_addrs(host, &targets)
            .build()
            .map_err(|_| Failure::Internal)?;
        send_webhook_request(&client, url, signature, body).await
    }

    /// POST the webhook to `relay_url`, connecting only to an address checked now.
    async fn post(&self, relay_url: &str, signature: &str, body: Vec<u8>) -> Result<(), Failure> {
        #[cfg(any(test, feature = "test-util"))]
        if self.isolated_relays && self.relay_route.is_none() {
            return Err(Failure::Refused);
        }
        let host = check_url(relay_url, &UrlUse::Relay)
            .map_err(|_| Failure::Refused)?
            .host;
        let url = reqwest::Url::parse(relay_url).map_err(|_| Failure::Refused)?;

        #[cfg(any(test, feature = "test-util"))]
        if let Some(route) = &self.relay_route {
            return self.post_routed(route, &host, url, signature, body).await;
        }

        // Hyper skips `Resolve` for raw IP literals; check IP literals explicitly before
        // sending on the shared production client (Dispatch wire 8.2).
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.check_relay_addresses(&[ip])
                .map_err(|_| Failure::Refused)?;
        }
        let client = self
            .webhook_client
            .get_or_build(&self.resolver)
            .ok_or(Failure::Internal)?;
        send_webhook_request(&client, url, signature, body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors(name: &str) -> serde_json::Value {
        let path = format!("{}/../../spec/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(path).expect("vectors");
        serde_json::from_str(&text).expect("json")
    }

    fn text<'a>(value: &'a serde_json::Value, name: &str) -> &'a str {
        value[name].as_str().expect(name)
    }

    #[test]
    fn test_webhook_signed_as_the_vector() {
        let webhook = vectors("http.json")["webhook"].clone();
        // The fixed service key standing in for a push key, by its public half.
        let keys = vectors("keys.json");
        let key = keys["service_keys"]
            .as_array()
            .expect("service keys")
            .iter()
            .find(|key| key["public"] == webhook["service_key"])
            .expect("the service key");
        let secret: [u8; 32] = hex::decode(text(key, "secret_hex"))
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        let signer = ServiceSigner::new(Arc::new(ed25519_dalek::SigningKey::from_bytes(&secret)));
        let body: serde_json::Value =
            serde_json::from_str(text(&webhook, "body")).expect("body json");
        let nonce: [u8; 16] = pubky_dispatch_core::enc::unb64(text(&body, "nonce"))
            .expect("b64")
            .try_into()
            .expect("16 bytes");
        let sent_at = pubky_dispatch_core::time::parse_rfc3339(text(&body, "ts")).expect("ts");
        let (made, signature) = signed_webhook(
            &signer,
            text(&webhook, "relay_url"),
            text(&body, "handle"),
            sent_at,
            &nonce,
        )
        .expect("signed");
        assert_eq!(made, text(&webhook, "body").as_bytes());
        assert_eq!(signature, text(&webhook["headers"], "dispatch-signature"));
    }

    /// The next attempt is a webhook of its own, with a fresh nonce (Dispatch wire 8.2).
    #[tokio::test]
    async fn test_webhook_that_an_http_2_relay_refuses_is_not_repeated() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let url = format!("http://{}/v1/hook", listener.local_addr().expect("address"));
        let mut refused = 0;
        let relay = async {
            loop {
                let (socket, _) = listener.accept().await.expect("connection");
                let mut requests = h2::server::handshake(socket).await.expect("HTTP/2");
                while let Some(Ok((_, mut respond))) = requests.accept().await {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    refused += 1;
                }
            }
        };
        let client = relay_client()
            .http2_prior_knowledge()
            .build()
            .expect("client");
        tokio::select! {
            answer = client.post(url).body("{}").send() => assert!(answer.is_err()),
            () = relay => {}
        }
        assert_eq!(refused, 1);
    }

    #[tokio::test]
    async fn test_webhook_dns_resolver_classifies_unresolved_and_refused_per_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use reqwest::dns::{Name, Resolve};

        // Direct `Resolve` checks: public addresses pass on port 443; private, loopback,
        // mixed, and empty lists return `RelayResolveError::Refused`; resolver errors return
        // `RelayResolveError::Unresolved`.
        let public_ips: Vec<IpAddr> = vec![
            "93.184.216.34".parse().expect("v4"),
            "2606:4700::1111".parse().expect("v6"),
        ];
        let expected_targets: Vec<SocketAddr> = public_ips
            .iter()
            .map(|ip| SocketAddr::new(*ip, 443))
            .collect();
        let ok_resolver = RelayDnsResolver {
            resolver: Arc::new(move |_host: String| {
                let ips = public_ips.clone();
                Box::pin(async move { Ok(ips) })
            }),
        };
        let resolved: Vec<SocketAddr> = ok_resolver
            .resolve("push.example".parse::<Name>().expect("name"))
            .await
            .expect("public addresses accepted")
            .collect();
        assert_eq!(resolved, expected_targets);

        let refused_direct = RelayDnsResolver {
            resolver: Arc::new(|_host: String| {
                Box::pin(async { Ok(vec!["127.0.0.1".parse::<IpAddr>().expect("loopback")]) })
            }),
        };
        let err = refused_direct
            .resolve("push.example".parse::<Name>().expect("name"))
            .await
            .err()
            .expect("loopback refused");
        assert_eq!(
            err.downcast_ref::<RelayResolveError>(),
            Some(&RelayResolveError::Refused)
        );

        let unresolved_direct = RelayDnsResolver {
            resolver: Arc::new(|_host: String| {
                Box::pin(async { Err(std::io::Error::other("no such host")) })
            }),
        };
        let err = unresolved_direct
            .resolve("push.example".parse::<Name>().expect("name"))
            .await
            .err()
            .expect("unresolved error");
        assert_eq!(
            err.downcast_ref::<RelayResolveError>(),
            Some(&RelayResolveError::Unresolved)
        );

        let blocked_cases: [Vec<IpAddr>; 5] = [
            vec![],
            vec!["127.0.0.1".parse().expect("loopback")],
            vec!["::1".parse().expect("v6 loopback")],
            vec!["10.0.0.1".parse().expect("private")],
            vec![
                "93.184.216.34".parse().expect("public"),
                "10.0.0.1".parse().expect("private"),
            ],
        ];
        for blocked in blocked_cases {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let ips = blocked.clone();
            let client = build_webhook_client(Arc::new(move |_host: String| {
                counter.fetch_add(1, Ordering::SeqCst);
                let ips = ips.clone();
                Box::pin(async move { Ok(ips) })
            }))
            .expect("client");
            let url = reqwest::Url::parse("https://push.example/v1/hook").expect("url");
            for expected_calls in 1..=2 {
                let outcome = send_webhook_request(&client, url.clone(), "sig", Vec::new()).await;
                assert_eq!(outcome, Err(Failure::Refused), "blocked={blocked:?}");
                assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let client = build_webhook_client(Arc::new(move |_host: String| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(std::io::Error::other("no such host")) })
        }))
        .expect("client");
        let url = reqwest::Url::parse("https://push.example/v1/hook").expect("url");
        for expected_calls in 1..=2 {
            let outcome = send_webhook_request(&client, url.clone(), "sig", Vec::new()).await;
            assert_eq!(outcome, Err(Failure::Unresolved));
            assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
        }
    }

    #[tokio::test]
    async fn test_webhook_client_re_resolves_and_opens_fresh_connection_each_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use reqwest::dns::{Addrs, Name, Resolve, Resolving};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct CountingLoopback {
            target: SocketAddr,
            calls: Arc<AtomicUsize>,
        }

        impl Resolve for CountingLoopback {
            fn resolve(&self, _name: Name) -> Resolving {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let target = self.target;
                Box::pin(async move {
                    let addrs: Addrs = Box::new(std::iter::once(target));
                    Ok(addrs)
                })
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let addr = listener.local_addr().expect("addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_server = accepted.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                accepted_server.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = socket.read(&mut chunk).await.expect("read");
                        if read == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..read]);
                    }
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )
                        .await;
                    let _ = socket.flush().await;
                    let _ = socket.read(&mut chunk).await;
                });
            }
        });

        let resolve_calls = Arc::new(AtomicUsize::new(0));
        let client = relay_client()
            .dns_resolver(Arc::new(CountingLoopback {
                target: addr,
                calls: resolve_calls.clone(),
            }))
            .build()
            .expect("client");
        let url = reqwest::Url::parse(&format!("http://push.example:{}/v1/hook", addr.port()))
            .expect("url");

        for expected in 1..=2 {
            let outcome = send_webhook_request(&client, url.clone(), "sig", Vec::new()).await;
            assert_eq!(outcome, Ok(()));
            assert_eq!(resolve_calls.load(Ordering::SeqCst), expected);
        }
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server finished")
            .expect("server task");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_webhook_client_cache_retries_after_initial_build_failure_and_caches_success() {
        let cache = WebhookClientCache {
            client: parking_lot::Mutex::new(None),
        };
        let mut attempts = 0usize;
        let first = cache.get_or_build_with(|| {
            attempts += 1;
            None
        });
        assert!(first.is_none());
        assert_eq!(attempts, 1);

        let second = cache.get_or_build_with(|| {
            attempts += 1;
            relay_client().build().ok()
        });
        assert!(second.is_some());
        assert_eq!(attempts, 2);

        let third = cache.get_or_build_with(|| {
            attempts += 1;
            None
        });
        assert!(third.is_some());
        assert_eq!(
            attempts, 2,
            "cached client must be reused without rebuilding"
        );
    }
}
