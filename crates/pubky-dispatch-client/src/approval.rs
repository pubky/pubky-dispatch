//! Approval delivery over a retained Pubky Auth inbox (Dispatch wire 3.10.1).
//!
//! Enable `approval-inbox`. On native targets, run the asynchronous calls on
//! a Tokio runtime with timers enabled. The host supplies a reqwest 0.13
//! client with its TLS settings and redirects disabled.
//!
//! [`Inbox::read`] and [`Inbox::acknowledge`] take any [`InboxRelay`], so a host without
//! reqwest can supply its own HTTP, timer and clock. On `wasm32-unknown-unknown` this is
//! the only way: the module holds the app's side alone, without the signer's delivery, and
//! uses no Tokio runtime and no system clock. A browser page implements [`InboxRelay`] with
//! `fetch`. The app host guide says what the page and the relay must set up. Secrets are
//! zeroized in wasm memory only, which doesn't clear the copies JavaScript holds.
//!
//! The host owns consent, storage, grant issuance and enrollment verification.
//! Reading never acknowledges a message. Store the receipt with the accepted
//! enrollment so cleanup can resume without repeating acceptance or issuing a grant.

#[cfg(not(target_arch = "wasm32"))]
mod http;
mod link;
mod message;
mod relay;
#[cfg(not(target_arch = "wasm32"))]
mod send;
#[cfg(test)]
mod tests;

use std::time::Duration;

use futures_util::{StreamExt, TryStreamExt, stream};
use pubky_dispatch_core::records::ApprovalClaim;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
pub use http::InboxHttp;
pub use link::ApprovalLink;
use message::Index;
pub use relay::{InboxRelay, RelayBody, RelayRequest, RelayResponse};
#[cfg(not(target_arch = "wasm32"))]
pub use send::{Abandoned, DeliveryWindow, check_capacity};

const PART: usize = 2048;
const MAX_BYTES: usize = 1024 * 1024;
const PARALLEL: usize = 6;

/// A failure without request bytes, channel URLs or auth secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The grant link is missing a required field or is ambiguous.
    #[error("invalid sign-in link")]
    InvalidLink,
    /// The signed request is invalid or names another grant, or its body isn't written in the
    /// form the link carries.
    #[error("invalid app request")]
    InvalidRequest,
    /// The proposed origin is not a Dispatch origin.
    #[error("invalid Dispatch origin")]
    InvalidOrigin,
    /// The relay does not name a retained inbox.
    #[error("invalid approval inbox")]
    InvalidInbox,
    /// The delivered message or receipt is incomplete or inconsistent.
    #[error("invalid approval message")]
    InvalidMessage,
    /// The signed claim is missing or outside the format limits.
    #[error("invalid approval claim")]
    InvalidClaim,
    /// Delivery would exceed the configured quota, including the grant.
    #[error("insufficient relay capacity")]
    Capacity,
    /// The operation ran out of time.
    #[error("approval delivery timed out")]
    Timeout,
    /// The request could not be prepared or completed.
    #[error("approval transport unavailable")]
    Unavailable,
    /// A single HTTP message exceeded its allowed size.
    #[error("approval message exceeds {limit} bytes")]
    Oversized {
        /// Maximum bytes in this message.
        limit: usize,
    },
    /// The relay returned a non-success status. Never retry a 413 unchanged.
    #[error("approval relay returned HTTP {status}")]
    Server {
        /// HTTP status.
        status: u16,
        /// Retry-After as a duration at the time of the response.
        retry_after: Option<Duration>,
    },
}

impl Error {
    /// Minimum delay before another request on a throttled or busy relay.
    /// Use checked arithmetic when scheduling. If the delay exceeds the
    /// remaining delivery window, stop instead of shortening it.
    pub fn backoff(&self) -> Option<Duration> {
        match self {
            Self::Server {
                status: 429 | 503,
                retry_after,
            } => Some(retry_after.unwrap_or_default().max(Duration::from_secs(1))),
            _ => None,
        }
    }
}

/// The relay and secret from one sign-in. Keep both in protected storage.
pub struct Inbox {
    relay: Url,
    secret: Zeroizing<[u8; 32]>,
}

/// A received claim. The host must verify its signature, issuer and request.
pub struct Delivery {
    /// Original signed claim bytes, including the trailing signature.
    pub claim: Vec<u8>,
    /// Save atomically with acceptance, then call [`Inbox::acknowledge`].
    pub receipt: Receipt,
}

/// Deletion progress bound to the original inbox. Contains no secret or URL.
/// Restore only from the same protected, integrity-checked store as the acceptance.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    channel: [u8; 32],
    #[serde(deserialize_with = "Option::deserialize")]
    index: Option<Index>,
    next: usize,
}

impl Receipt {
    fn pieces(&self) -> usize {
        self.index.as_ref().map_or(0, Index::count)
    }
}

fn check_claim(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() <= MAX_BYTES
        && ApprovalClaim::from_plaintext(bytes).is_ok_and(|claim| !claim.json().is_empty())
    {
        Ok(())
    } else {
        Err(Error::InvalidClaim)
    }
}

fn delete_budget(count: usize) -> Duration {
    Duration::from_secs(5 + 2 * count.div_ceil(PARALLEL) as u64)
}

fn fingerprint(url: &Url) -> [u8; 32] {
    *blake3::hash(url.as_str().as_bytes()).as_bytes()
}

impl Inbox {
    /// Restore the inbox for the original sign-in, for example after acceptance.
    ///
    /// # Errors
    ///
    /// Rejects a relay other than a plain HTTP(S) inbox endpoint.
    pub fn new(relay: Url, secret: [u8; 32]) -> Result<Self, Error> {
        if !matches!(relay.scheme(), "http" | "https")
            || !relay.has_host()
            || !relay.username().is_empty()
            || relay.password().is_some()
            || relay.query().is_some()
            || relay.fragment().is_some()
            || !(relay.path().ends_with("/inbox") || relay.path().ends_with("/inbox/"))
        {
            return Err(Error::InvalidInbox);
        }
        Ok(Self {
            relay,
            secret: Zeroizing::new(secret),
        })
    }

    /// Read a complete claim within one deadline. A timeout, including HTTP 408,
    /// returns `None`. Read again on the same inbox while messages remain.
    ///
    /// # Errors
    ///
    /// Rejects malformed or mixed messages and reports transport errors.
    /// A GET returning 404 is an [`Error::Server`], not a long-poll timeout.
    pub async fn read(
        &self,
        host: &(impl InboxRelay + ?Sized),
        wait: Duration,
    ) -> Result<Option<Delivery>, Error> {
        if wait.is_zero() {
            return Ok(None);
        }
        let read = self.receive(|url, limit| relay::get(host, url, limit));
        relay::within(host, wait, read).await.unwrap_or(Ok(None))
    }

    async fn receive<F>(&self, get: impl Fn(Url, usize) -> F) -> Result<Option<Delivery>, Error>
    where
        F: Future<Output = Result<Option<Vec<u8>>, Error>>,
    {
        let url = self.channel()?;
        let Some(body) = get(url.clone(), PART).await? else {
            return Ok(None);
        };
        let plain = self.decrypt(&body)?;
        let (claim, index) = if plain.len() < 64 {
            let index = Index::decode(&plain)?;
            let Some(claim) = self.collect(&get, &index).await? else {
                return Ok(None);
            };
            (claim, Some(index))
        } else {
            (plain, None)
        };
        check_claim(&claim)?;
        Ok(Some(Delivery {
            claim,
            receipt: Receipt {
                channel: fingerprint(&url),
                index,
                next: 0,
            },
        }))
    }

    async fn collect<F>(
        &self,
        get: &impl Fn(Url, usize) -> F,
        index: &Index,
    ) -> Result<Option<Vec<u8>>, Error>
    where
        F: Future<Output = Result<Option<Vec<u8>>, Error>>,
    {
        let mut sealed = vec![0; index.size()];
        let mut reads = stream::iter(0..index.count())
            .map(|i| async move {
                let start = i * PART;
                let len = PART.min(index.size() - start);
                let bytes = get(index.piece(self, i)?, len).await?;
                Ok::<_, Error>((start, len, bytes))
            })
            .buffer_unordered(PARALLEL);
        while let Some((start, len, bytes)) = reads.try_next().await? {
            let Some(bytes) = bytes else {
                return Ok(None);
            };
            if bytes.len() != len {
                return Err(Error::InvalidMessage);
            }
            sealed
                .get_mut(start..start + len)
                .ok_or(Error::InvalidMessage)?
                .copy_from_slice(&bytes);
        }
        if !index.matches(&sealed) {
            return Err(Error::InvalidMessage);
        }
        self.decrypt(&sealed).map(Some)
    }

    /// Delete accepted pieces first and the original message last. On failure,
    /// save the updated receipt and retry cleanup independently of acceptance.
    ///
    /// # Errors
    ///
    /// Fails on a mismatched receipt or if any deletion fails or times out.
    pub async fn acknowledge(
        &self,
        host: &(impl InboxRelay + ?Sized),
        receipt: &mut Receipt,
    ) -> Result<(), Error> {
        let budget = delete_budget(receipt.pieces().saturating_sub(receipt.next));
        let cleanup = self.cleanup(receipt, |url| relay::delete(host, url));
        relay::within(host, budget, cleanup)
            .await
            .unwrap_or(Err(Error::Timeout))
    }

    async fn cleanup<F>(
        &self,
        receipt: &mut Receipt,
        delete: impl Fn(Url) -> F,
    ) -> Result<(), Error>
    where
        F: Future<Output = Result<(), Error>>,
    {
        let delete = &delete;
        let root = self.channel()?;
        let count = receipt.pieces();
        if receipt.channel != fingerprint(&root) || receipt.next > count {
            return Err(Error::InvalidMessage);
        }
        if let Some(index) = &receipt.index {
            while receipt.next < count {
                let end = count.min(receipt.next + PARALLEL);
                stream::iter(receipt.next..end)
                    .map(Ok)
                    .try_for_each_concurrent(PARALLEL, |i| async move {
                        delete(index.piece(self, i)?).await
                    })
                    .await?;
                receipt.next = end;
            }
        }
        delete(root).await
    }
}
