//! The client's error types, one per layer: the host store ([`StoreError`]), the transport
//! ([`TransportError`]) and the Dispatch client ([`ClientError`]).
//!
//! No message quotes a body, a document's text, decrypted plaintext or key material: each
//! names the rule or the member that failed.

use pubky_dispatch_core::chain::ChainError;
use pubky_dispatch_core::http::{ErrorCode, Retry};

/// A failure of the host's [`crate::store::StateStore`].
///
/// The variants tell the crates what they may assume about the state after the failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// Another owner holds a namespace; no writes were applied.
    #[error("the store namespace is in use")]
    InUse,
    /// The conditional writer no longer owns its namespace; no writes were applied.
    #[error("the store namespace is not owned by this handle")]
    NotOwner,
    /// Nothing was applied: the call may be retried.
    #[error("the store is unavailable; nothing was applied")]
    Unavailable,
    /// The writes may or may not have been applied: the caller reads its state again before
    /// it goes on.
    #[error("the store can't tell whether the writes were applied")]
    Unknown,
    /// The store is out of space; nothing was applied.
    #[error("the store is full")]
    Full,
    /// A stored value failed its own checks.
    #[error("a stored value is corrupt")]
    Corrupt,
    /// A write batch, or one value in it, over the working sizes
    /// ([`crate::store::MAX_VALUE_BYTES`], [`crate::store::MAX_BATCH_BYTES`]), refused before
    /// the host sees it. Nothing was applied. It is the writes' fault, not the store's: the
    /// same writes are refused again, however often they are retried.
    #[error("the writes would take {size} bytes, over the {cap}-byte size")]
    TooLarge {
        /// The size in bytes of the value, or of the batch with the refused write.
        size: u64,
        /// The cap.
        cap: u64,
    },
    /// Any other failure, described by the host. Nothing was applied.
    #[error("store: {0}")]
    Other(String),
}

impl From<BatchError> for StoreError {
    /// A size refusal is [`StoreError::TooLarge`]; a write in another namespace,
    /// [`StoreError::Other`].
    fn from(error: BatchError) -> Self {
        match error {
            BatchError::ValueTooLarge { size, cap } | BatchError::BatchTooLarge { size, cap } => {
                StoreError::TooLarge { size, cap }
            }
            BatchError::Namespace => StoreError::Other(error.to_string()),
        }
    }
}

/// A write batch over the working sizes, refused before the host sees it
/// ([`crate::store::MAX_VALUE_BYTES`], [`crate::store::MAX_BATCH_BYTES`]).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BatchError {
    /// One value is over the per-value size.
    #[error("a value of {size} bytes is over the {cap}-byte value size")]
    ValueTooLarge {
        /// The value's size in bytes.
        size: u64,
        /// The cap.
        cap: u64,
    },
    /// The batch is over the per-batch size.
    #[error("the batch would take {size} bytes, over the {cap}-byte batch size")]
    BatchTooLarge {
        /// The batch's size in bytes with the refused write.
        size: u64,
        /// The cap.
        cap: u64,
    },
    /// A namespace this crate doesn't write (the client writes only `client/<app_id>`).
    #[error("namespace isn't the client's own")]
    Namespace,
}

/// A failure to carry a request to the Dispatch or its answer back.
///
/// None of these is an answer of the Dispatch: a request that failed here may or may not have
/// reached it, so a write is resent with the same bytes (Dispatch wire 2.1). The two that
/// say nothing was sent, [`TransportError::Refused`] and [`TransportError::Connect`], are
/// relied on: a batch whose first send fails with one is kept as never sent, so a
/// transport returns them only when no byte of the request left.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The transport could not establish a timely first handoff.
    #[error("the first handoff cannot be established")]
    FirstSendUnavailable,
    /// The exclusive deadline passed before the guarded request could be released.
    #[error("the first-handoff deadline has passed")]
    FirstSendExpired,
    /// The origin, or an address its host resolves to, isn't one the client may connect to
    /// (Dispatch wire 7.1, 8.2). Nothing was sent.
    #[error("refused origin: {0}")]
    Refused(String),
    /// No connection could be made. Nothing was sent.
    #[error("connection failed: {0}")]
    Connect(String),
    /// The call took longer than its timeout.
    #[error("timed out")]
    Timeout,
    /// The app stopped waiting for the answer, or didn't ask, as another call waited for the app
    /// ([`crate::app::OpBatch::gives_way_to`], [`crate::app::App::reads_give_way_to`]). The
    /// request may have arrived.
    #[error("gave way to another call")]
    GaveWay,
    /// The answer is larger than the transport accepts.
    #[error("the answer is over {0} bytes")]
    TooLarge(u64),
    /// The request couldn't be built, for example a header value that isn't text.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// An answer came with a header the response signature decides on,
    /// `Dispatch-Service-Signature`, `Dispatch-Server-Time` or `Dispatch-Head`, more than once or
    /// with a value that isn't printable ASCII, which the transport can't hand on exactly:
    /// the client takes it as an answer whose signature doesn't verify (Dispatch wire 7.1).
    #[error("an answer whose signed headers don't read, status {status}")]
    UnreadableSignedHeader {
        /// The HTTP status.
        status: u16,
    },
    /// Any other failure.
    #[error("transport: {0}")]
    Other(String),
}

/// A failure of a call to the Dispatch.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// A recovery notice held by the own app forbids a write to this service.
    #[error("the app holds a recovery notice for generation {generation}")]
    OwnRecoveryRequired {
        /// The generation that stopped serving the account.
        generation: u64,
    },
    /// The owner is awaiting the original response to a signed display read.
    #[error("the display read is awaiting its original response")]
    DisplayReadPending,
    /// An error answer of the Dispatch, checked with the pinned service key (Dispatch wire 7.1,
    /// 7.6).
    #[error("{code}: {message}")]
    Dispatch {
        /// The HTTP status.
        status: u16,
        /// The error code, which fixes the status.
        code: ErrorCode,
        /// The service's message.
        message: String,
        /// The answer's `current`, `null` when absent (Dispatch wire 7.6).
        current: serde_json::Value,
        /// `known_version`, which only `409 identity_needed` carries; `None` when absent or
        /// `null` (Dispatch wire 7.1).
        known_version: Option<u64>,
        /// `retry_after` in seconds, on `429 rate_limited` (Dispatch wire 7.6).
        retry_after: Option<u64>,
        /// Whether the answer carried a head, which a creation conflict never does (Dispatch
        /// wire 7.1).
        head_present: bool,
    },
    /// An error answer checked as [`ClientError::Dispatch`] is, whose code this client doesn't
    /// know, as a later service may give one: a refusal of this request, read by its status
    /// ([`ClientError::retry`]). It is final for no bytes, so it says nothing of an earlier send
    /// of them (Dispatch wire 7.6).
    #[error("{code} (status {status}), a code this client doesn't know")]
    UnknownCode {
        /// The HTTP status, a `4xx` or `5xx`.
        status: u16,
        /// The code: 1 to 64 characters `a` to `z`, `0` to `9` and `_`, for a log.
        code: String,
        /// `retry_after` in seconds, where the answer gives one (Dispatch wire 7.6).
        retry_after: Option<u64>,
    },
    /// The request didn't reach the Dispatch, or its answer didn't come back.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The response signature didn't verify with the pinned service key, or the response
    /// carried none, so nothing in it was used (Dispatch wire 7.1). An intermediary's answer,
    /// or the service's own under a key it changed to (Dispatch spec 12.5), comes back this
    /// way: the status is kept, as a signer whose erasure is in doubt counts such a `404`
    /// (Dispatch wire 7.4.16 "The signer's `404`").
    #[error("the response signature didn't verify (status {status})")]
    BadServiceSignature {
        /// The response's HTTP status, unauthenticated.
        status: u16,
    },
    /// The signed public-read time is outside the reader's window (Dispatch wire 7.1).
    #[error("the public identity response is stale (signed time {server_time_ms})")]
    StaleAnswer {
        /// The signed service time, in Unix milliseconds.
        server_time_ms: u64,
    },
    /// An error answer the service gave before it read the request's body: a `413
    /// too_large`, a `429 rate_limited` or a `404 not_found`, its signature verified with the
    /// pinned key and the empty body field. It binds the request without its body, so it may
    /// answer a request whose length was changed on the way: it is final for nothing, and
    /// the call failed as when no answer comes (Dispatch wire 7.1).
    #[error("{code} before the body was read (status {status})")]
    BodyUnread {
        /// The HTTP status.
        status: u16,
        /// The error code, which fixes the status.
        code: ErrorCode,
        /// `retry_after` in seconds, on `429 rate_limited` (Dispatch wire 7.6).
        retry_after: Option<u64>,
    },
    /// The request's body is over its call's cap (Dispatch wire 7.1 Body caps), so it wasn't
    /// sent: a refusal for good, since the same bytes are over the cap every time.
    #[error("the body is over its call's cap of {cap} bytes")]
    BodyOverCap {
        /// The call's cap, in bytes.
        cap: usize,
    },
    /// The client holds no pinned service key, so the call wasn't sent: only an enrollment
    /// is sent without one (Dispatch wire 7.1, Dispatch spec 6.1).
    #[error("no pinned service key; only an enrollment is sent without one")]
    Unpinned,
    /// An answer, checked with the pinned key, that doesn't read as the wire format gives
    /// it. The text names the rule or the member, never the body.
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    /// A head or a transition proof that doesn't verify with the service key, or proofs that
    /// don't bind the batch sent (Dispatch wire 6.5, 6.7). Signed by the service, it is
    /// evidence of misbehaviour, handled as a rollback (Dispatch spec 10.1).
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// A document that fails a check of the core.
    #[error(transparent)]
    Core(#[from] pubky_dispatch_core::Error),
    /// A call these credentials can't make, or arguments the wire format doesn't allow; it
    /// wasn't sent.
    #[error("usage: {0}")]
    Usage(String),
}

impl ClientError {
    /// Whether the same request may succeed later, by the Retry column of Dispatch spec 6.4,
    /// for an error answer of the Dispatch; `None` for every other failure. An answer with a
    /// code this client doesn't know says so by its status: `429`, `408`, `425` and `5xx` ask
    /// to try again later, after its `retry_after` where it gives one, and any other `4xx` is
    /// a refusal that is final for no bytes, `None` (Dispatch wire 7.6).
    pub fn retry(&self) -> Option<Retry> {
        match self {
            ClientError::Dispatch { code, .. } => Some(code.retry()),
            ClientError::UnknownCode { status: 429, .. }
            | ClientError::UnknownCode {
                status: 408 | 425 | 500..,
                retry_after: Some(_),
                ..
            } => Some(Retry::AfterRetryAfter),
            ClientError::UnknownCode {
                status: 408 | 425 | 500..,
                ..
            } => Some(Retry::Yes),
            _ => None,
        }
    }

    /// The code of a refusal this client doesn't know, other than one that asks to try again
    /// later ([`ClientError::retry`]); `None` for every other failure.
    pub(crate) fn unknown_refusal(&self) -> Option<&str> {
        match self {
            ClientError::UnknownCode { code, .. } if self.retry().is_none() => Some(code),
            _ => None,
        }
    }

    /// The text of the error code of an answer of the Dispatch, for a log: a code this client
    /// doesn't know included, which [`ClientError::code`] leaves out.
    pub fn code_text(&self) -> Option<&str> {
        match self {
            ClientError::UnknownCode { code, .. } => Some(code),
            _ => self.code().map(ErrorCode::as_str),
        }
    }

    /// The error code of an answer of the Dispatch; `None` for every other failure, an answer
    /// given before the body was read ([`ClientError::BodyUnread`]) or with a code this client
    /// doesn't know ([`ClientError::UnknownCode`]) included.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            ClientError::Dispatch { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Whether this is the service's word that it doesn't host the identity: `404
    /// not_found` with `current: { "hosted": false }`, checked with the pinned service key,
    /// which the service gives only for an account it doesn't hold, one never enrolled there
    /// or one erased (Dispatch wire 7.3 step 2, 7.4.16 "Afterwards").
    pub fn is_not_hosted(&self) -> bool {
        matches!(
            self,
            ClientError::Dispatch {
                status: 404,
                code: ErrorCode::NotFound,
                current,
                ..
            } if *current == pubky_dispatch_core::http::not_hosted_current()
        )
    }

    /// The service answered that it holds another account of the identity than the one the
    /// request names ([`pubky_dispatch_core::http::is_creation_conflict`]). It is the service's
    /// word alone, checked with the pinned service key.
    pub fn is_creation_conflict(&self) -> bool {
        match self {
            ClientError::Dispatch {
                status,
                code,
                current,
                head_present,
                ..
            } => pubky_dispatch_core::http::is_creation_conflict(
                *status,
                *code,
                Some(current),
                *head_present,
            ),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_error_retry_follows_the_code() {
        let error = ClientError::Dispatch {
            status: 429,
            code: ErrorCode::RateLimited,
            message: "too many requests".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: Some(37),
            head_present: false,
        };
        assert_eq!(error.retry(), Some(Retry::AfterRetryAfter));
        assert_eq!(error.code(), Some(ErrorCode::RateLimited));
        assert_eq!(error.to_string(), "429 rate_limited: too many requests");
    }

    #[test]
    fn test_client_error_not_hosted_is_only_the_signed_404() {
        let not_found = |current: serde_json::Value| ClientError::Dispatch {
            status: 404,
            code: ErrorCode::NotFound,
            message: "not found".into(),
            current,
            known_version: None,
            retry_after: None,
            head_present: false,
        };
        assert!(not_found(pubky_dispatch_core::http::not_hosted_current()).is_not_hosted());
        // The `404` of a missing object at a hosted account, and one nobody can check, aren't.
        assert!(!not_found(serde_json::Value::Null).is_not_hosted());
        assert!(!not_found(serde_json::json!({ "hosted": true })).is_not_hosted());
        assert!(!ClientError::BadServiceSignature { status: 404 }.is_not_hosted());
    }

    #[test]
    fn test_client_error_retry_is_none_for_local_failures() {
        assert_eq!(ClientError::Unpinned.retry(), None);
        assert_eq!(
            ClientError::Transport(TransportError::Timeout).retry(),
            None
        );
        assert_eq!(
            ClientError::BadServiceSignature { status: 404 }.code(),
            None
        );
    }
}
