//! Push, the app's side (Dispatch spec 9; Dispatch wire 8.1, 8.3).
//!
//! A registration is the app's, at its current service, in three steps:
//!
//! 1. **Start** (`PUT /push` without handles): the service mints a push key, or answers the
//!    registration it holds for the same relay, unchanged. A start replaces a registration
//!    only when it names that registration's push key (`replaces`): that is how the app
//!    rotates its push key, takes over after a restore or moves to another relay.
//!    A start for another relay without `replaces` gets `409 conflict` with the current
//!    key, which the app then names.
//! 2. **Relay**: the device registers its token with the vendor's relay, bound to that push
//!    key, through [`HttpPushRelay`] (for the reference relay's `POST /v1/register`) or the
//!    host's own [`PushRelay`]; the relay answers an opaque handle.
//! 3. **Set** (`PUT /push` with the handles and the push key): a push key that isn't the
//!    current registration's is `409 conflict`, and the app starts again. The list replaces
//!    the service's, so an app on several devices sends the merged list: this device's
//!    handle and those of its other devices bound to the same push key, which the host
//!    shares through its own device sync ([`App::push_handles`],
//!    [`App::take_device_push_handles`]; Dispatch wire 8.1).
//!
//! Each step is committed as it completes, so a crash resumes with the same requests: a
//! start is idempotent without a nonce. A rotation whose answer was lost is retried naming
//! the key it replaced; the service answers `409 conflict` with the key now current, which
//! the app takes, since the registration is the app's. After a provider change the next
//! service holds no registration, so the app starts afresh there; when the app stops being
//! current the service drops it, and the app drops its setting.
//!
//! Every call goes in turns, with the app free in between and while the relay is asked
//! ([`App::push_turn`]). A turn makes one step at the service: one write at most, right after the
//! look at the app's own entry that it needs. A look counts only in the turn that made it, and what
//! the app keeps when a turn starts decides whether the call goes on.

use std::sync::Arc;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::json::parse_json;
use pubky_dispatch_core::net::{UrlUse, check_url};
use serde::{Deserialize, Serialize};

use super::App;
use super::error::{AppError, Refusal};
use super::events::AppEvent;
use super::session::CommitWriter;
use super::state::Reader;
use crate::client::answers::{PushAnswer, PushSetting};
use crate::error::{ClientError, TransportError};
use crate::transport::{BoxFuture, Header, Request, Response, TimeoutClass, Transport};

/// The longest handle the app keeps from a relay, its own bound on the opaque handle
/// (Dispatch spec 9 step 2).
pub const MAX_HANDLE_BYTES: usize = 1024;

/// The most handles one registration holds, one per device (Dispatch wire 8.1).
pub const MAX_HANDLES: usize = 8;

/// The longest device token [`HttpPushRelay`] sends to the reference push relay.
pub const MAX_DEVICE_TOKEN_BYTES: usize = 4096;

/// The largest response body [`HttpPushRelay`] reads from `POST /v1/register`.
pub const MAX_RELAY_RESPONSE_BYTES: usize = 16 * 1024;

/// The reference push relay's registration path.
const REGISTER_PATH: &str = "/v1/register";

/// The key of the push setting (`STATE.md`, "Moves, recovery and push").
pub(crate) const KEY: &str = "push";

/// The key of the handles of the app's other devices.
pub(crate) const DEVICES_KEY: &str = "push/devices";

/// Push handles bound to one push key: this device's, from [`App::push_handles`], for the
/// host's device sync to share, and the other devices', given back through
/// [`App::take_device_push_handles`]. Its `Debug` shows no handle.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushHandles {
    /// The push key the handles are bound to.
    #[serde(with = "pubky_dispatch_core::enc::serde_b64")]
    pub push_key: [u8; 32],
    /// The handles.
    pub handles: Vec<String>,
}

impl std::fmt::Debug for PushHandles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PushHandles({} handles)", self.handles.len())
    }
}

/// A failure to register a device with a push relay (Dispatch spec 9 step 2).
///
/// Tells apart a lasting refusal ([`PushRelayError::Refused`]) from a failure that may pass
/// ([`PushRelayError::Unavailable`] and transient [`PushRelayError::Transport`] failures).
/// No variant carries a device token, a push key, a handle or a raw response body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PushRelayError {
    /// The relay refused the registration for good, or the inputs failed a local check
    /// before anything was sent (for example, HTTP `400`, `404`, `413`, `429 quota_exceeded`,
    /// an invalid device token or a relay URL outside the configured origin). Retrying the
    /// same inputs unchanged won't succeed.
    #[error("push relay refused: {reason}")]
    Refused {
        /// The HTTP status the relay answered with, if the request reached it.
        status: Option<u16>,
        /// Why the registration was refused, without tokens, keys, handles or raw bodies.
        reason: String,
    },
    /// A failure that may pass (for example, HTTP `408`, `429 rate_limited`, `500`, `502`,
    /// `503` or an unreadable answer): retrying later may succeed.
    #[error("push relay unavailable: {reason}")]
    Unavailable {
        /// The HTTP status the relay answered with, if one was received.
        status: Option<u16>,
        /// Retry delay in seconds from the relay's answer, if any.
        retry_after: Option<u64>,
        /// Why the call failed, without tokens, keys, handles or raw bodies.
        reason: String,
    },
    /// The request didn't reach the relay, or its answer didn't come back.
    #[error(transparent)]
    Transport(#[from] TransportError),
}

impl PushRelayError {
    /// Whether retrying the same inputs unchanged is refused for good.
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            Self::Refused { .. }
                | Self::Transport(TransportError::Refused(_) | TransportError::InvalidRequest(_))
        )
    }

    /// The retry delay in seconds the relay asked for, if any.
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Unavailable { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// The APNs gateway environment for an iOS device token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApnsEnv {
    /// Apple production APNs gateway.
    Production,
    /// Apple sandbox APNs gateway.
    Sandbox,
}

/// The mobile push platform a device registers for with the reference push relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushPlatform {
    /// Apple Push Notification service (iOS). When `env` is `None`, `apns_env` is omitted
    /// and the relay applies its configured default environment.
    Apns {
        /// Explicit APNs gateway environment, or `None` for the relay's default.
        env: Option<ApnsEnv>,
    },
    /// Firebase Cloud Messaging (Android).
    Fcm,
}

impl PushPlatform {
    fn as_wire(self) -> (&'static str, Option<ApnsEnv>) {
        match self {
            Self::Apns { env } => ("apns", env),
            Self::Fcm => ("fcm", None),
        }
    }
}

/// An HTTP [`PushRelay`] client for the reference push relay's `POST /v1/register`, built
/// on the [`Transport`] the client already uses (Dispatch spec 9 step 2, Dispatch wire 8.3).
///
/// The host gives the relay's `https://` origin on port 443; every `register` call checks
/// that `relay_url` belongs to that origin before sending anything, so tokens and push keys
/// never go elsewhere. Its `Debug` shows no origin, token, key or handle.
#[derive(Clone)]
pub struct HttpPushRelay {
    origin: String,
    origin_host: String,
    platform: PushPlatform,
    transport: Arc<dyn Transport>,
}

impl std::fmt::Debug for HttpPushRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPushRelay")
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

impl HttpPushRelay {
    /// Build a push relay client for `origin` (an `https://<host>` origin on port 443, with
    /// no path, query, fragment or user info), sending registrations for `platform` through
    /// `transport`.
    ///
    /// # Errors
    ///
    /// [`PushRelayError::Refused`] if `origin` isn't a valid `https://` origin on port 443
    /// with a public host (Dispatch wire 8.1).
    pub fn new(
        origin: &str,
        platform: PushPlatform,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, PushRelayError> {
        let checked = check_url(
            origin,
            &UrlUse::DispatchOrigin {
                extra_ports: Vec::new(),
            },
        )
        .map_err(|_| PushRelayError::Refused {
            status: None,
            reason: "Dispatch wire 8.1: the relay origin must be https on port 443 with no path, \
                     query, fragment or user info, and a public host"
                .into(),
        })?;
        Ok(Self {
            origin: origin.to_owned(),
            origin_host: checked.host,
            platform,
            transport,
        })
    }
}

#[derive(Serialize)]
struct RegisterRequest<'a> {
    platform: &'static str,
    device_token: &'a str,
    push_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    apns_env: Option<ApnsEnv>,
}

/// Known machine-readable error codes of the reference push relay's `POST /v1/register`.
/// Only values in this closed set are recognized; raw strings from the response body are
/// never copied into errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayErrorCode {
    BadRequest,
    NotFound,
    RequestTimeout,
    TooLarge,
    RateLimited,
    QuotaExceeded,
    InternalError,
    UpstreamError,
    Unavailable,
}

impl RelayErrorCode {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "bad_request" => Some(Self::BadRequest),
            "not_found" => Some(Self::NotFound),
            "request_timeout" => Some(Self::RequestTimeout),
            "too_large" => Some(Self::TooLarge),
            "rate_limited" => Some(Self::RateLimited),
            "quota_exceeded" => Some(Self::QuotaExceeded),
            "internal_error" => Some(Self::InternalError),
            "upstream_error" => Some(Self::UpstreamError),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Read only the closed error code and numeric `retry_after` from a relay error response.
/// Arbitrary text in the body is discarded so untrusted responses cannot inject tokens,
/// keys, handles or body excerpts into errors or logs.
fn parse_relay_error_fields(response: &Response) -> (Option<RelayErrorCode>, Option<u64>) {
    let header_retry = response
        .header("retry-after")
        .and_then(|value| value.trim().parse::<u64>().ok());
    let Ok(value) = parse_json::<serde_json::Value>(&response.body) else {
        return (None, header_retry);
    };
    let code = value
        .get("code")
        .and_then(serde_json::Value::as_str)
        .and_then(RelayErrorCode::parse);
    let body_retry = value.get("retry_after").and_then(serde_json::Value::as_u64);
    (code, body_retry.or(header_retry))
}

fn parse_register_response(response: &Response) -> Result<String, PushRelayError> {
    if response.body.len() > MAX_RELAY_RESPONSE_BYTES {
        return Err(PushRelayError::Unavailable {
            status: Some(response.status),
            retry_after: None,
            reason: "relay answer exceeded size limit".into(),
        });
    }
    if response.status == 200 {
        let Ok(value) = parse_json::<serde_json::Value>(&response.body) else {
            return Err(PushRelayError::Unavailable {
                status: Some(200),
                retry_after: None,
                reason: "relay answer was not valid JSON".into(),
            });
        };
        let Some(handle) = value.get("handle").and_then(serde_json::Value::as_str) else {
            return Err(PushRelayError::Unavailable {
                status: Some(200),
                retry_after: None,
                reason: "relay answer did not carry a handle".into(),
            });
        };
        if handle.is_empty() || handle.len() > MAX_HANDLE_BYTES {
            return Err(PushRelayError::Unavailable {
                status: Some(200),
                retry_after: None,
                reason: "relay answer carried a handle the app does not keep".into(),
            });
        }
        return Ok(handle.to_owned());
    }

    let (code, retry_after) = parse_relay_error_fields(response);
    match response.status {
        400 => Err(PushRelayError::Refused {
            status: Some(400),
            reason: match code {
                Some(RelayErrorCode::BadRequest) => {
                    "relay refused the registration request (HTTP 400 bad_request)".into()
                }
                _ => "relay refused the registration request (HTTP 400)".into(),
            },
        }),
        404 => Err(PushRelayError::Refused {
            status: Some(404),
            reason: match code {
                Some(RelayErrorCode::NotFound) => {
                    "relay registration endpoint not found (HTTP 404 not_found)".into()
                }
                _ => "relay registration endpoint not found (HTTP 404)".into(),
            },
        }),
        408 => Err(PushRelayError::Unavailable {
            status: Some(408),
            retry_after,
            reason: match code {
                Some(RelayErrorCode::RequestTimeout) => {
                    "relay request timed out (HTTP 408 request_timeout)".into()
                }
                _ => "relay request timed out (HTTP 408)".into(),
            },
        }),
        413 => Err(PushRelayError::Refused {
            status: Some(413),
            reason: match code {
                Some(RelayErrorCode::TooLarge) => {
                    "relay refused registration body as too large (HTTP 413 too_large)".into()
                }
                _ => "relay refused registration body as too large (HTTP 413)".into(),
            },
        }),
        429 => match code {
            Some(RelayErrorCode::QuotaExceeded) => Err(PushRelayError::Refused {
                status: Some(429),
                reason: "relay push key handle quota exceeded (HTTP 429 quota_exceeded)".into(),
            }),
            Some(RelayErrorCode::RateLimited) => Err(PushRelayError::Unavailable {
                status: Some(429),
                retry_after,
                reason: "relay rate limited registration (HTTP 429 rate_limited)".into(),
            }),
            _ => Err(PushRelayError::Unavailable {
                status: Some(429),
                retry_after,
                reason: "relay rate limited registration (HTTP 429)".into(),
            }),
        },
        status if (400..500).contains(&status) => Err(PushRelayError::Refused {
            status: Some(status),
            reason: format!("relay refused registration (HTTP {status})"),
        }),
        500 => Err(PushRelayError::Unavailable {
            status: Some(500),
            retry_after,
            reason: match code {
                Some(RelayErrorCode::InternalError) => {
                    "relay internal error (HTTP 500 internal_error)".into()
                }
                _ => "relay internal error (HTTP 500)".into(),
            },
        }),
        502 => Err(PushRelayError::Unavailable {
            status: Some(502),
            retry_after,
            reason: match code {
                Some(RelayErrorCode::UpstreamError) => {
                    "relay upstream error (HTTP 502 upstream_error)".into()
                }
                _ => "relay upstream error (HTTP 502)".into(),
            },
        }),
        503 => Err(PushRelayError::Unavailable {
            status: Some(503),
            retry_after,
            reason: match code {
                Some(RelayErrorCode::Unavailable) => {
                    "relay unavailable (HTTP 503 unavailable)".into()
                }
                _ => "relay unavailable (HTTP 503)".into(),
            },
        }),
        status if (500..600).contains(&status) => Err(PushRelayError::Unavailable {
            status: Some(status),
            retry_after,
            reason: format!("relay server error (HTTP {status})"),
        }),
        status => Err(PushRelayError::Unavailable {
            status: Some(status),
            retry_after: None,
            reason: format!("relay answered with an unexpected status (HTTP {status})"),
        }),
    }
}

impl PushRelay for HttpPushRelay {
    fn register(
        &self,
        relay_url: String,
        device_token: String,
        push_key: [u8; 32],
    ) -> BoxFuture<'_, Result<String, PushRelayError>> {
        Box::pin(async move {
            let checked =
                check_url(&relay_url, &UrlUse::Relay).map_err(|_| PushRelayError::Refused {
                    status: None,
                    reason: "Dispatch wire 8.1: the relay URL isn't https on port 443".into(),
                })?;
            if checked.host != self.origin_host {
                return Err(PushRelayError::Refused {
                    status: None,
                    reason: "the relay URL does not match the configured relay origin".into(),
                });
            }
            if device_token.is_empty()
                || device_token.len() > MAX_DEVICE_TOKEN_BYTES
                || device_token.chars().any(char::is_control)
                || device_token.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(PushRelayError::Refused {
                    status: None,
                    reason: "device token must be 1 to 4096 bytes with no whitespace or control \
                             characters"
                        .into(),
                });
            }
            let (platform, apns_env) = self.platform.as_wire();
            let payload = RegisterRequest {
                platform,
                device_token: &device_token,
                push_key: b64(&push_key),
                apns_env,
            };
            let body = serde_json::to_vec(&payload).map_err(|_| PushRelayError::Refused {
                status: None,
                reason: "could not encode registration request".into(),
            })?;
            let request = Request {
                method: "POST".into(),
                origin: self.origin.clone(),
                path_and_query: REGISTER_PATH.into(),
                headers: vec![Header::new("content-type", "application/json")],
                body,
                timeout: TimeoutClass::Ordinary,
            };
            let response = self.transport.send(request).await?;
            parse_register_response(&response)
        })
    }
}

/// The vendor's push relay, as the app registers its device there (Dispatch spec 9 step 2,
/// Dispatch wire 8.3). The host implements it, or uses [`HttpPushRelay`] for the reference
/// relay; object-safe, the app takes `&dyn PushRelay`.
pub trait PushRelay: Send + Sync {
    /// Register `device_token` with the relay at `relay_url`, bound to `push_key`, the public
    /// half of the push key the app's service minted. Returns the relay's handle, random and
    /// opaque, usable only with that push key.
    ///
    /// # Errors
    ///
    /// A [`PushRelayError`] telling apart a lasting refusal from a failure that may pass,
    /// without quoting the device token, the push key or a raw response body.
    fn register(
        &self,
        relay_url: String,
        device_token: String,
        push_key: [u8; 32],
    ) -> BoxFuture<'_, Result<String, PushRelayError>>;
}

/// The app's push registration at its current service.
#[derive(Clone, PartialEq, Eq)]
pub struct PushRegistration {
    /// The relay URL.
    pub relay_url: String,
    /// The registration's push key, its public half.
    pub push_key: [u8; 32],
    /// The handles the service keeps.
    pub handles: u64,
}

impl std::fmt::Debug for PushRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PushRegistration({} handles)", self.handles)
    }
}

/// `push`: the push setting, its device token, and where the registration stands. Its
/// `Debug` shows neither the token nor the handle.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PushRecord {
    pub(crate) relay_url: String,
    pub(crate) device_token: String,
    /// The service the registration is at.
    pub(crate) service_key: [u8; 32],
    pub(crate) push_key: Option<[u8; 32]>,
    pub(crate) handle: Option<String>,
    /// The handles are set at the service.
    pub(crate) set: bool,
    /// The handles the service keeps, once set.
    pub(crate) handles: u64,
    /// A start in flight and why it names a key in `replaces`.
    pub(crate) replacing: Option<Replacement>,
}

/// Device sync can make a restore's takeover unnecessary between attempts. It
/// doesn't cancel an explicit rotation or a change of relay (Dispatch spec 9).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Replacement {
    Requested([u8; 32]),
    Takeover([u8; 32]),
}

impl Replacement {
    fn key(self) -> [u8; 32] {
        match self {
            Self::Requested(key) | Self::Takeover(key) => key,
        }
    }
}

impl PushRecord {
    /// The push key of the registration that the app has or replaces.
    fn known_key(&self) -> Option<[u8; 32]> {
        self.push_key.or(self.replacing.map(Replacement::key))
    }

    /// Keep `key` as the registration's current one. A handle is bound to its key.
    fn take_key(&mut self, key: [u8; 32]) {
        if self.push_key != Some(key) {
            self.handle = None;
        }
        self.push_key = Some(key);
        self.replacing = None;
    }
}

impl std::fmt::Debug for PushRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PushRecord(set: {})", self.set)
    }
}

/// Allow a start and a replacement, then one more such pair if another
/// device changed the key while the relay was answering (Dispatch spec 9).
const MAX_STARTS: usize = 4;

/// A push call made in turns ([`App::push_turn`]), so that the app is free for its other calls
/// between two steps and while the push relay is asked. The host holds it between two turns.
///
/// Each turn saves what it did, so a call can be dropped between two turns. If a push call was
/// interrupted or the relay failed, and the user still wants alerts, call [`App::register_push`]
/// with the current device token. It finishes a registration and a rotation alike. If the user
/// turned alerts off, call [`App::unregister_push`] until it succeeds, whichever call was
/// interrupted.
///
/// The call holds the device token, which its `Debug` doesn't show.
pub struct PushCall {
    step: Step,
    /// How many starts it made ([`MAX_STARTS`]).
    starts: usize,
}

/// What a [`PushCall`] does next. The first turn makes the first step whole. So a call held between
/// two turns always has the push setting as it left it, and goes on only while the app still keeps
/// exactly that.
enum Step {
    Begin(Wanted),
    Registering(PushRecord, Registering),
    Unregister,
    Removing(PushRecord, Removing),
}

/// The registration a [`PushCall`] was made for.
enum Wanted {
    Register {
        relay_url: String,
        device_token: String,
    },
    /// The setting the app keeps, if it isn't set.
    Kept,
    /// The setting the app keeps, under a new push key.
    Rotated,
}

/// Where a registration stands (Dispatch spec 9).
enum Registering {
    /// The service holds the registration under this push key. The setting keeps it already,
    /// unless a `409 conflict` named it.
    Started([u8; 32]),
    /// The setting names the registration to take over: another start is next.
    TakesOver,
    /// The service holds a registration for another relay, under this push key, or none.
    Replaced(Option<[u8; 32]>),
    /// The relay bound this handle to the push key.
    Bound([u8; 32], String),
}

/// Where a removal stands (Dispatch wire 8.1).
enum Removing {
    /// Leave only the other devices' handles under this push key.
    Clear([u8; 32]),
    /// Replace the registration under this push key, which is for another relay, by an empty one.
    Empty([u8; 32]),
    /// The registration was replaced or is gone: only the setting is left to delete.
    Gone,
}

impl PushCall {
    fn at(step: Step) -> Self {
        Self { step, starts: 0 }
    }

    fn registering(record: PushRecord, at: Registering, starts: usize) -> Self {
        Self {
            step: Step::Registering(record, at),
            starts,
        }
    }

    /// What [`App::register_push`] does.
    #[must_use]
    pub fn register(relay_url: &str, device_token: &str) -> Self {
        Self::at(Step::Begin(Wanted::Register {
            relay_url: relay_url.to_owned(),
            device_token: device_token.to_owned(),
        }))
    }

    /// What [`App::reregister_push`] does.
    #[must_use]
    pub fn reregister() -> Self {
        Self::at(Step::Begin(Wanted::Kept))
    }

    /// What [`App::rotate_push_key`] does.
    #[must_use]
    pub fn rotate() -> Self {
        Self::at(Step::Begin(Wanted::Rotated))
    }

    /// What [`App::unregister_push`] does. It never asks the relay.
    #[must_use]
    pub fn unregister() -> Self {
        Self::at(Step::Unregister)
    }
}

impl std::fmt::Debug for PushCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PushCall")
    }
}

/// How a turn of a [`PushCall`] ended ([`App::push_turn`]).
#[derive(Debug)]
pub enum PushTurn {
    /// The call goes on in another turn.
    Next(PushCall),
    /// The relay is asked next, with the app free: [`PushAsk::ask`] gives the call back.
    Relay(PushAsk),
    /// The call is done, with the app's registration: `None` after a removal, and for
    /// [`PushCall::reregister`] in an app that keeps no push setting.
    Done(Option<PushRegistration>),
}

/// The device's registration with the push relay (Dispatch spec 9 step 2), which a [`PushCall`]
/// waits for: owned, so the app is free meanwhile. Dropping it changes nothing at the service,
/// which gets the handle in a later turn. Its `Debug` shows neither the device token nor the
/// push key.
pub struct PushAsk {
    record: PushRecord,
    push_key: [u8; 32],
    starts: usize,
}

impl PushAsk {
    /// Register the device with `relay`, and give the call back for its next turn.
    ///
    /// # Errors
    ///
    /// The relay's failure ([`AppError::PushRelay`]), and [`Refusal::Usage`] for a handle the
    /// app doesn't keep. The call is over then: [`PushCall`] says how to go on.
    pub async fn ask(self, relay: &dyn PushRelay) -> Result<PushCall, AppError> {
        let relay_url = self.record.relay_url.clone();
        let device_token = self.record.device_token.clone();
        let handle = relay
            .register(relay_url, device_token, self.push_key)
            .await?;
        if handle.is_empty() || handle.len() > MAX_HANDLE_BYTES {
            return Err(usage(
                "Dispatch spec 9 step 2: the relay's handle isn't one the app keeps",
            ));
        }
        let bound = Registering::Bound(self.push_key, handle);
        Ok(PushCall::registering(self.record, bound, self.starts))
    }
}

impl std::fmt::Debug for PushAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PushAsk")
    }
}

/// What the service answered to `PUT /push` (Dispatch wire 8.1).
enum PushReply {
    Kept(PushAnswer),
    /// `409 conflict`, with the push key of the registration it holds, if any.
    Conflict(Option<[u8; 32]>),
}

fn usage(why: &str) -> AppError {
    AppError::Refused(Refusal::Usage(why.into()))
}

fn not_now(why: &str) -> AppError {
    AppError::Refused(Refusal::NotNow(why.into()))
}

fn invalid(why: &str) -> AppError {
    AppError::InvalidData(why.into())
}

/// The refusal of a registration whose setting another push call or a change of the provider
/// took away between two turns.
fn setting_changed() -> AppError {
    not_now("the push setting was removed or changed meanwhile")
}

/// The push key a `409 conflict` names: `Some(None)` for `null`, `None` when it names none.
fn conflict_key(current: &serde_json::Value) -> Option<Option<[u8; 32]>> {
    match current.get("push_key")? {
        serde_json::Value::Null => Some(None),
        serde_json::Value::String(text) => pubky_dispatch_core::enc::unb64_array::<32>(text)
            .ok()
            .map(Some),
        _ => None,
    }
}

/// The setting that a registration for `wanted` starts from, given the one the app keeps.
/// `None` if there is nothing to register: the app keeps none, or its registration is set.
fn first_setting(
    service: [u8; 32],
    restore_key_open: bool,
    wanted: &Wanted,
    held: Option<&PushRecord>,
) -> Result<Option<PushRecord>, AppError> {
    let here = held.filter(|r| r.service_key == service);
    let (relay_url, device_token, replacing) = match wanted {
        Wanted::Register {
            relay_url,
            device_token,
        } => {
            let replacing = here.and_then(|r| {
                if r.relay_url == *relay_url {
                    r.replacing
                } else {
                    r.known_key().map(Replacement::Requested)
                }
            });
            (relay_url, device_token, replacing)
        }
        Wanted::Kept => {
            let Some(held) = held.filter(|_| here.is_none_or(|r| !r.set)) else {
                return Ok(None);
            };
            let replacing = here.and_then(|r| r.replacing);
            (&held.relay_url, &held.device_token, replacing)
        }
        Wanted::Rotated => {
            let here = here.ok_or_else(|| not_now("no push registration at this service"))?;
            // A rotation in flight goes on naming the key it replaces.
            let key = here
                .known_key()
                .ok_or_else(|| not_now("no push key to replace"))?;
            let replacing = Some(Replacement::Requested(key));
            (&here.relay_url, &here.device_token, replacing)
        }
    };
    if restore_key_open {
        return Err(not_now(
            "read the feed after restoring before registering for pushes",
        ));
    }
    // Dispatch wire 8.1: https on port 443, no user info; the service checks the host's
    // addresses.
    check_url(relay_url, &UrlUse::Relay)
        .map_err(|_| usage("Dispatch wire 8.1: the relay URL isn't https on port 443"))?;
    if device_token.is_empty() {
        return Err(usage("Dispatch spec 9: an empty device token"));
    }
    let prior = here.filter(|_| replacing.is_none());
    Ok(Some(PushRecord {
        relay_url: relay_url.clone(),
        device_token: device_token.clone(),
        service_key: service,
        push_key: prior.and_then(|r| r.push_key),
        handle: prior.and_then(|r| r.handle.clone()),
        set: false,
        handles: 0,
        replacing,
    }))
}

/// Apply the service's answer to a step-1 push start, updating `record` and returning the next
/// registration state together with whether `record` must be persisted before continuing.
fn decide_start_transition(
    replaces: Option<[u8; 32]>,
    reply: PushReply,
    record: &mut PushRecord,
    restored_without_shared: bool,
) -> Result<(Registering, bool), AppError> {
    match (replaces, reply) {
        (_, PushReply::Kept(answer)) => {
            let key = answer.push_key;
            // Rotate on restore so an old removal already in flight conflicts
            // even if its first attempt cleared the handles (Dispatch wire 8.1).
            let takes_over = record.known_key().is_none() && restored_without_shared;
            if takes_over {
                record.replacing = Some(Replacement::Takeover(key));
            } else {
                record.take_key(key);
            }
            let next = if takes_over {
                Registering::TakesOver
            } else {
                Registering::Started(key)
            };
            Ok((next, true))
        }
        // The key replaced is no longer current: this rotation took, its answer lost, or
        // another device's did; either way the registration is the app's.
        (Some(old), PushReply::Conflict(Some(now))) if now != old => {
            Ok((Registering::Started(now), false))
        }
        // A registration for another relay: replace it, naming its key.
        (None, PushReply::Conflict(Some(now))) => Ok((Registering::Replaced(Some(now)), false)),
        // No registration held: start afresh.
        (Some(_), PushReply::Conflict(None)) => Ok((Registering::Replaced(None), false)),
        (Some(_), PushReply::Conflict(Some(_))) | (None, PushReply::Conflict(None)) => Err(
            invalid("Dispatch wire 8.1: a push conflict that names no other key"),
        ),
    }
}

/// Outcome of step 3 (`PUT /push` with handles) once the service answers.
enum SetOutcome {
    Done {
        registration: PushRegistration,
        handles: u64,
    },
    Retry(PushCall),
}

/// Apply the service's answer to a step-3 handle-set request.
fn decide_set_transition(
    record: &mut PushRecord,
    key: [u8; 32],
    starts: usize,
    reply: PushReply,
) -> SetOutcome {
    match reply {
        PushReply::Kept(answer) => {
            record.set = true;
            record.handles = answer.handles;
            SetOutcome::Done {
                registration: PushRegistration {
                    relay_url: answer.relay_url,
                    push_key: key,
                    handles: answer.handles,
                },
                handles: answer.handles,
            }
        }
        // Another registration replaced this one meanwhile: start again.
        PushReply::Conflict(_) => SetOutcome::Retry(PushCall::registering(
            record.clone(),
            Registering::Replaced(None),
            starts,
        )),
    }
}

/// Next step of an in-flight push removal after one service request.
enum RemoveOutcome {
    Next(Box<PushCall>),
    End { registered: bool },
}

/// Decide the next removal step after a learning start (`PUT /push` without `push_key`).
fn decide_learn_key_transition(
    record: PushRecord,
    reply: Result<PushReply, AppError>,
) -> Result<RemoveOutcome, AppError> {
    let at = match reply {
        Ok(PushReply::Kept(answer)) => Removing::Clear(answer.push_key),
        Ok(PushReply::Conflict(Some(now))) => Removing::Empty(now),
        Ok(PushReply::Conflict(None)) => Removing::Gone,
        // No earlier push key was held and the service refuses this start (for example
        // pushes disabled or rejected relay host): delete the unfinished local setting
        // without `PushRemoved`.
        Err(AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::BadRequest,
            ..
        })) => return Ok(RemoveOutcome::End { registered: false }),
        Err(error) => return Err(error),
    };
    Ok(RemoveOutcome::Next(Box::new(PushCall::at(Step::Removing(
        record, at,
    )))))
}

/// Decide the next removal step after clearing this device's handle under `key`.
fn decide_clear_transition(record: PushRecord, key: [u8; 32], reply: PushReply) -> RemoveOutcome {
    let at = match reply {
        PushReply::Kept(_) => return RemoveOutcome::End { registered: true },
        // The same key is still current at the service under another relay URL (for example
        // an interrupted relay change): replace it with an empty registration so its
        // handles stop receiving.
        PushReply::Conflict(Some(now)) if now == key => Removing::Empty(key),
        // The registration is already gone or replaced with another key, so this device's
        // handle is already inactive.
        PushReply::Conflict(_) => Removing::Gone,
    };
    RemoveOutcome::Next(Box::new(PushCall::at(Step::Removing(record, at))))
}

/// Decide the next removal step after replacing an active other-relay registration with an
/// empty registration.
fn decide_replace_empty_transition(
    record: PushRecord,
    replaces: [u8; 32],
    reply: PushReply,
) -> Result<RemoveOutcome, AppError> {
    match reply {
        PushReply::Kept(_) => Ok(RemoveOutcome::End { registered: true }),
        PushReply::Conflict(Some(now)) if now == replaces => Err(invalid(
            "Dispatch wire 8.1: conflict kept the replaced push key",
        )),
        // Already gone or replaced with a newer key.
        PushReply::Conflict(_) => Ok(RemoveOutcome::Next(Box::new(PushCall::at(Step::Removing(
            record,
            Removing::Gone,
        ))))),
    }
}

/// Validate a verified `PUT /push` answer or parse a `409 conflict` current push key.
fn check_put_push_reply(
    setting: &PushSetting,
    answer: Result<PushAnswer, AppError>,
) -> Result<PushReply, AppError> {
    match answer {
        Ok(answer)
            if answer.relay_url == setting.relay_url
                && setting.push_key.is_none_or(|key| key == answer.push_key)
                && setting.replaces.is_none_or(|old| old != answer.push_key) =>
        {
            Ok(PushReply::Kept(answer))
        }
        Ok(_) => Err(invalid(
            "Dispatch wire 8.1: the answer is of another registration",
        )),
        Err(AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::Conflict,
            current,
            ..
        })) => conflict_key(&current)
            .map(PushReply::Conflict)
            .ok_or_else(|| invalid("Dispatch wire 8.1: a conflict without a push key")),
        Err(error) => Err(error),
    }
}

/// Result of checking whether the local push setting drifted between two turns of `call`.
enum StepDrift {
    Continue(PushCall),
    Done(Option<PushRegistration>),
    Changed,
}

/// Reconcile an in-flight `call` against the push setting currently stored for `service`.
fn reconcile_step_drift(service: [u8; 32], held: Option<&PushRecord>, call: PushCall) -> StepDrift {
    let changed = |left: &PushRecord| left.service_key != service || held != Some(left);
    match &call.step {
        Step::Registering(left, _) if changed(left) => {
            let registration = held
                .filter(|now| {
                    now.set
                        && now.service_key == service
                        && now.relay_url == left.relay_url
                        && now.device_token == left.device_token
                })
                .and_then(|now| {
                    Some(PushRegistration {
                        relay_url: now.relay_url.clone(),
                        push_key: now.push_key?,
                        handles: now.handles,
                    })
                });
            match registration {
                Some(reg) => StepDrift::Done(Some(reg)),
                None => StepDrift::Changed,
            }
        }
        // It removes what the app keeps now.
        Step::Removing(left, _) if changed(left) => StepDrift::Continue(PushCall::unregister()),
        Step::Begin(_) | Step::Registering(_, _) | Step::Unregister | Step::Removing(_, _) => {
            StepDrift::Continue(call)
        }
    }
}

/// Validate device-sync push handles from the app's other devices before storing them.
fn validate_device_push_handles(others: &PushHandles) -> Result<(), AppError> {
    if others.handles.len() >= MAX_HANDLES {
        return Err(usage(
            "Dispatch wire 8.1: at most 8 handles, this device's included",
        ));
    }
    if others
        .handles
        .iter()
        .any(|h| h.is_empty() || h.len() > MAX_HANDLE_BYTES)
    {
        return Err(usage(
            "Dispatch spec 9 step 2: a device's handle isn't one the app keeps",
        ));
    }
    Ok(())
}

/// Clear registration state bound to a previous service while keeping the relay URL and device
/// token for [`App::reregister_push`]. Returns `true` when a live registration was cleared.
fn clear_record_on_provider_change(record: &mut PushRecord, current_service_key: [u8; 32]) -> bool {
    if record.service_key == current_service_key || record.known_key().is_none() {
        return false;
    }
    record.push_key = None;
    record.handle = None;
    record.set = false;
    record.handles = 0;
    record.replacing = None;
    true
}

/// Read the app's push registration at `service_key`, once set.
async fn read_push_registration(
    reader: &Reader,
    service_key: [u8; 32],
) -> Result<Option<PushRegistration>, AppError> {
    Ok(reader
        .get::<PushRecord>(KEY)
        .await?
        .filter(|r| r.set && r.service_key == service_key)
        .and_then(|r| {
            Some(PushRegistration {
                relay_url: r.relay_url,
                push_key: r.push_key?,
                handles: r.handles,
            })
        }))
}

/// Read this device's push handle and bound key, once the relay answered.
async fn read_push_handles(reader: &Reader) -> Result<Option<PushHandles>, AppError> {
    Ok(reader.get::<PushRecord>(KEY).await?.and_then(|r| {
        Some(PushHandles {
            push_key: r.push_key?,
            handles: vec![r.handle?],
        })
    }))
}

/// The handles to set for `key`: this device's first, then those of its other devices
/// bound to the same key, each once.
async fn merged_handles(
    reader: &Reader,
    key: [u8; 32],
    own: String,
) -> Result<Vec<String>, AppError> {
    let mut handles = vec![own];
    if let Some(others) = reader.get::<PushHandles>(DEVICES_KEY).await?
        && others.push_key == key
    {
        for handle in others.handles {
            if !handles.contains(&handle) && handles.len() < MAX_HANDLES {
                handles.push(handle);
            }
        }
    }
    Ok(handles)
}

/// The handles of the app's other devices bound to `key`, omitting `own` if present,
/// each once, at most [`MAX_HANDLES`].
async fn clear_push_setting(
    reader: &Reader,
    record: &PushRecord,
    key: [u8; 32],
) -> Result<PushSetting, AppError> {
    Ok(PushSetting {
        relay_url: record.relay_url.clone(),
        handles: other_device_handles(reader, key, record.handle.as_deref()).await?,
        push_key: Some(key),
        replaces: None,
    })
}

async fn other_device_handles(
    reader: &Reader,
    key: [u8; 32],
    own: Option<&str>,
) -> Result<Vec<String>, AppError> {
    let mut handles = Vec::new();
    if let Some(others) = reader.get::<PushHandles>(DEVICES_KEY).await?
        && others.push_key == key
    {
        for handle in others.handles {
            if own != Some(handle.as_str())
                && !handles.contains(&handle)
                && handles.len() < MAX_HANDLES
            {
                handles.push(handle);
            }
        }
    }
    Ok(handles)
}

/// Whether this store is a restored single-device copy that has not received `key` from
/// another device via device sync.
async fn restored_without_shared_key(
    reader: &Reader,
    multi_device: bool,
    key: [u8; 32],
) -> Result<bool, AppError> {
    Ok(!multi_device
        && reader
            .get::<String>(super::state::key::RESTORED_FROM)
            .await?
            .is_some()
        && reader
            .get::<PushHandles>(DEVICES_KEY)
            .await?
            .is_none_or(|others| others.push_key != key))
}

impl App {
    /// Register this device for pushes at the app's current service, through `relay`
    /// (Dispatch spec 9 steps 1 to 3). The same relay keeps the push key unless a
    /// restored single-device copy takes over a registration it doesn't hold. Another
    /// relay replaces the registration.
    ///
    /// It holds the app until the relay answered. For other calls to go on meanwhile, make it
    /// in turns ([`App::push_turn`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a relay URL that isn't `https://` on port 443 without user
    /// info, an empty device token, or a handle the app doesn't keep; a failed call or
    /// commit, after which [`PushCall`] says how to go on. [`Refusal::NotNow`] until a restored
    /// app registers its receive key.
    pub async fn register_push(
        &mut self,
        relay: &dyn PushRelay,
        relay_url: &str,
        device_token: &str,
    ) -> Result<PushRegistration, AppError> {
        self.all_push_turns(relay, PushCall::register(relay_url, device_token))
            .await?
            .ok_or_else(setting_changed)
    }

    /// Rotate the push key: a start naming the current one, then the relay and the handles
    /// again (Dispatch spec 9 step 1). Each call replaces the key and drops the handles set under
    /// it, so don't repeat an interrupted one: [`PushCall`] says how to go on. One that had
    /// changed nothing yet leaves the key as it was.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] without a registration at the current service; otherwise as
    /// [`App::register_push`].
    pub async fn rotate_push_key(
        &mut self,
        relay: &dyn PushRelay,
    ) -> Result<PushRegistration, AppError> {
        self.all_push_turns(relay, PushCall::rotate())
            .await?
            .ok_or_else(setting_changed)
    }

    /// Register again with the setting the app keeps when its registration isn't set at
    /// its current service, such as after a provider change (Dispatch spec 9 "Relay rules").
    /// `None` without a setting. The setting kept may be an earlier one if a registration was
    /// interrupted: [`PushCall`] says how to go on then.
    ///
    /// # Errors
    ///
    /// As [`App::register_push`].
    pub async fn reregister_push(
        &mut self,
        relay: &dyn PushRelay,
    ) -> Result<Option<PushRegistration>, AppError> {
        self.all_push_turns(relay, PushCall::reregister()).await
    }

    /// Remove this device's push registration (Dispatch spec 9 step 3, Dispatch wire 8.1).
    ///
    /// When this device holds a registration at the app's current service, sends
    /// `PUT /v1/{id}/push` under its current push key with only the app's other devices'
    /// handles (`[]` for the last device), then deletes this device's saved push setting and
    /// raises [`AppEvent::PushRemoved`]. The service stops sending webhooks for dropped
    /// handles at once, while keeping the registration and its push key until replaced or
    /// the app stops being current.
    ///
    /// A `409 conflict` for another or absent push key means the registration is already
    /// gone or replaced at the service, so this device's handle is already inactive; the
    /// local setting is deleted and [`AppEvent::PushRemoved`] is raised. If an in-flight
    /// registration, re-registration, or rotation at the current service has no confirmed
    /// push key yet, clears under any prior or replaced key or runs a same-relay start
    /// first to learn the current key, replacing a conflicting registration under another
    /// relay so this device's handle does not remain live at the service. If that learning
    /// start is refused with `400 bad_request` (for example pushes disabled at the service
    /// or an unaccepted relay host) while no prior key is held, deletes the setting locally
    /// without raising [`AppEvent::PushRemoved`]. Without a saved setting, succeeds with no
    /// call. With a stale setting from a previous service, deletes it locally so
    /// [`App::reregister_push`] does not register it again.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`], [`Refusal::Left`], [`Refusal::Gone`] or
    /// [`Refusal::RecoveryRequired`] when the app can't write to its service; a network,
    /// Dispatch or store failure, after which the setting stays and the call may be retried.
    /// [`Refusal::Paused`] if another copy took over. Its registration stays in place.
    pub async fn unregister_push(&mut self) -> Result<(), AppError> {
        let mut call = PushCall::unregister();
        while let PushTurn::Next(next) = self.push_turn(call).await? {
            call = next;
        }
        Ok(())
    }

    /// Every turn of `call`, one after the other, with the app held also while `relay` answers.
    async fn all_push_turns(
        &mut self,
        relay: &dyn PushRelay,
        mut call: PushCall,
    ) -> Result<Option<PushRegistration>, AppError> {
        loop {
            call = match self.push_turn(call).await? {
                PushTurn::Next(call) => call,
                PushTurn::Relay(ask) => ask.ask(relay).await?,
                PushTurn::Done(registration) => return Ok(registration),
            };
        }
    }

    /// Make the next turn of a push call: at most one write at the app's service, whose answer it
    /// saves. The relay is asked between two turns ([`PushTurn::Relay`]). So the app's other
    /// calls can go in between, and none waits for the relay.
    ///
    /// A write that can change the registration's handles goes right after a look at the app's own
    /// entry, in the same turn: another copy of the app may have taken over since the turn before
    /// (Dispatch spec 3.6). The look and the write are one request each, sent once more after a
    /// `401 stale_timestamp` (Dispatch wire 7.1). A look that gets no answer ends the call, so a
    /// turn waits for a silent service only once.
    ///
    /// ```
    /// use futures_util::lock::Mutex;
    /// use pubky_dispatch_client::app::{
    ///     App, AppError, PushCall, PushRegistration, PushRelay, PushTurn,
    /// };
    ///
    /// async fn in_turns(
    ///     app: &Mutex<App>,
    ///     relay: &dyn PushRelay,
    ///     mut call: PushCall,
    /// ) -> Result<Option<PushRegistration>, AppError> {
    ///     loop {
    ///         let turn = app.lock().await.push_turn(call).await?;
    ///         call = match turn {
    ///             PushTurn::Next(call) => call,
    ///             PushTurn::Relay(ask) => ask.ask(relay).await?,
    ///             PushTurn::Done(registration) => return Ok(registration),
    ///         };
    ///     }
    /// }
    /// ```
    ///
    /// **One push call at a time.** Start another one only once this one is over or waits for
    /// the relay. The later one stands: when the relay answers, a registration whose setting was
    /// removed or changed meanwhile saves and sends nothing. It is refused, unless the app is
    /// registered with the same relay and device token by then: that is its answer too.
    ///
    /// **Let a turn end.** The service may apply the request of a dropped turn after that of a
    /// later push call. Dropping the call between two turns, or a [`PushAsk`], is safe.
    ///
    /// # Errors
    ///
    /// As the call it is a turn of, and [`Refusal::NotNow`] for a registration whose setting was
    /// removed or changed between two turns. The call is over after an error.
    pub async fn push_turn(&mut self, call: PushCall) -> Result<PushTurn, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            let guard = self.guard_step();
            let result = self.push_step(call).await;
            guard.finish(result)
        })
        .await
    }

    async fn push_step(&mut self, call: PushCall) -> Result<PushTurn, AppError> {
        let service = self.state.meta.service_key;
        let held = self.push_record().await?;
        let mut call = match reconcile_step_drift(service, held.as_ref(), call) {
            StepDrift::Continue(call) => call,
            StepDrift::Done(reg) => return Ok(PushTurn::Done(reg)),
            StepDrift::Changed => return Err(setting_changed()),
        };
        // Kept at once: the host's device sync shares it (Dispatch wire 8.1).
        if let Step::Registering(record, Registering::Bound(_, handle)) = &mut call.step
            && record.handle.as_ref() != Some(handle)
        {
            record.handle = Some(handle.clone());
            let mut tx = self.tx()?;
            tx.put(KEY, &*record)?;
            self.commit(tx).await?;
        }
        if matches!(call.step, Step::Registering(..) | Step::Removing(..)) {
            self.uncheck_own_key();
            self.check_own_key().await?;
        }
        let starts = call.starts;
        let removal = match call.step {
            Step::Begin(wanted) => {
                let Some(record) =
                    first_setting(service, self.restore_key_open(), &wanted, held.as_ref())?
                else {
                    return Ok(PushTurn::Done(self.push_registration().await?));
                };
                // A start that replaces a registration can clear every handle before it answers.
                if record.replacing.is_some() {
                    self.uncheck_own_key();
                }
                self.check_own_key().await?;
                return self.start_push(record, starts).await;
            }
            Step::Registering(mut record, Registering::Started(key)) => {
                if record.push_key != Some(key) {
                    record.take_key(key);
                    let mut tx = self.tx()?;
                    tx.put(KEY, &record)?;
                    self.commit(tx).await?;
                }
                return Ok(PushTurn::Relay(PushAsk {
                    record,
                    push_key: key,
                    starts,
                }));
            }
            Step::Registering(record, Registering::TakesOver) => {
                return self.start_push(record, starts).await;
            }
            Step::Registering(mut record, Registering::Replaced(now)) => {
                record.replacing = now.map(Replacement::Requested);
                record.push_key = None;
                record.handle = None;
                return self.start_push(record, starts).await;
            }
            Step::Registering(record, Registering::Bound(key, handle)) => {
                return self.set_push(record, key, handle, starts).await;
            }
            Step::Unregister => {
                let Some(record) = held else {
                    return Ok(PushTurn::Done(None));
                };
                let here = record.service_key == service;
                let known = record.known_key().filter(|_| here);
                if known.is_some() {
                    self.uncheck_own_key();
                }
                self.check_own_key().await?;
                match known {
                    Some(key) => {
                        let clear = clear_push_setting(&self.reader(), &record, key).await?;
                        decide_clear_transition(record, key, self.put_push(&clear).await?)
                    }
                    None if here => {
                        let start = PushSetting {
                            relay_url: record.relay_url.clone(),
                            handles: Vec::new(),
                            push_key: None,
                            replaces: None,
                        };
                        decide_learn_key_transition(record, self.put_push(&start).await)?
                    }
                    None => RemoveOutcome::End {
                        registered: record.known_key().is_some(),
                    },
                }
            }
            Step::Removing(record, Removing::Clear(key)) => {
                let clear = clear_push_setting(&self.reader(), &record, key).await?;
                decide_clear_transition(record, key, self.put_push(&clear).await?)
            }
            Step::Removing(record, Removing::Empty(replaces)) => {
                let replace = PushSetting {
                    relay_url: record.relay_url.clone(),
                    handles: Vec::new(),
                    push_key: None,
                    replaces: Some(replaces),
                };
                let reply = self.put_push(&replace).await?;
                decide_replace_empty_transition(record, replaces, reply)?
            }
            Step::Removing(_, Removing::Gone) => RemoveOutcome::End { registered: true },
        };
        match removal {
            RemoveOutcome::Next(next) => Ok(PushTurn::Next(*next)),
            RemoveOutcome::End { registered } => {
                let mut tx = self.tx()?;
                tx.delete(KEY)?;
                if registered {
                    tx.report(AppEvent::PushRemoved);
                }
                self.commit(tx).await?;
                Ok(PushTurn::Done(None))
            }
        }
    }

    /// Step 1: the start. The setting is saved before it, and the push key it answers at once.
    async fn start_push(
        &mut self,
        mut record: PushRecord,
        starts: usize,
    ) -> Result<PushTurn, AppError> {
        let reader = self.reader();
        let multi_device = self.state.device.multi_device;
        // Device sync may have shared the key since the takeover was saved, also between two
        // turns.
        if let Some(Replacement::Takeover(key)) = record.replacing
            && !restored_without_shared_key(&reader, multi_device, key).await?
        {
            // Discover the registration without replacing it. If our first
            // attempt landed, accept its new key without rotating it again.
            record.push_key = Some(key);
            record.replacing = None;
        }
        let mut tx = self.tx()?;
        tx.put(KEY, &record)?;
        self.commit(tx).await?;
        if starts == MAX_STARTS {
            return Err(not_now("the push registration kept changing; try again"));
        }
        let replaces = record.replacing.map(Replacement::key);
        let start = PushSetting {
            relay_url: record.relay_url.clone(),
            handles: Vec::new(),
            push_key: None,
            replaces,
        };
        let reply = self.put_push(&start).await?;
        let restored_without_shared = match &reply {
            PushReply::Kept(answer) if record.known_key().is_none() => {
                restored_without_shared_key(&reader, multi_device, answer.push_key).await?
            }
            PushReply::Kept(_) | PushReply::Conflict(_) => false,
        };
        let (at, save) =
            decide_start_transition(replaces, reply, &mut record, restored_without_shared)?;
        if save {
            let mut tx = self.tx()?;
            tx.put(KEY, &record)?;
            self.commit(tx).await?;
        }
        Ok(PushTurn::Next(PushCall::registering(
            record,
            at,
            starts + 1,
        )))
    }

    /// Step 3: the handles, merged with the other devices' (Dispatch wire 8.1).
    async fn set_push(
        &mut self,
        mut record: PushRecord,
        key: [u8; 32],
        handle: String,
        starts: usize,
    ) -> Result<PushTurn, AppError> {
        let set = PushSetting {
            relay_url: record.relay_url.clone(),
            handles: merged_handles(&self.reader(), key, handle).await?,
            push_key: Some(key),
            replaces: None,
        };
        let reply = self.put_push(&set).await?;
        match decide_set_transition(&mut record, key, starts, reply) {
            SetOutcome::Done {
                registration,
                handles,
            } => {
                let mut tx = self.tx()?;
                tx.put(KEY, &record)?;
                tx.report(AppEvent::PushRegistered { handles });
                self.commit(tx).await?;
                Ok(PushTurn::Done(Some(registration)))
            }
            SetOutcome::Retry(next) => Ok(PushTurn::Next(next)),
        }
    }

    /// `PUT /push` with `setting`, a start or a set (Dispatch wire 8.1). A set keeps the push key
    /// it names, and a start that names one to replace gets another.
    async fn put_push(&mut self, setting: &PushSetting) -> Result<PushReply, AppError> {
        let answer = self.client.put_push(setting).await;
        check_put_push_reply(setting, self.take(answer).await)
    }

    /// The app's push registration at its current service, once set.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn push_registration(&self) -> Result<Option<PushRegistration>, AppError> {
        read_push_registration(&self.reader(), self.state.meta.service_key).await
    }

    /// This device's handle and the push key it is bound to, once the relay answered:
    /// what the host's device sync shares with the app's other devices (Dispatch wire 8.1).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn push_handles(&self) -> Result<Option<PushHandles>, AppError> {
        read_push_handles(&self.reader()).await
    }

    /// Keep the handles of the app's other devices, from the host's device sync, so the
    /// next set of this device's handles sends the merged list (Dispatch wire 8.1). They
    /// replace those kept before; only those bound to the push key being set are sent.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for more handles than a registration holds besides this
    /// device's, or a handle the app doesn't keep; a store failure.
    pub async fn take_device_push_handles(&mut self, others: PushHandles) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            validate_device_push_handles(&others)?;
            let mut tx = self.tx()?;
            tx.put(DEVICES_KEY, &others)?;
            self.commit(tx).await
        })
        .await
    }

    pub(crate) async fn push_record(&self) -> Result<Option<PushRecord>, AppError> {
        self.reader().get(KEY).await
    }
}

/// After a provider change: the next service holds no registration, so the setting is kept for
/// [`App::reregister_push`] and [`AppEvent::PushRemoved`] is delivered strictly post-commit
/// (Dispatch spec 9, 12.5 step 4, 12.6 step 1).
pub(crate) async fn clear_push_after_provider_change(
    service_key: [u8; 32],
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let Some(mut record) = writer.reader().get::<PushRecord>(KEY).await? else {
        return Ok(());
    };
    if !clear_record_on_provider_change(&mut record, service_key) {
        return Ok(());
    }
    let mut tx = writer.tx();
    tx.put(KEY, &record)?;
    tx.report(AppEvent::PushRemoved);
    writer.commit(tx).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::Tx;
    use crate::store::{MemoryStore, StoreHandle};

    fn test_reader() -> (Reader, StoreHandle) {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        (Reader::new("client/push-test", store.clone()), store)
    }

    fn sample_record(service_key: [u8; 32], set: bool) -> PushRecord {
        PushRecord {
            relay_url: "https://relay.example".into(),
            device_token: "tok-1".into(),
            service_key,
            push_key: Some([7; 32]),
            handle: Some("handle-1".into()),
            set,
            handles: u64::from(set),
            replacing: None,
        }
    }

    #[test]
    fn test_push_first_setting_enforces_relay_rotation_and_restore_gate() {
        let svc = [1; 32];
        let held = sample_record(svc, true);

        // Restore key open refuses registration before reading the feed.
        let wanted = Wanted::Register {
            relay_url: "https://relay.example".into(),
            device_token: "tok-2".into(),
        };
        assert!(matches!(
            first_setting(svc, true, &wanted, Some(&held)),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));

        // Invalid relay URL or empty device token is a Usage refusal.
        assert!(matches!(
            first_setting(
                svc,
                false,
                &Wanted::Register {
                    relay_url: "http://relay.example".into(),
                    device_token: "tok".into(),
                },
                None,
            ),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));
        assert!(matches!(
            first_setting(
                svc,
                false,
                &Wanted::Register {
                    relay_url: "https://relay.example".into(),
                    device_token: String::new(),
                },
                None,
            ),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        // Same relay keeps prior push_key and handle; another relay marks Replacement::Requested.
        let same = first_setting(svc, false, &wanted, Some(&held))
            .unwrap()
            .unwrap();
        assert_eq!(same.push_key, Some([7; 32]));
        assert_eq!(same.handle.as_deref(), Some("handle-1"));
        assert!(same.replacing.is_none());

        let moved_relay = first_setting(
            svc,
            false,
            &Wanted::Register {
                relay_url: "https://other-relay.example".into(),
                device_token: "tok-2".into(),
            },
            Some(&held),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            moved_relay.replacing,
            Some(Replacement::Requested(key)) if key == [7; 32]
        ));
        assert!(moved_relay.push_key.is_none());
        assert!(moved_relay.handle.is_none());

        // Wanted::Kept returns None when already set at current service, Some after move.
        assert!(
            first_setting(svc, false, &Wanted::Kept, Some(&held))
                .unwrap()
                .is_none()
        );
        let after_move = first_setting([2; 32], false, &Wanted::Kept, Some(&held))
            .unwrap()
            .unwrap();
        assert_eq!(after_move.service_key, [2; 32]);
        assert!(after_move.push_key.is_none());

        // Wanted::Rotated refuses when missing registration or key, and names current key otherwise.
        assert!(matches!(
            first_setting(svc, false, &Wanted::Rotated, None),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        let rotated = first_setting(svc, false, &Wanted::Rotated, Some(&held))
            .unwrap()
            .unwrap();
        assert!(matches!(
            rotated.replacing,
            Some(Replacement::Requested(key)) if key == [7; 32]
        ));
    }

    #[test]
    fn test_push_decide_start_transition_covers_takeover_and_conflicts() {
        let answer = |push_key| PushAnswer {
            relay_url: "https://relay.example".into(),
            handles: 0,
            push_key,
        };

        // Restored single-device without shared key takes over via Replacement::Takeover.
        let mut rec = PushRecord {
            push_key: None,
            handle: None,
            ..sample_record([1; 32], false)
        };
        let (next, save) =
            decide_start_transition(None, PushReply::Kept(answer([9; 32])), &mut rec, true)
                .unwrap();
        assert!(save);
        assert!(matches!(next, Registering::TakesOver));
        assert!(matches!(
            rec.replacing,
            Some(Replacement::Takeover(key)) if key == [9; 32]
        ));

        // Normal start records the key and enters Started.
        let mut rec = PushRecord {
            push_key: None,
            handle: None,
            ..sample_record([1; 32], false)
        };
        let (next, save) =
            decide_start_transition(None, PushReply::Kept(answer([8; 32])), &mut rec, false)
                .unwrap();
        assert!(save);
        assert!(matches!(next, Registering::Started(key) if key == [8; 32]));
        assert_eq!(rec.push_key, Some([8; 32]));

        // Conflict naming another key after a rotation accepts the new key without saving yet.
        let (next, save) = decide_start_transition(
            Some([7; 32]),
            PushReply::Conflict(Some([11; 32])),
            &mut rec,
            false,
        )
        .unwrap();
        assert!(!save);
        assert!(matches!(next, Registering::Started(key) if key == [11; 32]));

        // Conflict naming the same replaced key is invalid wire data.
        assert!(matches!(
            decide_start_transition(
                Some([7; 32]),
                PushReply::Conflict(Some([7; 32])),
                &mut rec,
                false,
            ),
            Err(AppError::InvalidData(_))
        ));
    }

    #[tokio::test]
    async fn test_push_handles_merge_dedup_restore_and_provider_change_without_app() {
        let (reader, store) = test_reader();
        let key = [5; 32];

        // Validation rejects MAX_HANDLES other handles, empty handles, and oversized handles.
        let too_many = PushHandles {
            push_key: key,
            handles: (0..MAX_HANDLES).map(|n| format!("h{n}")).collect(),
        };
        assert!(matches!(
            validate_device_push_handles(&too_many),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));
        assert!(matches!(
            validate_device_push_handles(&PushHandles {
                push_key: key,
                handles: vec![String::new()],
            }),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        let mut tx = Tx::new("client/push-test");
        tx.put(
            DEVICES_KEY,
            &PushHandles {
                push_key: key,
                handles: vec![
                    "own".into(),
                    "peer-a".into(),
                    "peer-a".into(),
                    "peer-b".into(),
                ],
            },
        )
        .unwrap();
        tx.put(super::super::state::key::RESTORED_FROM, &"backup-hash")
            .unwrap();
        let mut rec = PushRecord {
            push_key: Some(key),
            ..sample_record([1; 32], true)
        };
        tx.put(KEY, &rec).unwrap();
        tx.commit(&store).await.unwrap();

        assert_eq!(
            merged_handles(&reader, key, "own".into()).await.unwrap(),
            vec!["own", "peer-a", "peer-b"]
        );
        // Wrong push key ignores other devices' handles.
        assert_eq!(
            merged_handles(&reader, [99; 32], "own".into())
                .await
                .unwrap(),
            vec!["own"]
        );
        assert_eq!(
            other_device_handles(&reader, key, Some("own"))
                .await
                .unwrap(),
            vec!["peer-a", "peer-b"]
        );

        // Single-device restored store sees shared key when key matches, and needs takeover when not.
        assert!(
            !restored_without_shared_key(&reader, false, key)
                .await
                .unwrap()
        );
        assert!(
            restored_without_shared_key(&reader, false, [99; 32])
                .await
                .unwrap()
        );
        assert!(
            !restored_without_shared_key(&reader, true, [99; 32])
                .await
                .unwrap()
        );

        // Read helpers reflect service_key filtering and provider-change clearing.
        assert!(
            read_push_registration(&reader, [1; 32])
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            read_push_registration(&reader, [2; 32])
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            read_push_handles(&reader).await.unwrap(),
            Some(PushHandles {
                push_key: key,
                handles: vec!["handle-1".into()],
            })
        );
        assert!(!clear_record_on_provider_change(&mut rec, [1; 32]));
        assert!(clear_record_on_provider_change(&mut rec, [2; 32]));
        assert!(rec.push_key.is_none() && rec.handle.is_none() && !rec.set);
        assert!(!clear_record_on_provider_change(&mut rec, [2; 32]));
    }

    #[test]
    fn test_push_set_and_removal_transitions_cover_conflicts_and_bad_request() {
        let key = [4; 32];
        let mut rec = sample_record([1; 32], false);
        let answer = PushAnswer {
            relay_url: "https://relay.example".into(),
            handles: 2,
            push_key: key,
        };
        match decide_set_transition(&mut rec, key, 1, PushReply::Kept(answer)) {
            SetOutcome::Done {
                registration,
                handles,
            } => {
                assert!(rec.set);
                assert_eq!(rec.handles, 2);
                assert_eq!(handles, 2);
                assert_eq!(registration.push_key, key);
            }
            SetOutcome::Retry(_) => panic!("expected Done"),
        }
        assert!(matches!(
            decide_set_transition(&mut rec, key, 2, PushReply::Conflict(None)),
            SetOutcome::Retry(PushCall {
                step: Step::Registering(_, Registering::Replaced(None)),
                starts: 2,
            })
        ));

        // Learning start: Kept -> Clear, Conflict(Some) -> Empty, Conflict(None) -> Gone, BadRequest -> End(false).
        assert!(matches!(
            decide_learn_key_transition(
                rec.clone(),
                Ok(PushReply::Kept(PushAnswer {
                    relay_url: "https://relay.example".into(),
                    handles: 0,
                    push_key: [6; 32],
                })),
            )
            .unwrap(),
            RemoveOutcome::Next(call)
                if matches!(call.step, Step::Removing(_, Removing::Clear(k)) if k == [6; 32])
        ));
        assert!(matches!(
            decide_learn_key_transition(rec.clone(), Ok(PushReply::Conflict(Some([9; 32]))))
                .unwrap(),
            RemoveOutcome::Next(call)
                if matches!(call.step, Step::Removing(_, Removing::Empty(k)) if k == [9; 32])
        ));
        let bad_req = AppError::Dispatch(ClientError::Dispatch {
            status: 400,
            code: ErrorCode::BadRequest,
            message: "disabled".into(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        assert!(matches!(
            decide_learn_key_transition(rec.clone(), Err(bad_req)).unwrap(),
            RemoveOutcome::End { registered: false }
        ));

        // Clear transition: same key conflict escalates to Empty, other key conflict -> Gone, Kept -> End(true).
        assert!(matches!(
            decide_clear_transition(rec.clone(), key, PushReply::Conflict(Some(key))),
            RemoveOutcome::Next(call)
                if matches!(call.step, Step::Removing(_, Removing::Empty(k)) if k == key)
        ));
        assert!(matches!(
            decide_clear_transition(rec.clone(), key, PushReply::Conflict(Some([99; 32]))),
            RemoveOutcome::Next(call)
                if matches!(call.step, Step::Removing(_, Removing::Gone))
        ));
        assert!(matches!(
            decide_clear_transition(
                rec.clone(),
                key,
                PushReply::Kept(PushAnswer {
                    relay_url: "https://relay.example".into(),
                    handles: 0,
                    push_key: key,
                })
            ),
            RemoveOutcome::End { registered: true }
        ));

        // Replace-empty refuses a conflict that kept the replaced key, accepts Gone for newer key.
        assert!(matches!(
            decide_replace_empty_transition(rec.clone(), key, PushReply::Conflict(Some(key))),
            Err(AppError::InvalidData(_))
        ));
        assert!(matches!(
            decide_replace_empty_transition(rec, key, PushReply::Conflict(None)).unwrap(),
            RemoveOutcome::Next(call)
                if matches!(call.step, Step::Removing(_, Removing::Gone))
        ));
    }

    #[test]
    fn test_push_check_put_reply_and_step_drift_validate_wire_and_setting_changes() {
        let setting = PushSetting {
            relay_url: "https://relay.example".into(),
            handles: Vec::new(),
            push_key: Some([5; 32]),
            replaces: None,
        };
        // Wrong relay URL or mismatched push_key is rejected as InvalidData.
        assert!(matches!(
            check_put_push_reply(
                &setting,
                Ok(PushAnswer {
                    relay_url: "https://other.example".into(),
                    handles: 0,
                    push_key: [5; 32],
                }),
            ),
            Err(AppError::InvalidData(_))
        ));
        assert!(matches!(
            check_put_push_reply(
                &setting,
                Ok(PushAnswer {
                    relay_url: "https://relay.example".into(),
                    handles: 0,
                    push_key: [6; 32],
                }),
            ),
            Err(AppError::InvalidData(_))
        ));
        // Conflict carrying a valid base64 push_key parses cleanly; missing key fails InvalidData.
        let conflict = AppError::Dispatch(ClientError::Dispatch {
            status: 409,
            code: ErrorCode::Conflict,
            message: "conflict".into(),
            current: serde_json::json!({ "push_key": b64(&[8; 32]) }),
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        assert!(matches!(
            check_put_push_reply(&setting, Err(conflict)).unwrap(),
            PushReply::Conflict(Some(k)) if k == [8; 32]
        ));
        let bad_conflict = AppError::Dispatch(ClientError::Dispatch {
            status: 409,
            code: ErrorCode::Conflict,
            message: "conflict".into(),
            current: serde_json::json!({}),
            known_version: None,
            retry_after: None,
            head_present: false,
        });
        assert!(matches!(
            check_put_push_reply(&setting, Err(bad_conflict)),
            Err(AppError::InvalidData(_))
        ));

        // Step drift: matching relay+token registration completes Done; changed token returns Changed;
        // drifted removal resets to Unregister.
        let svc = [1; 32];
        let old = sample_record(svc, false);
        let completed = sample_record(svc, true);
        let call = PushCall::registering(old.clone(), Registering::Started([7; 32]), 1);
        assert!(matches!(
            reconcile_step_drift(svc, Some(&completed), call),
            StepDrift::Done(Some(_))
        ));
        let moved = PushRecord {
            device_token: "tok-other".into(),
            ..completed.clone()
        };
        let call = PushCall::registering(old.clone(), Registering::Started([7; 32]), 1);
        assert!(matches!(
            reconcile_step_drift(svc, Some(&moved), call),
            StepDrift::Changed
        ));
        let remove_call = PushCall::at(Step::Removing(old, Removing::Gone));
        assert!(matches!(
            reconcile_step_drift(svc, Some(&completed), remove_call),
            StepDrift::Continue(PushCall {
                step: Step::Unregister,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn test_clear_push_after_provider_change_defers_event_until_commit_without_app() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, StateStore};

        let ns = "client/push-detached";
        let old_svc = [1; 32];
        let new_svc = [2; 32];
        let backing = Arc::new(MemoryStore::new());
        let mut seed = Tx::new(ns);
        seed.put(KEY, &sample_record(old_svc, true)).unwrap();
        seed.commit(&StoreHandle::inline(
            Arc::clone(&backing) as Arc<dyn StateStore>
        ))
        .await
        .unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [7; EPOCH_LEN],
        };

        // 1. Failed save does not deliver PushRemoved and leaves old registration untouched.
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            clear_push_after_provider_change(new_svc, &mut writer)
                .await
                .unwrap_err()
        };
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert!(session.save_needs_reload());
        assert!(events.pending().is_empty());
        assert!(
            session
                .reader()
                .get::<PushRecord>(KEY)
                .await
                .unwrap()
                .unwrap()
                .set
        );

        // 2. Retry succeeds, clears registration, and delivers PushRemoved once post-commit.
        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            clear_push_after_provider_change(new_svc, &mut writer)
                .await
                .unwrap();
        }
        let saved = session
            .reader()
            .get::<PushRecord>(KEY)
            .await
            .unwrap()
            .unwrap();
        assert!(!saved.set);
        assert_eq!(saved.service_key, old_svc);
        assert!(saved.push_key.is_none());
        assert!(saved.handle.is_none());
        assert_eq!(saved.handles, 0);
        assert_eq!(events.take_report(), vec![AppEvent::PushRemoved]);

        // 3. Repeating on already-cleared record is a no-op with no extra commit or event.
        let commits_before = fault.commits();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            clear_push_after_provider_change(new_svc, &mut writer)
                .await
                .unwrap();
        }
        assert_eq!(fault.commits(), commits_before);
        assert!(events.pending().is_empty());
    }
}
