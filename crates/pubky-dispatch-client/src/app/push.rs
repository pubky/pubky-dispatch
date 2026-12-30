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
//! ([`App::push_turn`]). A turn makes one step at the service: a look at the app's own entry, or
//! one write. What the app keeps when a turn starts decides whether the call goes on.

use std::sync::Arc;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::json::parse_json;
use pubky_dispatch_core::net::{UrlUse, check_url};
use serde::{Deserialize, Serialize};

use super::App;
use super::error::{AppError, Refusal};
use super::events::AppEvent;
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
    /// The turn before looked at the app's own entry, for what this one writes.
    looked: bool,
}

/// What a [`PushCall`] does next. A step after the first holds the push setting as the call left
/// it, and goes on only while the app still keeps exactly that.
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
        Self {
            step,
            starts: 0,
            looked: false,
        }
    }

    fn registering(record: PushRecord, at: Registering, starts: usize) -> Self {
        Self {
            starts,
            ..Self::at(Step::Registering(record, at))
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

    /// Make the next turn of a push call: at most one step at the app's service, whose answer it
    /// saves. The relay is asked between two turns ([`PushTurn::Relay`]). So the app's other
    /// calls can go in between, and none waits for the relay.
    ///
    /// A step is a look at the app's own entry or one write. It is one request, sent once more
    /// after a `401 stale_timestamp` (Dispatch wire 7.1). Only when the service shows the app no
    /// entry to look at does the write go in the same turn, for the service's own answer.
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

    async fn push_step(&mut self, mut call: PushCall) -> Result<PushTurn, AppError> {
        let service = self.state.meta.service_key;
        let held = self.push_record().await?;
        let changed =
            |left: &PushRecord| left.service_key != service || held.as_ref() != Some(left);
        match &call.step {
            Step::Registering(left, _) if changed(left) => {
                let same = held.as_ref().is_some_and(|now| {
                    now.relay_url == left.relay_url && now.device_token == left.device_token
                });
                let registration = self.push_registration().await?.filter(|_| same);
                return match registration {
                    Some(_) => Ok(PushTurn::Done(registration)),
                    None => Err(setting_changed()),
                };
            }
            // It removes what the app keeps now.
            Step::Removing(left, _) if changed(left) => call = PushCall::unregister(),
            _ => {}
        }
        // Kept at once: the host's device sync shares it (Dispatch wire 8.1).
        if let Step::Registering(record, Registering::Bound(_, handle)) = &mut call.step
            && record.handle.as_ref() != Some(handle)
        {
            record.handle = Some(handle.clone());
            self.save_push(record).await?;
        }
        if matches!(call.step, Step::Registering(..) | Step::Removing(..))
            && self.look_first(&mut call, true).await?
        {
            return Ok(PushTurn::Next(call));
        }
        let starts = call.starts;
        match call.step {
            Step::Begin(ref wanted) => {
                let Some(record) = self.first_setting(wanted, held.as_ref())? else {
                    return Ok(PushTurn::Done(self.push_registration().await?));
                };
                // A start that replaces a registration can clear every handle before it answers.
                if self
                    .look_first(&mut call, record.replacing.is_some())
                    .await?
                {
                    return Ok(PushTurn::Next(call));
                }
                self.start_push(record, 0).await
            }
            Step::Registering(mut record, Registering::Started(key)) => {
                if record.push_key != Some(key) {
                    record.take_key(key);
                    self.save_push(&record).await?;
                }
                Ok(PushTurn::Relay(PushAsk {
                    record,
                    push_key: key,
                    starts,
                }))
            }
            Step::Registering(record, Registering::TakesOver) => {
                self.start_push(record, starts).await
            }
            Step::Registering(mut record, Registering::Replaced(now)) => {
                record.replacing = now.map(Replacement::Requested);
                record.push_key = None;
                record.handle = None;
                self.start_push(record, starts).await
            }
            Step::Registering(record, Registering::Bound(key, handle)) => {
                self.set_push(record, key, handle, starts).await
            }
            Step::Unregister => {
                let Some(record) = held else {
                    return Ok(PushTurn::Done(None));
                };
                let here = record.service_key == service;
                let known = record.known_key().filter(|_| here);
                if self.look_first(&mut call, known.is_some()).await? {
                    return Ok(PushTurn::Next(call));
                }
                match known {
                    Some(key) => self.clear_push(record, key).await,
                    None if here => self.learn_push_key(record).await,
                    None => self.end_removal(record.known_key().is_some()).await,
                }
            }
            Step::Removing(record, Removing::Clear(key)) => self.clear_push(record, key).await,
            Step::Removing(record, Removing::Empty(key)) => {
                self.replace_push_empty(record, key).await
            }
            Step::Removing(_, Removing::Gone) => self.end_removal(true).await,
        }
    }

    /// The setting that a registration for `wanted` starts from, given the one the app keeps.
    /// `None` if there is nothing to register: the app keeps none, or its registration is set.
    fn first_setting(
        &self,
        wanted: &Wanted,
        held: Option<&PushRecord>,
    ) -> Result<Option<PushRecord>, AppError> {
        let service = self.state.meta.service_key;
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
        if self.restore_key_open() {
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

    /// Step 1: the start. The setting is saved before it, and the push key it answers at once.
    async fn start_push(
        &mut self,
        mut record: PushRecord,
        starts: usize,
    ) -> Result<PushTurn, AppError> {
        // Device sync may have shared the key since the takeover was saved, also between two
        // turns.
        if let Some(Replacement::Takeover(key)) = record.replacing
            && !self.restored_without_shared_key(key).await?
        {
            // Discover the registration without replacing it. If our first
            // attempt landed, accept its new key without rotating it again.
            record.push_key = Some(key);
            record.replacing = None;
        }
        self.save_push(&record).await?;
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
        let at = match (replaces, self.put_push(&start).await?) {
            (_, PushReply::Kept(answer)) => {
                let key = answer.push_key;
                // Rotate on restore so an old removal already in flight conflicts
                // even if its first attempt cleared the handles (Dispatch wire 8.1).
                let takes_over =
                    record.known_key().is_none() && self.restored_without_shared_key(key).await?;
                if takes_over {
                    record.replacing = Some(Replacement::Takeover(key));
                } else {
                    record.take_key(key);
                }
                self.save_push(&record).await?;
                if takes_over {
                    Registering::TakesOver
                } else {
                    Registering::Started(key)
                }
            }
            // The key replaced is no longer current: this rotation took, its answer lost, or
            // another device's did; either way the registration is the app's.
            (Some(old), PushReply::Conflict(Some(now))) if now != old => Registering::Started(now),
            // A registration for another relay: replace it, naming its key.
            (None, PushReply::Conflict(Some(now))) => Registering::Replaced(Some(now)),
            // No registration held: start afresh.
            (Some(_), PushReply::Conflict(None)) => Registering::Replaced(None),
            _ => {
                return Err(invalid(
                    "Dispatch wire 8.1: a push conflict that names no other key",
                ));
            }
        };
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
            handles: self.merged_handles(key, handle).await?,
            push_key: Some(key),
            replaces: None,
        };
        match self.put_push(&set).await? {
            PushReply::Kept(answer) => {
                record.set = true;
                record.handles = answer.handles;
                self.save_push(&record).await?;
                self.events.push(AppEvent::PushRegistered {
                    handles: answer.handles,
                });
                Ok(PushTurn::Done(Some(PushRegistration {
                    relay_url: answer.relay_url,
                    push_key: key,
                    handles: answer.handles,
                })))
            }
            // Another registration replaced this one meanwhile: start again.
            PushReply::Conflict(_) => Ok(PushTurn::Next(PushCall::registering(
                record,
                Registering::Replaced(None),
                starts,
            ))),
        }
    }

    /// Learn the service's push key with a start, before clearing this device's handle: a
    /// registration under way saves none before step 1 (Dispatch wire 8.1).
    async fn learn_push_key(&mut self, record: PushRecord) -> Result<PushTurn, AppError> {
        let start = PushSetting {
            relay_url: record.relay_url.clone(),
            handles: Vec::new(),
            push_key: None,
            replaces: None,
        };
        let at = match self.put_push(&start).await {
            Ok(PushReply::Kept(answer)) => Removing::Clear(answer.push_key),
            Ok(PushReply::Conflict(Some(now))) => Removing::Empty(now),
            Ok(PushReply::Conflict(None)) => Removing::Gone,
            // No earlier push key was held and the service refuses this start (for example
            // pushes disabled or rejected relay host): delete the unfinished local setting
            // without `PushRemoved`.
            Err(AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::BadRequest,
                ..
            })) => return self.end_removal(false).await,
            Err(error) => return Err(error),
        };
        Ok(PushTurn::Next(PushCall::at(Step::Removing(record, at))))
    }

    /// Leave only the other devices' handles under `key`.
    async fn clear_push(
        &mut self,
        record: PushRecord,
        key: [u8; 32],
    ) -> Result<PushTurn, AppError> {
        let clear = PushSetting {
            relay_url: record.relay_url.clone(),
            handles: self
                .other_device_handles(key, record.handle.as_deref())
                .await?,
            push_key: Some(key),
            replaces: None,
        };
        let at = match self.put_push(&clear).await? {
            PushReply::Kept(_) => return self.end_removal(true).await,
            // The same key is still current at the service under another relay URL (for example
            // an interrupted relay change): replace it with an empty registration so its
            // handles stop receiving.
            PushReply::Conflict(Some(now)) if now == key => Removing::Empty(key),
            // The registration is already gone or replaced with another key, so this device's
            // handle is already inactive.
            PushReply::Conflict(_) => Removing::Gone,
        };
        Ok(PushTurn::Next(PushCall::at(Step::Removing(record, at))))
    }

    /// Replace a registration still active under `replaces` (for another relay URL) with an
    /// empty registration so none of its old handles remain active (Dispatch wire 8.1).
    async fn replace_push_empty(
        &mut self,
        record: PushRecord,
        replaces: [u8; 32],
    ) -> Result<PushTurn, AppError> {
        let replace = PushSetting {
            relay_url: record.relay_url.clone(),
            handles: Vec::new(),
            push_key: None,
            replaces: Some(replaces),
        };
        match self.put_push(&replace).await? {
            PushReply::Kept(_) => self.end_removal(true).await,
            PushReply::Conflict(Some(now)) if now == replaces => Err(invalid(
                "Dispatch wire 8.1: conflict kept the replaced push key",
            )),
            // Already gone or replaced with a newer key.
            PushReply::Conflict(_) => Ok(PushTurn::Next(PushCall::at(Step::Removing(
                record,
                Removing::Gone,
            )))),
        }
    }

    /// Delete the push setting: the end of a removal. `registered` when the app may have been
    /// registered.
    async fn end_removal(&mut self, registered: bool) -> Result<PushTurn, AppError> {
        self.delete_push().await?;
        if registered {
            self.events.push(AppEvent::PushRemoved);
        }
        Ok(PushTurn::Done(None))
    }

    /// `PUT /push` with `setting`, a start or a set (Dispatch wire 8.1). A set keeps the push key
    /// it names, and a start that names one to replace gets another.
    async fn put_push(&mut self, setting: &PushSetting) -> Result<PushReply, AppError> {
        let answer = self.client.put_push(setting).await;
        match self.take(answer).await {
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

    /// The app's push registration at its current service, once set.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn push_registration(&self) -> Result<Option<PushRegistration>, AppError> {
        let service = self.state.meta.service_key;
        Ok(self
            .push_record()
            .await?
            .filter(|r| r.set && r.service_key == service)
            .and_then(|r| {
                Some(PushRegistration {
                    relay_url: r.relay_url,
                    push_key: r.push_key?,
                    handles: r.handles,
                })
            }))
    }

    /// This device's handle and the push key it is bound to, once the relay answered:
    /// what the host's device sync shares with the app's other devices (Dispatch wire 8.1).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn push_handles(&self) -> Result<Option<PushHandles>, AppError> {
        Ok(self.push_record().await?.and_then(|r| {
            Some(PushHandles {
                push_key: r.push_key?,
                handles: vec![r.handle?],
            })
        }))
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
            let mut tx = self.tx()?;
            tx.put(DEVICES_KEY, &others)?;
            self.commit(tx).await
        })
        .await
    }

    /// The handles to set for `key`: this device's first, then those of its other devices
    /// bound to the same key, each once.
    async fn merged_handles(&self, key: [u8; 32], own: String) -> Result<Vec<String>, AppError> {
        let mut handles = vec![own];
        if let Some(others) = self.reader().get::<PushHandles>(DEVICES_KEY).await?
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
    async fn other_device_handles(
        &self,
        key: [u8; 32],
        own: Option<&str>,
    ) -> Result<Vec<String>, AppError> {
        let mut handles = Vec::new();
        if let Some(others) = self.reader().get::<PushHandles>(DEVICES_KEY).await?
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

    /// Look at the app's own entry before a write: an old copy of the app may still be running
    /// (Dispatch spec 3.6). `again` also when it did since the load, for a write that changes the
    /// registration's handles. The write goes in the next turn after it: `true` then. `false`
    /// when it goes now, also when the service shows the app nothing to compare
    /// ([`App::check_own_key`]).
    async fn look_first(&mut self, call: &mut PushCall, again: bool) -> Result<bool, AppError> {
        // One made before the app was loaded again isn't one of the app as it is now.
        if std::mem::take(&mut call.looked) && !self.own_key_unchecked() {
            return Ok(false);
        }
        if again {
            self.uncheck_own_key();
        }
        if !self.own_key_unchecked() {
            return Ok(false);
        }
        call.looked = self.check_own_key().await?;
        Ok(call.looked)
    }

    async fn restored_without_shared_key(&self, key: [u8; 32]) -> Result<bool, AppError> {
        Ok(!self.state.device.multi_device
            && self
                .reader()
                .get::<String>(super::state::key::RESTORED_FROM)
                .await?
                .is_some()
            && self
                .reader()
                .get::<PushHandles>(DEVICES_KEY)
                .await?
                .is_none_or(|others| others.push_key != key))
    }

    pub(crate) async fn push_record(&self) -> Result<Option<PushRecord>, AppError> {
        self.reader().get(KEY).await
    }

    async fn save_push(&mut self, record: &PushRecord) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        tx.put(KEY, record)?;
        self.commit(tx).await
    }

    async fn delete_push(&mut self) -> Result<(), AppError> {
        let mut tx = self.tx()?;
        tx.delete(KEY)?;
        self.commit(tx).await
    }

    /// After a provider change: the next service holds no registration, so the setting is
    /// kept for [`App::reregister_push`] and reported (Dispatch spec 9, 12.5 step 4, 12.6 step
    /// 1).
    pub(crate) async fn push_after_provider_change(&mut self) -> Result<(), AppError> {
        let Some(mut record) = self.push_record().await? else {
            return Ok(());
        };
        if record.service_key == self.state.meta.service_key || record.known_key().is_none() {
            return Ok(());
        }
        record.push_key = None;
        record.handle = None;
        record.set = false;
        record.handles = 0;
        record.replacing = None;
        self.save_push(&record).await?;
        self.events.push(AppEvent::PushRemoved);
        Ok(())
    }
}
