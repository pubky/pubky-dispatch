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

use std::sync::Arc;

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::json::parse_json;
use pubky_dispatch_core::net::{UrlUse, check_url};
use serde::{Deserialize, Serialize};

use super::App;
use super::error::{AppError, Refusal};
use super::events::AppEvent;
use crate::client::answers::PushSetting;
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
    fn known_key(&self) -> Option<[u8; 32]> {
        self.push_key.or(self.replacing.map(Replacement::key))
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

fn usage(why: &str) -> AppError {
    AppError::Refused(Refusal::Usage(why.into()))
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
    /// # Errors
    ///
    /// [`Refusal::Usage`] for a relay URL that isn't `https://` on port 443 without user
    /// info, an empty device token, or a handle the app doesn't keep; a failed call or
    /// commit, after which the same call resumes. [`Refusal::NotNow`] until a restored app
    /// registers its receive key.
    pub async fn register_push(
        &mut self,
        relay: &dyn PushRelay,
        relay_url: &str,
        device_token: &str,
    ) -> Result<PushRegistration, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            self.check_own_key().await?;
            let service = self.state.meta.service_key;
            let held = self.push_record().await?;
            let (replaces, prior) = match held.filter(|r| r.service_key == service) {
                Some(r) if r.relay_url != relay_url => {
                    (r.known_key().map(Replacement::Requested), None)
                }
                Some(r) => {
                    let replaces = r.replacing;
                    let prior = if replaces.is_none() {
                        r.push_key.map(|key| (key, r.handle))
                    } else {
                        None
                    };
                    (replaces, prior)
                }
                None => (None, None),
            };
            let guard = self.guard_step();
            let result = self
                .push_flow(relay, relay_url, device_token, replaces, prior)
                .await;
            guard.finish(self, result)
        })
        .await
    }

    /// Rotate the push key: a start naming the current one, then the relay and the handles
    /// again (Dispatch spec 9 step 1).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] without a registration at the current service; otherwise as
    /// [`App::register_push`].
    pub async fn rotate_push_key(
        &mut self,
        relay: &dyn PushRelay,
    ) -> Result<PushRegistration, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            self.check_own_key().await?;
            let service = self.state.meta.service_key;
            let Some(held) = self
                .push_record()
                .await?
                .filter(|r| r.service_key == service)
            else {
                return Err(Refusal::NotNow("no push registration at this service".into()).into());
            };
            // A rotation in flight goes on naming the key it replaces.
            let Some(replaces) = held.known_key() else {
                return Err(Refusal::NotNow("no push key to replace".into()).into());
            };
            let guard = self.guard_step();
            let result = self
                .push_flow(
                    relay,
                    &held.relay_url,
                    &held.device_token,
                    Some(Replacement::Requested(replaces)),
                    None,
                )
                .await;
            guard.finish(self, result)
        })
        .await
    }

    /// Register again with the setting the app keeps when its registration isn't set at
    /// its current service: after a provider change (Dispatch spec 9 "Relay rules"), or a
    /// registration a crash left half done. `None` without a setting.
    ///
    /// # Errors
    ///
    /// As [`App::register_push`].
    pub async fn reregister_push(
        &mut self,
        relay: &dyn PushRelay,
    ) -> Result<Option<PushRegistration>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            let Some(held) = self.push_record().await? else {
                return Ok(None);
            };
            if held.set && held.service_key == self.state.meta.service_key {
                return self.push_registration().await;
            }
            self.check_own_key().await?;
            let same_service = held.service_key == self.state.meta.service_key;
            let replaces = held.replacing.filter(|_| same_service);
            let prior = if same_service && replaces.is_none() {
                held.push_key.map(|key| (key, held.handle))
            } else {
                None
            };
            let guard = self.guard_step();
            let result = self
                .push_flow(relay, &held.relay_url, &held.device_token, replaces, prior)
                .await
                .map(Some);
            guard.finish(self, result)
        })
        .await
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
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            let Some(record) = self.push_record().await? else {
                return Ok(());
            };
            let service = self.state.meta.service_key;
            let known = record.known_key();
            if record.service_key == service && known.is_some() {
                self.recheck_push_owner().await?;
            } else {
                self.check_own_key().await?;
            }
            let guard = self.guard_step();
            let result = async {
                if record.service_key != service {
                    let had_key = record.push_key.is_some();
                    self.delete_push().await?;
                    if had_key {
                        self.events.push(AppEvent::PushRemoved);
                    }
                    return Ok(());
                }
                let key = match known {
                    Some(key) => Some(key),
                    None => {
                        // A same-relay re-registration saves `push_key: None` before step 1
                        // (Dispatch wire 8.1): run a start first to learn the service's
                        // current key before clearing this device's handle.
                        let start = PushSetting {
                            relay_url: record.relay_url.clone(),
                            handles: Vec::new(),
                            push_key: None,
                            replaces: None,
                        };
                        let answer = self.client.put_push(&start).await;
                        match self.take(answer).await {
                            Ok(answer) if answer.relay_url == record.relay_url => {
                                self.recheck_push_owner().await?;
                                Some(answer.push_key)
                            }
                            Ok(_) => {
                                return Err(AppError::InvalidData(
                                    "Dispatch wire 8.1: the answer names another relay".into(),
                                ));
                            }
                            Err(AppError::Dispatch(ClientError::Dispatch {
                                code: ErrorCode::Conflict,
                                current,
                                ..
                            })) => match conflict_key(&current) {
                                Some(Some(now)) => {
                                    self.recheck_push_owner().await?;
                                    self.replace_push_empty(&record.relay_url, now).await?;
                                    None
                                }
                                Some(None) => None,
                                None => {
                                    return Err(AppError::InvalidData(
                                        "Dispatch wire 8.1: a conflict without a push key".into(),
                                    ));
                                }
                            },
                            Err(AppError::Dispatch(ClientError::Dispatch {
                                code: ErrorCode::BadRequest,
                                ..
                            })) => {
                                // No earlier push key was held and the service refuses this
                                // start (for example pushes disabled or rejected relay host):
                                // delete the unfinished local setting without `PushRemoved`.
                                self.delete_push().await?;
                                return Ok(());
                            }
                            Err(error) => return Err(error),
                        }
                    }
                };
                if let Some(key) = key {
                    let handles = self
                        .other_device_handles(key, record.handle.as_deref())
                        .await?;
                    let clear = PushSetting {
                        relay_url: record.relay_url.clone(),
                        handles,
                        push_key: Some(key),
                        replaces: None,
                    };
                    let answer = self.client.put_push(&clear).await;
                    match self.take(answer).await {
                        Ok(answer)
                            if answer.push_key == key && answer.relay_url == record.relay_url => {}
                        Ok(_) => {
                            return Err(AppError::InvalidData(
                                "Dispatch wire 8.1: the answer is of another registration".into(),
                            ));
                        }
                        Err(AppError::Dispatch(ClientError::Dispatch {
                            code: ErrorCode::Conflict,
                            current,
                            ..
                        })) => match conflict_key(&current) {
                            // The same key is still current at the service under another
                            // relay URL (for example an interrupted relay change): replace
                            // it with an empty registration so its handles stop receiving.
                            Some(Some(now)) if now == key => {
                                self.replace_push_empty(&record.relay_url, key).await?;
                            }
                            // The registration is already gone or replaced with another
                            // key, so this device's handle is already inactive.
                            Some(_) => {}
                            None => {
                                return Err(AppError::InvalidData(
                                    "Dispatch wire 8.1: a conflict without a push key".into(),
                                ));
                            }
                        },
                        Err(error) => return Err(error),
                    }
                }
                self.delete_push().await?;
                self.events.push(AppEvent::PushRemoved);
                Ok(())
            }
            .await;
            guard.finish(self, result)
        })
        .await
    }

    /// Replace a registration still active under `replaces` (for another relay URL) with an
    /// empty registration so none of its old handles remain active (Dispatch wire 8.1).
    async fn replace_push_empty(
        &mut self,
        relay_url: &str,
        replaces: [u8; 32],
    ) -> Result<(), AppError> {
        let replace = PushSetting {
            relay_url: relay_url.to_owned(),
            handles: Vec::new(),
            push_key: None,
            replaces: Some(replaces),
        };
        let answer = self.client.put_push(&replace).await;
        match self.take(answer).await {
            Ok(answer) if answer.relay_url == relay_url => Ok(()),
            Ok(_) => Err(AppError::InvalidData(
                "Dispatch wire 8.1: the answer names another relay".into(),
            )),
            Err(AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::Conflict,
                current,
                ..
            })) => match conflict_key(&current) {
                // Already gone or replaced with a newer key.
                Some(now) if now != Some(replaces) => Ok(()),
                Some(_) => Err(AppError::InvalidData(
                    "Dispatch wire 8.1: conflict kept the replaced push key".into(),
                )),
                None => Err(AppError::InvalidData(
                    "Dispatch wire 8.1: a conflict without a push key".into(),
                )),
            },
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

    // An old copy may still be running. Check after learning the key and before
    // changing its handles, even if we checked at load (Dispatch spec 3.6).
    async fn recheck_push_owner(&mut self) -> Result<(), AppError> {
        self.uncheck_own_key();
        self.check_own_key().await?;
        Ok(())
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

    /// The three steps, each committed as it completes.
    async fn push_flow(
        &mut self,
        relay: &dyn PushRelay,
        relay_url: &str,
        device_token: &str,
        replacing: Option<Replacement>,
        prior: Option<([u8; 32], Option<String>)>,
    ) -> Result<PushRegistration, AppError> {
        if self.restore_key_open() {
            return Err(Refusal::NotNow(
                "read the feed after restoring before registering for pushes".into(),
            )
            .into());
        }
        // Dispatch wire 8.1: https on port 443, no user info; the service checks the host's
        // addresses.
        check_url(relay_url, &UrlUse::Relay)
            .map_err(|_| usage("Dispatch wire 8.1: the relay URL isn't https on port 443"))?;
        if device_token.is_empty() {
            return Err(usage("Dispatch spec 9: an empty device token"));
        }
        let (prior_key, prior_handle) = match prior {
            Some((key, handle)) => (Some(key), handle),
            None => (None, None),
        };
        let mut record = PushRecord {
            relay_url: relay_url.to_owned(),
            device_token: device_token.to_owned(),
            service_key: self.state.meta.service_key,
            push_key: prior_key,
            handle: prior_handle,
            set: false,
            handles: 0,
            replacing,
        };
        // A resumed start can clear every handle before it answers. Check the
        // owner first, even for a key we already hold (Dispatch spec 3.6).
        if let Some(replacement) = replacing {
            self.recheck_push_owner().await?;
            if let Replacement::Takeover(key) = replacement
                && !self.restored_without_shared_key(key).await?
            {
                // Discover the registration without replacing it. If our first
                // attempt landed, accept its new key without rotating it again.
                record.push_key = Some(key);
                record.replacing = None;
            }
        }
        self.save_push(&record).await?;
        for _ in 0..MAX_STARTS {
            // Step 1: the start.
            let replaces = record.replacing.map(Replacement::key);
            let start = PushSetting {
                relay_url: relay_url.to_owned(),
                handles: Vec::new(),
                push_key: None,
                replaces,
            };
            let result = self.client.put_push(&start).await;
            let key = match self.take(result).await {
                Ok(answer) if answer.relay_url == relay_url => {
                    self.recheck_push_owner().await?;
                    // Rotate on restore so an old removal already in flight conflicts
                    // even if its first attempt cleared the handles (Dispatch wire 8.1).
                    if replaces.is_none()
                        && record.push_key.is_none()
                        && self.restored_without_shared_key(answer.push_key).await?
                    {
                        record.replacing = Some(Replacement::Takeover(answer.push_key));
                        self.save_push(&record).await?;
                        continue;
                    }
                    answer.push_key
                }
                Ok(_) => {
                    return Err(AppError::InvalidData(
                        "Dispatch wire 8.1: the answer names another relay".into(),
                    ));
                }
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Conflict,
                    current,
                    ..
                })) => match (replaces, conflict_key(&current)) {
                    // The key replaced is no longer current: this rotation took, its answer
                    // lost, or another device's did; either way the registration is the
                    // app's.
                    (Some(old), Some(Some(now))) if now != old => {
                        self.recheck_push_owner().await?;
                        now
                    }
                    // A registration for another relay: replace it, naming its key.
                    (None, Some(Some(now))) => {
                        self.recheck_push_owner().await?;
                        record.replacing = Some(Replacement::Requested(now));
                        record.push_key = None;
                        record.handle = None;
                        self.save_push(&record).await?;
                        continue;
                    }
                    // No registration held: start afresh.
                    (Some(_), Some(None)) => {
                        record.replacing = None;
                        record.push_key = None;
                        record.handle = None;
                        self.save_push(&record).await?;
                        continue;
                    }
                    _ => {
                        return Err(AppError::InvalidData(
                            "Dispatch wire 8.1: a push conflict that names no other key".into(),
                        ));
                    }
                },
                Err(error) => return Err(error),
            };
            if record.push_key != Some(key) {
                record.handle = None;
            }
            record.push_key = Some(key);
            record.replacing = None;
            self.save_push(&record).await?;
            // Step 2: the relay.
            let handle = relay
                .register(relay_url.to_owned(), device_token.to_owned(), key)
                .await?;
            if handle.is_empty() || handle.len() > MAX_HANDLE_BYTES {
                return Err(usage(
                    "Dispatch spec 9 step 2: the relay's handle isn't one the app keeps",
                ));
            }
            record.handle = Some(handle.clone());
            self.save_push(&record).await?;
            // Step 3: the handles, merged with the other devices' (Dispatch wire 8.1).
            // Another copy can take over while the relay is answering and
            // keep this very key through device sync (Dispatch spec 3.6).
            self.recheck_push_owner().await?;
            let set = PushSetting {
                relay_url: relay_url.to_owned(),
                handles: self.merged_handles(key, handle).await?,
                push_key: Some(key),
                replaces: None,
            };
            let result = self.client.put_push(&set).await;
            match self.take(result).await {
                Ok(answer) if answer.push_key == key && answer.relay_url == relay_url => {
                    record.set = true;
                    record.handles = answer.handles;
                    self.save_push(&record).await?;
                    self.events.push(AppEvent::PushRegistered {
                        handles: answer.handles,
                    });
                    return Ok(PushRegistration {
                        relay_url: answer.relay_url,
                        push_key: key,
                        handles: answer.handles,
                    });
                }
                Ok(_) => {
                    return Err(AppError::InvalidData(
                        "Dispatch wire 8.1: the answer is of another registration".into(),
                    ));
                }
                // Another registration replaced this one meanwhile: start again.
                Err(AppError::Dispatch(ClientError::Dispatch {
                    code: ErrorCode::Conflict,
                    ..
                })) => {
                    record.push_key = None;
                    record.handle = None;
                    self.save_push(&record).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(Refusal::NotNow("the push registration kept changing; try again".into()).into())
    }

    /// After a provider change: the next service holds no registration, so the setting is
    /// kept for [`App::reregister_push`] and reported (Dispatch spec 9, 12.5 step 4, 12.6 step
    /// 1).
    pub(crate) async fn push_after_provider_change(&mut self) -> Result<(), AppError> {
        let Some(mut record) = self.push_record().await? else {
            return Ok(());
        };
        if record.service_key == self.state.meta.service_key || record.push_key.is_none() {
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
