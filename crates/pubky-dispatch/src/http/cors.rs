//! Cross-origin requests from web pages (Dispatch wire 7.1).
//!
//! A page of any origin may call the service and read its answers. Nothing here depends on
//! the request's origin, and no answer allows credentials: a request is authenticated by its
//! signature alone. The headers are outside the response signature, as `Retry-After` is.

use axum::{
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

/// Every origin, for `Access-Control-Allow-Origin`.
const ANY_ORIGIN: HeaderValue = HeaderValue::from_static("*");

// The lists are written out, never `*`, which older browsers don't read there.

/// The methods of the routes (Dispatch wire 7.4).
const ALLOW_METHODS: HeaderValue = HeaderValue::from_static("GET, POST, PUT, DELETE");

/// The request headers a page may send: the ones a received request covers
/// ([`RECEIVED_HEADERS`](pubky_dispatch_core::http::RECEIVED_HEADERS)) and the body's type.
const ALLOW_HEADERS: HeaderValue = HeaderValue::from_static(
    "dispatch-identity, dispatch-app, dispatch-cert, dispatch-invite-code, dispatch-transfer, \
     dispatch-timestamp, dispatch-signature, dispatch-created, content-type",
);

/// The response headers a page may read.
const EXPOSE_HEADERS: HeaderValue = HeaderValue::from_static(
    "dispatch-service-signature, dispatch-server-time, dispatch-head, retry-after",
);

/// How long a browser may keep a preflight's answer, in seconds.
const MAX_AGE: HeaderValue = HeaderValue::from_static("7200");

/// Whether `request` is a browser's preflight, on any path (Dispatch wire 7.1). Any other
/// `OPTIONS` request is an unknown route.
pub(super) fn is_preflight(request: &Request) -> bool {
    request.method() == Method::OPTIONS
        && request.headers().contains_key(header::ORIGIN)
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// The answer to every preflight: unsigned, without a body, and the same whatever the
/// preflight asks about (Dispatch wire 7.1).
pub(super) fn preflight_answer() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, ANY_ORIGIN),
            (header::ACCESS_CONTROL_ALLOW_METHODS, ALLOW_METHODS),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, ALLOW_HEADERS),
            (header::ACCESS_CONTROL_MAX_AGE, MAX_AGE),
        ],
    )
        .into_response()
}

/// Let a page read `response` and the headers the Dispatch sets on it (Dispatch wire 7.1).
pub(super) fn expose(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, ANY_ORIGIN);
    headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, EXPOSE_HEADERS);
}
