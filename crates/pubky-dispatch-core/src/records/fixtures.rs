//! Fixed keys and documents for the unit tests of the records.

use super::{
    AppCert, AppCertBody, AppRequest, AppRequestBody, AuthRequest, DEFAULT_CERT_LIFETIME_MS,
    app_record_path,
};
use crate::keys::{AppKeys, HandoverKey, IdentityKey};
use crate::scopes::Permission;

/// The test identity.
pub(crate) fn identity() -> IdentityKey {
    IdentityKey::from_secret([1; 32])
}

/// The test app.
pub(crate) fn app() -> AppKeys {
    AppKeys::from_secrets([2; 32], [3; 32])
}

/// A second test app of the same identity.
pub(crate) fn other_app() -> AppKeys {
    AppKeys::from_secrets([4; 32], [5; 32])
}

/// When the test certificates are issued.
pub(crate) const ISSUED: u64 = 1_767_225_600_000;

/// A certificate body for the test app with these scopes.
pub(crate) fn cert_body(scopes: &[&str]) -> AppCertBody {
    cert_body_for(&app(), scopes)
}

/// A certificate body for `app` with these scopes.
pub(crate) fn cert_body_for(app: &AppKeys, scopes: &[&str]) -> AppCertBody {
    AppCertBody::new(
        identity().public(),
        app.signing_public(),
        app.bundle_public(),
        scopes.iter().map(|s| (*s).to_owned()).collect(),
        &[Permission::ClaimsRead, Permission::ReplyAdd],
        ISSUED,
        ISSUED + DEFAULT_CERT_LIFETIME_MS,
    )
}

/// The test app's certificate with these scopes.
pub(crate) fn cert(scopes: &[&str]) -> AppCert {
    AppCert::issue(&identity(), cert_body(scopes)).unwrap()
}

/// The one-time key of the hand-overs the test apps ask for.
pub(crate) fn handover_key() -> HandoverKey {
    HandoverKey::from_secret([6; 32])
}

/// The request of the app with `keys`, asking for a hand-over sealed to [`handover_key`].
pub(crate) fn handover_request(keys: &AppKeys) -> AppRequest {
    let auth = AuthRequest {
        client_id: "app.example".into(),
        client_key: [7; 32],
        caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
        secret: [8; 32],
    };
    let mut body = AppRequestBody::new(keys, vec!["scope-a".into()], &auth);
    body.handover_key = Some(handover_key().public());
    AppRequest::sign(keys, body).unwrap()
}
