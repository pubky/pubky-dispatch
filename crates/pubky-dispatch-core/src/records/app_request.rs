//! The app request and the signer's checks of it (Dispatch wire 3.9, Dispatch spec 3.2 and 3.4).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

use super::{AppCert, IdentityDoc, check_tag, decode, encode, fmt};
use crate::enc::{app_id_bytes, hash, serde_b64, unb64_array, x25519_low_order, zbase32_encode};
use crate::error::{Error, Result, invalid};
use crate::json::{parse_json, reject_unknown_members};
use crate::keys::AppKeys;
use crate::labels;
use crate::scopes;
use crate::sig::SignedDoc;

/// The app request's `kind`.
pub const APP_REQUEST_KIND: &str = "pubky-dispatch.app_request";

/// The path of `identity.json` on the Homeserver, which no app's grant may cover (Dispatch
/// spec 3.4).
pub const IDENTITY_PATH: &str = "/pub/pubky-dispatch/v1/identity.json";

/// The path of the signer's backup on the Homeserver, under `/priv`, which the Homeserver
/// serves only to the identity's sessions whose capabilities cover it, and which no app's
/// grant may cover (Dispatch wire 3.13).
pub const SIGNER_BACKUP_PATH: &str = "/priv/pubky-dispatch/v1/signer-backup.json";

/// The Dispatch's own Homeserver folders, without their last `/`. `identity.json`, the signer's
/// backup and every app's record and backups lie in them (Dispatch spec 3.4, 4.1).
const DISPATCH_FOLDERS: [&str; 2] = ["/pub/pubky-dispatch", "/priv/pubky-dispatch"];

/// The most capabilities an app request names (Dispatch wire 3.9 step 3).
pub const MAX_CAPS: usize = 32;

/// The longest path of a grant beside the app's own two, in characters (Dispatch wire 3.9
/// step 3).
pub const MAX_GRANT_PATH: usize = 255;

/// The longest client ID of an auth request, in bytes of UTF-8: Pubky's own bound (Dispatch
/// wire 3.9).
pub const MAX_CLIENT_ID_LEN: usize = 253;

/// Whether `client_id` has a client ID's length: not empty, and at most
/// [`MAX_CLIENT_ID_LEN`] (Dispatch wire 3.9).
pub(super) fn is_client_id(client_id: &str) -> bool {
    (1..=MAX_CLIENT_ID_LEN).contains(&client_id.len())
}

/// The members of an app request, which refuses any other (Dispatch wire 1.1, 3.9).
const APP_REQUEST_MEMBERS: [&str; 11] = [
    "v",
    "kind",
    "app_id",
    "signing_key",
    "bundle_key",
    "scopes",
    "client_id",
    "client_key",
    "caps",
    "secret_hash",
    "handover_key",
];

/// The path of an app's record on the Homeserver: `/pub/pubky-dispatch/v1/apps/<app_id>.json`
/// (Dispatch spec 3.4).
pub fn app_record_path(app_id: &[u8; 16]) -> String {
    format!(
        "/pub/pubky-dispatch/v1/apps/{}.json",
        zbase32_encode(app_id)
    )
}

/// The folder of an app's backups on the Homeserver:
/// `/priv/pubky-dispatch/v1/apps/<app_id>/` (Dispatch spec 3.4).
pub fn app_backup_path(app_id: &[u8; 16]) -> String {
    format!("/priv/pubky-dispatch/v1/apps/{}/", zbase32_encode(app_id))
}

/// The Pubky auth request an app request travels with (Dispatch wire 3.9). Its `Debug` output
/// never shows the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthRequest {
    /// The client ID (`cid`).
    pub client_id: String,
    /// The client key (`cpk`), which the Pubky grant is bound to.
    pub client_key: [u8; 32],
    /// The capabilities, exactly as the auth request carries them: the app's record, its backup
    /// folder if it keeps one, and any further path it asks for, as [`check_caps`] allows.
    pub caps: String,
    /// The auth request's 32-byte secret.
    pub secret: [u8; 32],
}

impl std::fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRequest")
            .field("client_id", &self.client_id)
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

impl Drop for AuthRequest {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl AuthRequest {
    /// `hash(secret)`, which the app request names (Dispatch wire 3.9).
    pub fn secret_hash(&self) -> [u8; 32] {
        hash(&self.secret)
    }
}

/// The members of an app request (Dispatch wire 3.9), as the app writes them. It names no
/// identity: the user picks it in the signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRequestBody {
    /// The App ID, derived from `signing_key`.
    #[serde(with = "fmt::app_id")]
    pub app_id: [u8; 16],
    /// The app's signing key, which signs the request.
    #[serde(with = "serde_b64")]
    pub signing_key: [u8; 32],
    /// The app's bundle key.
    #[serde(with = "serde_b64")]
    pub bundle_key: [u8; 32],
    /// The scopes the app asks for.
    pub scopes: Vec<String>,
    /// The auth request's client ID.
    pub client_id: String,
    /// The auth request's client key.
    #[serde(with = "serde_b64")]
    pub client_key: [u8; 32],
    /// The auth request's capabilities.
    pub caps: String,
    /// `hash(secret)` of the auth request's secret.
    #[serde(with = "serde_b64")]
    pub secret_hash: [u8; 32],
    /// The public key of the app's [`HandoverKey`](crate::keys::HandoverKey), when it asks to
    /// take the identity over as its new signer: the hand-over is sealed to it (Dispatch wire
    /// 3.12).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "fmt::opt_key"
    )]
    pub handover_key: Option<[u8; 32]>,
}

impl AppRequestBody {
    /// The request of the app with `keys` for `scopes`, bound to `auth`, asking for no
    /// hand-over.
    pub fn new(keys: &AppKeys, scopes: Vec<String>, auth: &AuthRequest) -> Self {
        Self {
            app_id: keys.app_id_bytes(),
            signing_key: keys.signing_public(),
            bundle_key: keys.bundle_public(),
            scopes,
            client_id: auth.client_id.clone(),
            client_key: auth.client_key,
            caps: auth.caps.clone(),
            secret_hash: auth.secret_hash(),
            handover_key: None,
        }
    }

    /// Check what step 1 of Dispatch wire 3.9 checks of the members: `app_id` derived from
    /// `signing_key`, a bundle key not of low order, the length of `client_id`, a hand-over key,
    /// if any, that isn't of low order nor the bundle key, and the scope rule.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] naming the first rule that fails.
    pub fn check(&self) -> Result<()> {
        if app_id_bytes(&self.signing_key) != self.app_id {
            return invalid("Dispatch wire 3.9: app_id isn't derived from signing_key");
        }
        if x25519_low_order(&self.bundle_key) {
            return invalid("Dispatch wire 3.9: bundle_key is an X25519 key of low order");
        }
        if !is_client_id(&self.client_id) {
            return invalid("Dispatch wire 3.9: client_id isn't 1 to 253 bytes long");
        }
        if let Some(handover_key) = &self.handover_key {
            if x25519_low_order(handover_key) {
                return invalid("Dispatch wire 3.9: handover_key is an X25519 key of low order");
            }
            if *handover_key == self.bundle_key {
                return invalid("Dispatch wire 3.9: handover_key is the bundle_key");
            }
        }
        scopes::check_scopes(&self.scopes)
    }

    /// The body's exact JSON bytes, as the app writes them.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] if it can't be written.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        encode(APP_REQUEST_KIND, self)
    }
}

/// A verified app request (Dispatch wire 3.9, step 1 but the protocol's known scopes): signed
/// with the signing key it names, so the app holds that key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRequest {
    body: AppRequestBody,
    signed: SignedDoc,
    hash: [u8; 32],
}

impl AppRequest {
    /// Sign a request with the app's signing key. Its capabilities pass [`check_caps`], as the
    /// signer checks them, so an app learns here that a path it asks for would be refused.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] if the body names other keys than `keys` or breaks a rule of
    /// Dispatch wire 3.9.
    pub fn sign(keys: &AppKeys, body: AppRequestBody) -> Result<Self> {
        if body.signing_key != keys.signing_public() {
            return invalid("Dispatch wire 3.9: signing_key isn't the app's");
        }
        body.check()?;
        check_caps(&body.caps, &body.app_id)?;
        let signed = keys.sign_doc(labels::sig::APP_REQUEST, &[], body.to_json()?);
        let hash = signed.doc_hash()?;
        Ok(Self { body, signed, hash })
    }

    /// Verify a request with the signing key it names, then the body strictly, its unknown
    /// members refused (Dispatch wire 3.9 step 1). Whether its scopes are ones the signer knows
    /// is [`check_app_request`]'s.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Signature`] if the named key didn't sign it, and
    /// [`crate::Error::Invalid`] for any other rule of step 1.
    pub fn verify(signed: &SignedDoc) -> Result<Self> {
        let peeked: Value = parse_json(&signed.body_bytes()?)?;
        let Some(key) = peeked.get("signing_key").and_then(Value::as_str) else {
            return invalid("Dispatch wire 3.9: the request names no signing_key");
        };
        let signing_key = unb64_array::<32>(key)?;
        let value: Value =
            parse_json(&signed.verify(&signing_key, labels::sig::APP_REQUEST, &[])?)?;
        reject_unknown_members(&value, &APP_REQUEST_MEMBERS, "an app request")?;
        check_tag(&value, APP_REQUEST_KIND, "Dispatch wire 3.9")?;
        let body: AppRequestBody = decode(value)?;
        body.check()?;
        Ok(Self {
            body,
            signed: signed.clone(),
            hash: signed.doc_hash()?,
        })
    }

    /// The members as read.
    pub fn body(&self) -> &AppRequestBody {
        &self.body
    }

    /// The signed document, in its exact bytes.
    pub fn signed(&self) -> &SignedDoc {
        &self.signed
    }

    /// The request's document hash, which the approval names (Dispatch wire 3.10).
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// Whether the request binds `auth` (Dispatch wire 3.9 step 2): its client ID, client key
    /// and capabilities, and the hash of its secret.
    pub fn binds(&self, auth: &AuthRequest) -> bool {
        self.body.client_id == auth.client_id
            && self.body.client_key == auth.client_key
            && self.body.caps == auth.caps
            && self.body.secret_hash == auth.secret_hash()
    }

    /// Whether `cert` certifies exactly the keys the request names: a listed App ID is never
    /// given other keys, nor the identity handed over to an app with others (Dispatch wire 3.9
    /// step 5, 3.12).
    pub fn has_keys_of(&self, cert: &AppCert) -> bool {
        cert.signing_key() == self.body.signing_key && cert.bundle_key() == self.body.bundle_key
    }
}

/// What an app may do at a path of its grant (Dispatch spec 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathAccess {
    /// Read only: `path:r`.
    #[serde(rename = "r")]
    Read,
    /// Read and write: `path:rw`.
    #[serde(rename = "rw")]
    ReadWrite,
}

/// Whether `path`, a capability's path, covers `target`: it is that path, or a folder it lies
/// in, as the Homeserver reads a capability (Dispatch wire 3.9 step 3).
pub fn path_covers(path: &str, target: &str) -> bool {
    path == target || (path.ends_with('/') && target.starts_with(path))
}

/// The rules of Dispatch wire 3.9 step 3 on one path of a grant beside the app's record and
/// backup folder, whether a protocol adds it or the app asks for it itself.
///
/// # Errors
///
/// The rule the path breaks, in words that never repeat the path.
pub fn check_grant_path(path: &str) -> std::result::Result<(), &'static str> {
    if !path.starts_with("/pub/") && !path.starts_with("/priv/") {
        return Err("a path outside /pub/ and /priv/");
    }
    if path.len() > MAX_GRANT_PATH {
        return Err("a path longer than 255 characters");
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b',' | b':' | b'\\'))
    {
        return Err("a path with a character it can't hold");
    }
    if path.contains("//") || path.split('/').any(|part| matches!(part, "." | "..")) {
        return Err("a path with an empty, '.' or '..' segment");
    }
    // The Dispatch's folder itself, whatever lies in it, and every folder it lies in: so no
    // grant covers identity.json, the signer's backup or another app's files.
    if DISPATCH_FOLDERS.iter().any(|folder| {
        path_covers(path, folder)
            || path
                .strip_prefix(folder)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return Err("a path that lies in or covers the Dispatch's own folders");
    }
    Ok(())
}

/// Step 3 of Dispatch wire 3.9, which the app and the signer both apply: `caps` names the
/// app's record, read and write; its backup folder, optionally, the same way; and further
/// paths, each read and write or read only, that pass [`check_grant_path`]. No path is named
/// twice and none covers another, so a path the user declines is off the grant.
///
/// Gives the further paths with their access, in the order `caps` names them. Which of them a
/// protocol adds, and that protocol's rule on them, is the signer's to know.
///
/// # Errors
///
/// [`crate::Error::Invalid`] naming the rule that fails. The message never repeats a path.
pub fn check_caps<'a>(caps: &'a str, app_id: &[u8; 16]) -> Result<Vec<(&'a str, PathAccess)>> {
    let refuse = |rule: &str| Error::Invalid(format!("Dispatch wire 3.9 step 3: {rule}"));
    let (record, backup) = (app_record_path(app_id), app_backup_path(app_id));
    let mut seen: Vec<&str> = Vec::new();
    let mut further = Vec::new();
    for cap in caps.split(',') {
        let (path, access) = match cap.rsplit_once(':') {
            Some((path, "rw")) => (path, PathAccess::ReadWrite),
            Some((path, "r")) => (path, PathAccess::Read),
            _ => return Err(refuse("a capability that isn't path:rw or path:r")),
        };
        if seen.len() == MAX_CAPS {
            return Err(refuse("more than 32 capabilities"));
        }
        if seen
            .iter()
            .any(|other| path_covers(other, path) || path_covers(path, other))
        {
            return Err(refuse("a path named twice, or one that covers another"));
        }
        if path != record && path != backup {
            check_grant_path(path).map_err(refuse)?;
            further.push((path, access));
        } else if access != PathAccess::ReadWrite {
            return Err(refuse("the app's record or backup folder not as path:rw"));
        }
        seen.push(path);
    }
    if !seen.contains(&record.as_str()) {
        return Err(refuse("caps doesn't name the app's record"));
    }
    Ok(further)
}

/// What the signer holds to check an app request, for steps 1 and 3 to 6 of Dispatch wire 3.9.
pub struct SignerView<'a> {
    /// The App IDs it revoked or saw depart, kept for good.
    pub revoked: &'a [[u8; 16]],
    /// The newest `identity.json`.
    pub identity: &'a IdentityDoc,
    /// The certificates of the apps it lists.
    pub listed: &'a [AppCert],
    /// The app limit the Dispatch announced.
    pub app_limit: u64,
    /// Whether the signer knows a scope, by its protocol's names.
    pub knows_scope: &'a dyn Fn(&str) -> bool,
}

/// What approving a request does (Dispatch wire 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approve {
    /// A new App ID: a new certificate.
    New,
    /// The listed App ID with its listed keys: approving renews its certificate (Dispatch wire
    /// 3.8).
    Renew,
}

/// The step of the signer's checks of an app request that refused it (Dispatch wire 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppRequestStep {
    /// Step 1: the request doesn't verify, or names a scope the signer doesn't know.
    Request,
    /// Step 2: the request doesn't bind the auth request it travels with.
    AuthBinding,
    /// Step 3: the capabilities leave out the app's record, or name a path an app can't have.
    Capabilities,
    /// Step 4: the App ID was revoked, departed or removed.
    RemovedApp,
    /// Step 5: the App ID is listed, and the request doesn't carry its listed keys.
    ListedKeys,
    /// Step 6: a new App ID, and the app limit is reached.
    AppLimit,
}

impl AppRequestStep {
    /// The step's number in Dispatch wire 3.9.
    pub fn number(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::AuthBinding => 2,
            Self::Capabilities => 3,
            Self::RemovedApp => 4,
            Self::ListedKeys => 5,
            Self::AppLimit => 6,
        }
    }
}

/// An app request refused by one of the signer's checks: the step, and the failed rule
/// (Dispatch wire 3.9).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct AppRequestRefused {
    /// The step that refused the request.
    pub step: AppRequestStep,
    /// The rule that failed, naming its step as `Dispatch wire 3.9 step N`.
    pub error: Error,
}

impl From<AppRequestRefused> for Error {
    fn from(refused: AppRequestRefused) -> Self {
        refused.error
    }
}

/// The further paths of a grant with their access, as [`check_caps`] gives them, owned.
type FurtherPaths = Vec<(String, PathAccess)>;

/// The signer's checks of an app request, in order, refusing at the first failure (Dispatch
/// wire 3.9 steps 1 to 6). Gives the request, what approving it does, and the further paths
/// its capabilities name, as [`check_caps`] gives them.
///
/// # Errors
///
/// The step that refused the request, with [`crate::Error::Signature`] or
/// [`crate::Error::Invalid`] naming the rule.
pub fn check_app_request(
    signed: &SignedDoc,
    auth: &AuthRequest,
    view: &SignerView<'_>,
) -> std::result::Result<(AppRequest, Approve, FurtherPaths), AppRequestRefused> {
    use AppRequestStep as Step;
    let refuse = |step: Step, why: &str| AppRequestRefused {
        step,
        error: Error::Invalid(format!("Dispatch wire 3.9 step {}: {why}", step.number())),
    };
    let request = AppRequest::verify(signed).map_err(|error| AppRequestRefused {
        step: Step::Request,
        error: match error {
            Error::Invalid(why) => Error::Invalid(format!("Dispatch wire 3.9 step 1: {why}")),
            Error::Signature(why) => Error::Signature(format!("Dispatch wire 3.9 step 1: {why}")),
            other => other,
        },
    })?;
    let body = request.body();
    if body.scopes.iter().any(|s| !(view.knows_scope)(s)) {
        return Err(refuse(Step::Request, "a scope the signer doesn't know"));
    }
    if !request.binds(auth) {
        return Err(refuse(
            Step::AuthBinding,
            "the request doesn't bind the auth request",
        ));
    }
    let paths = check_caps(&body.caps, &body.app_id).map_err(|error| AppRequestRefused {
        step: Step::Capabilities,
        error,
    })?;
    if view.revoked.contains(&body.app_id) || view.identity.lists_removed(&body.app_id) {
        return Err(refuse(
            Step::RemovedApp,
            "an App ID revoked, departed or removed",
        ));
    }
    let approve = match view.identity.listed_cert(&body.app_id) {
        Some(listed) => {
            let Some(cert) = view.listed.iter().find(|c| c.hash() == listed) else {
                return Err(refuse(
                    Step::ListedKeys,
                    "no certificate for the listed App ID",
                ));
            };
            if !request.has_keys_of(cert) {
                return Err(refuse(
                    Step::ListedKeys,
                    "a listed App ID is never given other keys",
                ));
            }
            Approve::Renew
        }
        None => {
            let apps = u64::try_from(view.identity.body().apps.len()).unwrap_or(u64::MAX);
            if apps >= view.app_limit {
                return Err(refuse(Step::AppLimit, "the app limit is reached"));
            }
            Approve::New
        }
    };
    let paths = paths
        .into_iter()
        .map(|(path, access)| (path.to_owned(), access))
        .collect();
    Ok((request, approve, paths))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::fixtures::{
        app, cert, handover_key, handover_request, identity, other_app,
    };
    use crate::records::{IdentityBody, IdentityPolicy, Inbox, ListedApp, RemovedApp};

    fn auth() -> AuthRequest {
        AuthRequest {
            client_id: "app.example".into(),
            client_key: [5; 32],
            caps: format!("{}:rw", app_record_path(&app().app_id_bytes())),
            secret: [6; 32],
        }
    }

    fn request() -> AppRequest {
        AppRequest::sign(
            &app(),
            AppRequestBody::new(&app(), vec!["scope-a".into()], &auth()),
        )
        .unwrap()
    }

    fn doc(listed: bool) -> IdentityDoc {
        let mut b = IdentityBody::first(
            identity().public(),
            [1; 16],
            Inbox::new("https://inbox.example", [2; 32]),
            IdentityPolicy::default(),
        );
        if listed {
            b.apps.push(ListedApp {
                app_id: app().app_id_bytes(),
                cert: cert(&["scope-a"]).hash(),
            });
        }
        IdentityDoc::sign(&identity(), b).unwrap()
    }

    fn knows(scope: &str) -> bool {
        scope.starts_with("scope-")
    }

    fn check(
        signed: &SignedDoc,
        auth: &AuthRequest,
        identity: &IdentityDoc,
        revoked: &[[u8; 16]],
        limit: u64,
    ) -> std::result::Result<Approve, AppRequestRefused> {
        let listed = [cert(&["scope-a"])];
        let view = SignerView {
            revoked,
            identity,
            listed: &listed,
            app_limit: limit,
            knows_scope: &knows,
        };
        check_app_request(signed, auth, &view).map(|(_, a, _)| a)
    }

    /// The step that refused, which the rule's text names with the same number.
    fn step(result: std::result::Result<Approve, AppRequestRefused>) -> String {
        let refused = result.unwrap_err();
        let error = refused.error.to_string();
        let named = format!("Dispatch wire 3.9 step {}", refused.step.number());
        assert!(error.contains(&named), "{error}");
        error
            .split("step ")
            .nth(1)
            .and_then(|s| s.get(..1))
            .unwrap_or("signature")
            .to_owned()
    }

    fn resign(f: impl Fn(&mut Value), keys: &AppKeys) -> SignedDoc {
        let mut v: Value =
            serde_json::from_slice(&request().signed().body_bytes().unwrap()).unwrap();
        f(&mut v);
        keys.sign_doc(
            labels::sig::APP_REQUEST,
            &[],
            serde_json::to_vec(&v).unwrap(),
        )
    }

    #[test]
    fn test_app_request_round_trip_and_approvals() {
        let r = request();
        assert_eq!(AppRequest::verify(r.signed()).unwrap(), r);
        assert!(r.binds(&auth()));
        assert_eq!(
            check(r.signed(), &auth(), &doc(false), &[], 32).unwrap(),
            Approve::New
        );
        assert_eq!(
            check(r.signed(), &auth(), &doc(true), &[], 32).unwrap(),
            Approve::Renew
        );
    }

    #[test]
    fn test_app_request_checks_give_the_further_paths() {
        let mut auth = auth();
        auth.caps = format!("{},/pub/sample/:rw,/priv/sample/one.json:r", auth.caps);
        let body = AppRequestBody::new(&app(), vec!["scope-a".into()], &auth);
        let request = AppRequest::sign(&app(), body).unwrap();
        let identity = doc(false);
        let view = SignerView {
            revoked: &[],
            identity: &identity,
            listed: &[],
            app_limit: 32,
            knows_scope: &knows,
        };
        let (_, _, paths) = check_app_request(request.signed(), &auth, &view).unwrap();
        assert_eq!(
            paths,
            [
                ("/pub/sample/".to_owned(), PathAccess::ReadWrite),
                ("/priv/sample/one.json".to_owned(), PathAccess::Read),
            ]
        );
    }

    #[test]
    fn test_app_request_step_one_refusals() {
        let unknown = resign(|v| v["future"] = serde_json::json!(1), &app());
        assert_eq!(step(check(&unknown, &auth(), &doc(false), &[], 32)), "1");
        let other_id = resign(
            |v| v["app_id"] = serde_json::json!(other_app().app_id()),
            &app(),
        );
        assert_eq!(step(check(&other_id, &auth(), &doc(false), &[], 32)), "1");
        let unknown_scope = resign(|v| v["scopes"] = serde_json::json!(["other"]), &app());
        assert_eq!(
            step(check(&unknown_scope, &auth(), &doc(false), &[], 32)),
            "1"
        );
        let beside = resign(
            |v| v["scopes"] = serde_json::json!(["scope-a", "scope-a:x"]),
            &app(),
        );
        assert!(check(&beside, &auth(), &doc(false), &[], 32).is_err());
        let low = resign(
            |v| v["bundle_key"] = serde_json::json!(crate::enc::b64(&[0; 32])),
            &app(),
        );
        assert_eq!(step(check(&low, &auth(), &doc(false), &[], 32)), "1");
        let by_other = resign(|_| {}, &other_app());
        assert!(matches!(
            AppRequest::verify(&by_other),
            Err(crate::Error::Signature(_))
        ));
    }

    #[test]
    fn test_app_request_client_id_is_1_to_253_bytes() {
        // Bytes of UTF-8, not characters (Dispatch wire 3.9 step 1).
        let named = |client_id: String| {
            let mut auth = auth();
            auth.client_id = client_id;
            let request = resign(|v| v["client_id"] = auth.client_id.clone().into(), &app());
            check(&request, &auth, &doc(false), &[], 32)
        };
        let two_bytes = "\u{e9}".repeat(MAX_CLIENT_ID_LEN / 2);
        for taken in ["a".to_owned(), "a".repeat(253), format!("{two_bytes}a")] {
            assert!(named(taken.clone()).is_ok(), "{taken}");
        }
        for refused in [String::new(), "a".repeat(254), format!("{two_bytes}\u{e9}")] {
            assert_eq!(step(named(refused.clone())), "1", "{refused}");
        }
    }

    #[test]
    fn test_app_request_names_a_handover_key_last_or_leaves_it_out() {
        let asking = handover_request(&app());
        assert_eq!(asking.body().handover_key, Some(handover_key().public()));
        assert_eq!(AppRequest::verify(asking.signed()).unwrap(), asking);
        let body = String::from_utf8(asking.signed().body_bytes().unwrap()).unwrap();
        let last = format!(
            r#","handover_key":"{}"}}"#,
            crate::enc::b64(&handover_key().public())
        );
        assert!(body.ends_with(&last), "{body}");
        // One that asks for none doesn't name the member, and `null` reads as none.
        let plain = request();
        assert_eq!(plain.body().handover_key, None);
        let body = String::from_utf8(plain.signed().body_bytes().unwrap()).unwrap();
        assert!(!body.contains("handover_key"));
        let null = resign(|v| v["handover_key"] = Value::Null, &app());
        assert_eq!(AppRequest::verify(&null).unwrap().body(), plain.body());
    }

    #[test]
    fn test_app_request_refuses_a_handover_key_nothing_can_be_sealed_to() {
        for (key, rule) in [
            (crate::enc::b64(&[0; 32]), "low order"),
            (crate::enc::b64(&app().bundle_public()), "is the bundle_key"),
            (crate::enc::b64(&[1; 31]), ""),
        ] {
            let signed = resign(|v| v["handover_key"] = key.clone().into(), &app());
            let refused = check(&signed, &auth(), &doc(false), &[], 32);
            let error = refused.clone().unwrap_err().to_string();
            assert!(error.contains(rule), "{error}");
            assert_eq!(step(refused), "1");
        }
    }

    #[test]
    fn test_app_request_steps_two_to_six() {
        let r = request();
        let mut other_secret = auth();
        other_secret.secret[0] ^= 1;
        assert_eq!(
            step(check(r.signed(), &other_secret, &doc(false), &[], 32)),
            "2"
        );
        let id = app().app_id_bytes();
        assert_eq!(
            step(check(r.signed(), &auth(), &doc(false), &[id], 32)),
            "4"
        );
        let mut removed = IdentityBody::first(
            identity().public(),
            [1; 16],
            Inbox::new("https://inbox.example", [2; 32]),
            IdentityPolicy::default(),
        );
        removed.removed.push(RemovedApp {
            app_id: id,
            distrust_from: 0,
        });
        let removed = IdentityDoc::sign(&identity(), removed).unwrap();
        assert_eq!(step(check(r.signed(), &auth(), &removed, &[], 32)), "4");
        let other_bundle = resign(
            |v| v["bundle_key"] = serde_json::json!(crate::enc::b64(&other_app().bundle_public())),
            &app(),
        );
        assert_eq!(
            step(check(&other_bundle, &auth(), &doc(true), &[], 32)),
            "5"
        );
        assert_eq!(step(check(r.signed(), &auth(), &doc(false), &[], 0)), "6");
    }

    /// Every `caps` that step 3 refuses for the app of these tests, each breaking one rule.
    fn refused_caps() -> Vec<String> {
        let id = app().app_id_bytes();
        let record = format!("{}:rw", app_record_path(&id));
        let backup = app_backup_path(&id);
        let other = other_app().app_id_bytes();
        let mut refused = vec![
            // No record, or one of the app's own two not read and write.
            String::new(),
            format!("{backup}:rw"),
            "/pub/sample/profile.json:rw".into(),
            format!("{}:rw", app_record_path(&other)),
            format!("{}:r", app_record_path(&id)),
            format!("{record},{backup}:r"),
            // Not a list of `path:rw` or `path:r`.
            format!("{record},"),
            format!("{record}, /pub/sample/a:rw"),
        ];
        for further in [
            "/pub/sample/a",
            "/pub/sample/a:",
            "/pub/sample/a:w",
            "/pub/sample/a:wr",
            "/pub/sample/a:rwe",
            "/pub/sample/a:RW",
            // A path named twice, or covered.
            "/pub/sample/a:rw,/pub/sample/a:rw",
            "/pub/sample/a:rw,/pub/sample/a:r",
            "/pub/sample/:r,/pub/sample/a:rw",
            "/pub/sample/a/b:rw,/pub/sample/a/:rw",
        ] {
            refused.push(format!("{record},{further}"));
        }
        let long = format!("/pub/{}", "a".repeat(MAX_GRANT_PATH - 4));
        for path in [
            // The Dispatch's own folders: what lies in them, the folders and what covers them.
            IDENTITY_PATH,
            SIGNER_BACKUP_PATH,
            &app_record_path(&other),
            &app_backup_path(&other),
            &format!("{backup}one.json"),
            backup.trim_end_matches('/'),
            "/pub/pubky-dispatch/v1/apps/",
            "/pub/pubky-dispatch/v2/a.json",
            "/priv/pubky-dispatch/v1/",
            "/pub/pubky-dispatch/",
            "/priv/pubky-dispatch/",
            "/pub/pubky-dispatch",
            "/priv/pubky-dispatch",
            "/pub/",
            "/priv/",
            "/",
            // Not a path the Homeserver keeps files at, or not written its one way.
            "",
            "/pub",
            "pub/sample/a",
            "/other/a",
            "/pub/sample//a",
            "/pub//pubky-dispatch/v1/identity.json",
            "/pub/./pubky-dispatch/v1/identity.json",
            "/pub/sample/../pubky-dispatch/v1/identity.json",
            "/pub/sample/..",
            "/pub/sample/a b",
            "/pub/sample/a:rw",
            "/pub/sample/a\\b",
            "/pub/sample/a\n",
            "/pub/sample/\u{e9}",
            "/pub/sample/\u{202e}a",
            &long,
        ] {
            for access in ["r", "rw"] {
                refused.push(format!("{record},{path}:{access}"));
            }
        }
        refused
    }

    #[test]
    fn test_app_request_caps_name_the_apps_own_paths_and_further_ones() {
        let id = app().app_id_bytes();
        let record = format!("{}:rw", app_record_path(&id));
        let backup = format!("{}:rw", app_backup_path(&id));
        assert_eq!(check_caps(&record, &id).unwrap(), []);
        assert_eq!(check_caps(&format!("{backup},{record}"), &id).unwrap(), []);
        // The further paths come back with their access, in the order named.
        let caps = format!(
            "/pub/sample/:rw,{record},/priv/sample/moved.json:r,{backup},/pub/sample.v1/a%2F:rw"
        );
        assert_eq!(
            check_caps(&caps, &id).unwrap(),
            [
                ("/pub/sample/", PathAccess::ReadWrite),
                ("/priv/sample/moved.json", PathAccess::Read),
                ("/pub/sample.v1/a%2F", PathAccess::ReadWrite),
            ]
        );
        // Names that only start alike cover nothing of each other, or of the Dispatch's.
        for paths in [
            "/pub/pubky-dispatch.v1/:rw,/pub/pubky-dispatch-notes:rw,/priv/pubky-dispatc:rw",
            "/pub/sample/a:rw,/pub/sample/ab:rw,/pub/sample/a/:rw,/priv/sample/a:r",
        ] {
            check_caps(&format!("{record},{paths}"), &id).unwrap();
        }
        // Both bounds, at their last allowed value.
        let longest = format!("/pub/{}", "a".repeat(MAX_GRANT_PATH - 5));
        check_caps(&format!("{record},{longest}:rw"), &id).unwrap();
        let most: Vec<String> = (1..MAX_CAPS).map(|i| format!("/pub/a/{i}:r")).collect();
        let most = format!("{record},{}", most.join(","));
        assert_eq!(check_caps(&most, &id).unwrap().len(), MAX_CAPS - 1);
        assert!(check_caps(&format!("{most},/pub/b:r"), &id).is_err());
    }

    #[test]
    fn test_app_request_caps_refusals_on_both_sides() {
        for caps in refused_caps() {
            let mut auth = auth();
            auth.caps = caps.clone();
            // The app can't sign such a request.
            let body = AppRequestBody::new(&app(), vec!["scope-a".into()], &auth);
            let error = AppRequest::sign(&app(), body.clone()).unwrap_err();
            assert!(error.to_string().contains("step 3"), "{caps}: {error}");
            // The signer refuses one from an app that signed it all the same.
            let label = labels::sig::APP_REQUEST;
            let signed = app().sign_doc(label, &[], body.to_json().unwrap());
            assert!(AppRequest::verify(&signed).unwrap().binds(&auth));
            for listed in [false, true] {
                let refused = check(&signed, &auth, &doc(listed), &[], 32);
                assert_eq!(step(refused), "3", "{caps}");
            }
        }
    }

    #[test]
    fn test_auth_request_debug_hides_the_secret() {
        assert!(!format!("{:?}", auth()).contains("secret"));
    }
}
