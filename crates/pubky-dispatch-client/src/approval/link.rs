//! The shared-secret sign-in link carrying a signed app request (Dispatch wire 3.9, 3.10.1).

use std::borrow::Cow;
use std::collections::HashMap;

use pubky_dispatch_core::enc;
use pubky_dispatch_core::json::parse_json;
use pubky_dispatch_core::net::{UrlUse, check_url};
use pubky_dispatch_core::records::{
    APPROVAL_CLAIM_TYPE, AppRequest, AppRequestBody, AuthRequest, CLAIM_PARAMETER, is_origin,
};
use pubky_dispatch_core::scopes::{MAX_SCOPE_PART, MAX_SCOPES};
use pubky_dispatch_core::sig::SignedDoc;
use url::Url;

use super::{Error, Inbox};

const REQUEST: &str = "x-pubky-dispatch-request";
const HANDOVER_KEY: &str = "x-pubky-dispatch-handover-key";
const ORIGIN: &str = "x-pubky-dispatch-origin";

/// The longest request value: two keys, a signature and the most scopes of the longest form,
/// `name:<sub>`, each scope after a `.` (Dispatch wire 3.10.1).
const MAX_REQUEST: usize =
    43 + 1 + 43 + 1 + 86 + MAX_SCOPES * (1 + MAX_SCOPE_PART + 1 + MAX_SCOPE_PART);

/// A verified app request bound to the client, capabilities and secret of a Pubky sign-in.
///
/// The host must still validate the grant with its Pubky SDK, check the selected identity
/// and apply its protocols' scope and grant path rules before approval (Dispatch wire 3.9).
pub struct ApprovalLink {
    request: AppRequest,
    auth: AuthRequest,
    origin: Option<String>,
    expected_signer: Option<[u8; 32]>,
    inbox: Inbox,
}

type Query<'a> = HashMap<Cow<'a, str>, Cow<'a, str>>;

fn parameters(url: &Url) -> Result<Query<'_>, Error> {
    if !matches!(url.scheme(), "pubkyauth" | "pubkyring")
        || url.host_str() != Some("signin_grant")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
        || url.fragment().is_some()
    {
        return Err(Error::InvalidLink);
    }
    let mut query = HashMap::new();
    for (name, value) in url.query_pairs() {
        // Compare decoded names, including extensions. The other approval format
        // uses an ephemeral public key instead of this flow's shared secret.
        if matches!(name.as_ref(), "epk" | "af") || query.insert(name, value).is_some() {
            return Err(Error::InvalidLink);
        }
    }
    Ok(query)
}

/// The members of a request that the grant doesn't carry, but for `handover_key`, as the link
/// writes them: `<signing_key>.<bundle_key>.<signature>`, then `.<scope>` for each scope in
/// order (Dispatch wire 3.10.1).
fn write_request(request: &AppRequest) -> String {
    let body = request.body();
    let mut text = [
        enc::b64(&body.signing_key),
        enc::b64(&body.bundle_key),
        request.signed().sig.clone(),
    ]
    .join(".");
    for scope in &body.scopes {
        text.push('.');
        text.push_str(scope);
    }
    text
}

/// The signed request that [`write_request`] shortened, its body bytes built again from the
/// link, with the link's `handover_key` if it carries one (Dispatch wire 3.10.1). The caller
/// verifies it.
fn read_request(
    text: &str,
    handover_key: Option<&str>,
    auth: &AuthRequest,
) -> Result<SignedDoc, Error> {
    // Bound the input before building anything from it. A dot precedes the bundle key, the
    // signature and each scope.
    if text.len() > MAX_REQUEST || text.matches('.').count() > 2 + MAX_SCOPES {
        return Err(Error::InvalidRequest);
    }
    let mut parts = text.split('.');
    let mut next = || parts.next().ok_or(Error::InvalidRequest);
    let signing_key = enc::unb64_array(next()?).map_err(|_| Error::InvalidRequest)?;
    let bundle_key = enc::unb64_array(next()?).map_err(|_| Error::InvalidRequest)?;
    let signature = enc::unb64_array(next()?).map_err(|_| Error::InvalidRequest)?;
    let handover_key = handover_key
        .map(enc::unb64_array)
        .transpose()
        .map_err(|_| Error::InvalidRequest)?;
    let body = AppRequestBody {
        app_id: enc::app_id_bytes(&signing_key),
        signing_key,
        bundle_key,
        scopes: parts.map(str::to_owned).collect(),
        client_id: auth.client_id.clone(),
        client_key: auth.client_key,
        caps: auth.caps.clone(),
        secret_hash: auth.secret_hash(),
        handover_key,
    };
    let bytes = body.to_json().map_err(|_| Error::InvalidRequest)?;
    Ok(SignedDoc::from_parts(&bytes, &signature))
}

impl ApprovalLink {
    /// Append the claim, the app request and an optional Dispatch origin to a shared-secret
    /// sign-in grant. `signed_request` is the signed app request's JSON. The link carries only
    /// what the grant lacks: the app's keys, its scopes, the signature and, for a request
    /// that asks for a hand-over, its `handover_key`. Keep the resulting link in protected
    /// storage.
    ///
    /// # Errors
    ///
    /// Refuses a grant that already carries Dispatch parameters or fails the checks of
    /// [`Self::parse`], and a request whose body isn't written as Dispatch wire 3.10.1 fixes
    /// it, since the reader couldn't build the signed bytes again. [`AppRequest::sign`]
    /// writes that form.
    pub fn attach(
        grant: &str,
        signed_request: &[u8],
        origin: Option<&str>,
    ) -> Result<String, Error> {
        Self::attach_with_ports(grant, signed_request, origin, &[])
    }

    /// Like [`Self::attach`], also accepting Dispatch ports allowed by the
    /// local operator (Dispatch wire 7.1). The default is 443 only.
    ///
    /// # Errors
    ///
    /// The same as [`Self::attach`], using the supplied port policy.
    pub fn attach_with_ports(
        grant: &str,
        signed_request: &[u8],
        origin: Option<&str>,
        extra_ports: &[u16],
    ) -> Result<String, Error> {
        let mut url = Url::parse(grant).map_err(|_| Error::InvalidLink)?;
        let query = parameters(&url)?;
        if [CLAIM_PARAMETER, REQUEST, HANDOVER_KEY, ORIGIN]
            .iter()
            .any(|key| query.contains_key(*key))
        {
            return Err(Error::InvalidLink);
        }
        let link = Self::checked(&query, origin, extra_ports, |_| {
            // A signed document is a JSON object (Dispatch wire 2.2). A struct
            // deserializer alone would also accept a positional array.
            if !signed_request.trim_ascii_start().starts_with(b"{") {
                return Err(Error::InvalidRequest);
            }
            parse_json(signed_request).map_err(|_| Error::InvalidRequest)
        })?;
        let request = write_request(&link.request);
        let handover_key = link.request.body().handover_key.map(|key| enc::b64(&key));
        if read_request(&request, handover_key.as_deref(), &link.auth)? != *link.request.signed() {
            return Err(Error::InvalidRequest);
        }
        url.query_pairs_mut()
            .append_pair(CLAIM_PARAMETER, APPROVAL_CLAIM_TYPE)
            .append_pair(REQUEST, &request);
        if let Some(handover_key) = handover_key {
            url.query_pairs_mut()
                .append_pair(HANDOVER_KEY, &handover_key);
        }
        if let Some(origin) = origin {
            url.query_pairs_mut().append_pair(ORIGIN, origin);
        }
        Ok(url.into())
    }

    /// Read the Dispatch parameters, build the signed request again from the link and verify
    /// it against the grant.
    ///
    /// # Errors
    ///
    /// Refuses missing, malformed or repeated parameters, an invalid origin or inbox,
    /// or a request that fails verification or names another sign-in.
    pub fn parse(link: &str) -> Result<Self, Error> {
        Self::parse_with_ports(link, &[])
    }

    /// Like [`Self::parse`], also accepting Dispatch ports allowed by the
    /// local operator (Dispatch wire 7.1). Never take this list from the link.
    ///
    /// # Errors
    ///
    /// The same as [`Self::parse`], using the supplied port policy.
    pub fn parse_with_ports(link: &str, extra_ports: &[u16]) -> Result<Self, Error> {
        let url = Url::parse(link).map_err(|_| Error::InvalidLink)?;
        let query = parameters(&url)?;
        if query.get(CLAIM_PARAMETER).map(Cow::as_ref) != Some(APPROVAL_CLAIM_TYPE) {
            return Err(Error::InvalidLink);
        }
        let request = query.get(REQUEST).ok_or(Error::InvalidLink)?;
        Self::checked(
            &query,
            query.get(ORIGIN).map(Cow::as_ref),
            extra_ports,
            |auth| read_request(request, query.get(HANDOVER_KEY).map(Cow::as_ref), auth),
        )
    }

    fn checked(
        query: &Query<'_>,
        origin: Option<&str>,
        extra_ports: &[u16],
        signed: impl FnOnce(&AuthRequest) -> Result<SignedDoc, Error>,
    ) -> Result<Self, Error> {
        let required = |name: &str| {
            query
                .get(name)
                .map(Cow::as_ref)
                .filter(|s| !s.is_empty())
                .ok_or(Error::InvalidLink)
        };
        let auth = AuthRequest {
            client_id: required("cid")?.to_owned(),
            client_key: enc::pubky_key(required("cpk")?).map_err(|_| Error::InvalidLink)?,
            caps: required("caps")?.to_owned(),
            secret: enc::unb64_array(required("secret")?).map_err(|_| Error::InvalidLink)?,
        };
        let expected_signer = query
            .get("spk")
            .map(|key| enc::pubky_key(key))
            .transpose()
            .map_err(|_| Error::InvalidLink)?;
        let relay = Url::parse(required("relay")?).map_err(|_| Error::InvalidInbox)?;
        let inbox = Inbox::new(relay, auth.secret)?;
        if let Some(origin) = origin {
            let policy = UrlUse::DispatchOrigin {
                extra_ports: extra_ports.to_vec(),
            };
            if !is_origin(origin) || check_url(origin, &policy).is_err() {
                return Err(Error::InvalidOrigin);
            }
        }

        let request = AppRequest::verify(&signed(&auth)?).map_err(|_| Error::InvalidRequest)?;
        if !request.binds(&auth) {
            return Err(Error::InvalidRequest);
        }
        Ok(Self {
            request,
            auth,
            origin: origin.map(str::to_owned),
            expected_signer,
            inbox,
        })
    }

    /// The verified app request. [`AppRequest::signed`] is the full document the app signed
    /// and [`AppRequest::hash`] its document hash, both the same as before the link.
    pub fn request(&self) -> &AppRequest {
        &self.request
    }

    /// The sign-in parameters bound by the request. They include the secret, whose
    /// hash the app signed. Keep them private.
    pub fn auth(&self) -> &AuthRequest {
        &self.auth
    }

    /// The proposed Dispatch origin, if supplied.
    pub fn origin(&self) -> Option<&str> {
        self.origin.as_deref()
    }

    /// The identity required by `spk`, if the app named one.
    pub fn expected_signer(&self) -> Option<&[u8; 32]> {
        self.expected_signer.as_ref()
    }

    /// The inbox for the approval of this request.
    pub fn inbox(&self) -> &Inbox {
        &self.inbox
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::keys::{AppKeys, HandoverKey, IdentityKey};
    use pubky_dispatch_core::records::{AppRequestBody, app_record_path};

    fn grant() -> (String, AuthRequest, Vec<u8>) {
        let keys = AppKeys::generate().unwrap();
        grant_for(&keys, "tasks.example", vec!["tasks".into()])
    }

    fn grant_for(
        keys: &AppKeys,
        client_id: &str,
        scopes: Vec<String>,
    ) -> (String, AuthRequest, Vec<u8>) {
        grant_asking(keys, client_id, scopes, "")
    }

    /// The grant of [`grant_for`], whose capabilities end with `further`.
    fn grant_asking(
        keys: &AppKeys,
        client_id: &str,
        scopes: Vec<String>,
        further: &str,
    ) -> (String, AuthRequest, Vec<u8>) {
        let auth = AuthRequest {
            client_id: client_id.into(),
            client_key: IdentityKey::generate().unwrap().public(),
            caps: format!("{}:rw{further}", app_record_path(&keys.app_id_bytes())),
            secret: enc::random_bytes().unwrap(),
        };
        let body = AppRequestBody::new(keys, scopes, &auth);
        let request = AppRequest::sign(keys, body).unwrap();
        let mut url = Url::parse("pubkyauth://signin_grant").unwrap();
        url.query_pairs_mut()
            .append_pair("caps", &auth.caps)
            .append_pair("relay", "https://relay.example/inbox/")
            .append_pair("cid", &auth.client_id)
            .append_pair("cpk", &enc::pubky_id(&auth.client_key))
            .append_pair("secret", &enc::b64(&auth.secret))
            .append_pair("x-success", "tasks://done?id=42");
        // The spacing around the signed document isn't part of its signed bytes.
        (
            url.into(),
            auth,
            serde_json::to_vec_pretty(request.signed()).unwrap(),
        )
    }

    /// The request value of `link`, decoded.
    fn request_value(link: &str) -> String {
        let url = Url::parse(link).unwrap();
        let (_, value) = url.query_pairs().find(|(key, _)| key == REQUEST).unwrap();
        value.into_owned()
    }

    /// `link` with another request value.
    fn with_request(link: &str, value: &str) -> String {
        let mut url = Url::parse(link).unwrap();
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        url.query_pairs_mut()
            .clear()
            .extend_pairs(pairs.iter().map(|(key, old)| {
                let new = if key == REQUEST { value } else { old };
                (key, new)
            }));
        url.into()
    }

    fn refused(link: &str) -> bool {
        matches!(ApprovalLink::parse(link), Err(Error::InvalidRequest))
    }

    #[test]
    fn test_approval_link_preserves_grant_and_signed_document() {
        let (grant, auth, signed) = grant();
        let origin = "https://dispatch.example";
        let signer = IdentityKey::generate().unwrap();
        let ring = grant.replace("pubkyauth:", "pubkyring:");
        let ring = format!("{ring}&spk={}", signer.id());
        let expected = signer.public();
        for (original, origin, identity) in
            [(grant, None, None), (ring, Some(origin), Some(&expected))]
        {
            let link = ApprovalLink::attach(&original, &signed, origin).unwrap();
            assert!(link.starts_with(&format!("{original}&")));
            let parsed = ApprovalLink::parse(&link).unwrap();
            let document: SignedDoc = parse_json(&signed).unwrap();
            assert_eq!(parsed.request().signed(), &document);
            assert_eq!(parsed.request().hash(), document.doc_hash().unwrap());
            assert!(parsed.auth() == &auth);
            assert!(parsed.request().binds(&auth));
            assert_eq!(parsed.origin(), origin);
            assert_eq!(parsed.expected_signer(), identity);
            assert!(ApprovalLink::attach(&link, &signed, None).is_err());
        }
    }

    #[test]
    fn test_approval_link_requires_a_signin_route() {
        let (grant, _, signed) = grant();
        for scheme in ["pubkyauth", "pubkyring"] {
            let grant = grant.replacen("pubkyauth", scheme, 1);
            let slash = grant.replacen("signin_grant", "signin_grant/", 1);
            let link = ApprovalLink::attach(&slash, &signed, None).unwrap();
            ApprovalLink::parse(&link).unwrap();
            for route in [
                "user@signin_grant",
                "user:pass@signin_grant",
                "signin_grant:443",
                "signin_grant/extra",
            ] {
                let invalid = |s: &str| s.replacen("signin_grant", route, 1);
                assert!(matches!(
                    ApprovalLink::attach(&invalid(&grant), &signed, None),
                    Err(Error::InvalidLink)
                ));
                assert!(matches!(
                    ApprovalLink::parse(&invalid(&link)),
                    Err(Error::InvalidLink)
                ));
            }
            assert!(matches!(
                ApprovalLink::attach(&format!("{grant}#"), &signed, None),
                Err(Error::InvalidLink)
            ));
            assert!(matches!(
                ApprovalLink::parse(&format!("{link}#fragment")),
                Err(Error::InvalidLink)
            ));
        }
    }

    #[test]
    fn test_approval_link_applies_local_dispatch_ports_on_both_sides() {
        let (grant, _, signed) = grant();
        let origin = Some("https://dispatch.example:8443");
        assert!(matches!(
            ApprovalLink::attach(&grant, &signed, origin),
            Err(Error::InvalidOrigin)
        ));
        let link = ApprovalLink::attach_with_ports(&grant, &signed, origin, &[8443]).unwrap();
        assert!(matches!(
            ApprovalLink::parse(&link),
            Err(Error::InvalidOrigin)
        ));
        assert!(matches!(
            ApprovalLink::parse_with_ports(&link, &[9443]),
            Err(Error::InvalidOrigin)
        ));
        assert_eq!(
            ApprovalLink::parse_with_ports(&link, &[8443])
                .unwrap()
                .origin(),
            origin
        );
    }

    #[test]
    fn test_approval_link_checks_each_signed_binding() {
        let (grant, auth, signed) = grant();
        let link = ApprovalLink::attach(&grant, &signed, None).unwrap();
        let other = IdentityKey::generate().unwrap();
        for changed in [
            grant.replace("tasks.example", "other.example"),
            grant.replace(&enc::pubky_id(&auth.client_key), &other.id()),
            grant.replace("%3Arw", "%3Ar"),
            grant.replace("%3Arw", "%3Arw%2C%2Fpub%2Fother%2F%3Arw"),
            grant.replace(
                &enc::b64(&auth.secret),
                &enc::b64(&enc::random_bytes::<32>().unwrap()),
            ),
        ] {
            assert!(matches!(
                ApprovalLink::attach(&changed, &signed, None),
                Err(Error::InvalidRequest)
            ));
            assert!(matches!(
                ApprovalLink::parse(&link.replacen(&grant, &changed, 1)),
                Err(Error::InvalidRequest)
            ));
        }
        let mut doc: SignedDoc = parse_json(&signed).unwrap();
        let positional = serde_json::to_vec(&(&doc.body, &doc.sig)).unwrap();
        doc.sig = enc::b64(&[0; 64]);
        let invalid = serde_json::to_vec(&doc).unwrap();
        for bytes in [positional, invalid] {
            assert!(matches!(
                ApprovalLink::attach(&grant, &bytes, None),
                Err(Error::InvalidRequest)
            ));
        }
    }

    /// A file of `spec/`.
    fn spec_file(name: &str) -> String {
        let spec = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec");
        std::fs::read_to_string(format!("{spec}/{name}")).unwrap()
    }

    /// The sign-in grant of the auth request `auth` of `documents.json`.
    fn vector_grant(auth: &serde_json::Value) -> Url {
        let member = |name: &str| auth[name].as_str().unwrap();
        let client_key = enc::unb64_array(member("client_key")).unwrap();
        let mut url = Url::parse("pubkyauth://signin_grant").unwrap();
        url.query_pairs_mut()
            .append_pair("caps", member("caps"))
            .append_pair("relay", "https://relay.example/inbox/")
            .append_pair("cid", member("client_id"))
            .append_pair("cpk", &enc::pubky_id(&client_key))
            .append_pair("secret", member("secret"));
        url
    }

    /// The document of `documents.json` called `name`.
    fn vector_document<'a>(file: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
        let documents = file["documents"].as_array().unwrap();
        documents
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap()
    }

    #[test]
    fn test_approval_link_matches_the_wire_example() {
        let file: serde_json::Value =
            serde_json::from_str(&spec_file("vectors/documents.json")).unwrap();
        let entry = vector_document(&file, "wallet app request");
        let grant = vector_grant(&file["auth_request"]);
        let signed = serde_json::to_vec(&entry["signed"]).unwrap();
        let link = ApprovalLink::attach(grant.as_str(), &signed, None).unwrap();
        assert!(
            spec_file("wire-format.md")
                .contains(&format!("\n{REQUEST}={}\n", request_value(&link)))
        );
        let parsed = ApprovalLink::parse(&link).unwrap();
        assert_eq!(enc::b64(&parsed.request().hash()), entry["doc_hash"]);
        // The whole link, which a QR code shows: three scopes and one capability.
        assert_eq!(link.len(), 564);
    }

    #[test]
    fn test_approval_link_matches_the_hand_over_request_vectors() {
        let file: serde_json::Value =
            serde_json::from_str(&spec_file("vectors/documents.json")).unwrap();
        let case = &file["handover_request"];
        let grant = vector_grant(&case["auth_request"]);
        let link_with = |parameters: &serde_json::Value| {
            let mut url = grant.clone();
            url.query_pairs_mut()
                .append_pair(CLAIM_PARAMETER, APPROVAL_CLAIM_TYPE);
            for name in [REQUEST, HANDOVER_KEY] {
                if let Some(value) = parameters.get(name) {
                    url.query_pairs_mut()
                        .append_pair(name, value.as_str().unwrap());
                }
            }
            String::from(url)
        };
        let entry = vector_document(&file, "phone app request, asking for a hand-over");
        let signed = serde_json::to_vec(&entry["signed"]).unwrap();
        let link = ApprovalLink::attach(grant.as_str(), &signed, None).unwrap();
        assert_eq!(link, link_with(&case["link"]));
        let parsed = ApprovalLink::parse(&link).unwrap();
        assert_eq!(enc::b64(&parsed.request().hash()), entry["doc_hash"]);
        let handover_key = parsed.request().body().handover_key.unwrap();
        assert_eq!(enc::b64(&handover_key), case["handover_key"]);

        let rejections = case["link_rejections"].as_array().unwrap();
        assert!(!rejections.is_empty());
        for rejection in rejections {
            let name = &rejection["name"];
            assert!(refused(&link_with(&rejection["link"])), "{name}");
        }
    }

    #[test]
    fn test_approval_link_rebuilds_escaped_strings_and_scopes() {
        let keys = AppKeys::generate().unwrap();
        let client = "a\"b\\c/d\u{8}\t\n\u{c}\r\u{1}\u{1f}\u{7f}\u{e9}\u{2028}\u{1f600}+ &.e";
        let most: Vec<String> = (0..MAX_SCOPES)
            .map(|i| format!("{:n<32}:{:s<32}", format!("n{i}"), "s"))
            .collect();
        for scopes in [
            vec![],
            vec![
                "tasks_assign:team1".into(),
                "notes-read".into(),
                "tasks".into(),
            ],
            most,
        ] {
            let (grant, auth, signed) = grant_for(&keys, client, scopes.clone());
            let link = ApprovalLink::attach(&grant, &signed, None).unwrap();
            let parsed = ApprovalLink::parse(&link).unwrap();
            assert_eq!(parsed.request().body().scopes, scopes);
            assert_eq!(parsed.auth().client_id, client);
            assert!(parsed.request().binds(&auth));
            let body = parsed.request().signed().body_bytes().unwrap();
            let escaped =
                "a\\\"b\\\\c/d\\b\\t\\n\\f\\r\\u0001\\u001f\u{7f}\u{e9}\u{2028}\u{1f600}+ &.e";
            assert!(
                String::from_utf8(body)
                    .unwrap()
                    .contains(&format!("\"client_id\":\"{escaped}\""))
            );
            if scopes.len() == MAX_SCOPES {
                assert_eq!(request_value(&link).len(), MAX_REQUEST);
            }
        }
    }

    #[test]
    fn test_approval_link_carries_further_paths_in_the_grant_alone() {
        let keys = AppKeys::generate().unwrap();
        let further = ",/pub/social/files/:rw,/priv/social/moved.json:r";
        let asking = |further| {
            let (grant, auth, signed) =
                grant_asking(&keys, "tasks.example", vec!["tasks".into()], further);
            let link = ApprovalLink::attach(&grant, &signed, None).unwrap();
            (link, auth)
        };
        let (link, auth) = asking(further);
        let parsed = ApprovalLink::parse(&link).unwrap();
        assert!(auth.caps.ends_with(further));
        assert_eq!(parsed.auth().caps, auth.caps);
        assert_eq!(parsed.request().body().caps, auth.caps);
        // The app's request is as long as without them.
        let (plain, _) = asking("");
        assert_eq!(request_value(&link).len(), request_value(&plain).len());
    }

    #[test]
    fn test_approval_link_rejects_each_changed_request_part() {
        let keys = AppKeys::generate().unwrap();
        let scopes = vec!["tasks_assign:team1".into(), "notes".into()];
        let (grant, _, signed) = grant_for(&keys, "tasks.example", scopes);
        let link = ApprovalLink::attach(&grant, &signed, None).unwrap();
        let value = request_value(&link);
        ApprovalLink::parse(&with_request(&link, &value)).unwrap();
        let other = AppKeys::generate().unwrap();
        let parts: Vec<&str> = value.split('.').collect();
        let [signing, bundle, signature, first, second] = parts[..] else {
            panic!("the request has five parts");
        };
        let (other_signing, other_bundle) = (
            enc::b64(&other.signing_public()),
            enc::b64(&other.bundle_public()),
        );
        let (zeros, short) = (enc::b64(&[0; 64]), enc::b64(&[1; 31]));
        for changed in [
            vec![&other_signing, bundle, signature, first, second],
            vec![signing, &other_bundle, signature, first, second],
            vec![signing, bundle, &zeros, first, second],
            vec![signing, bundle, signature, "tasks_assign:team2", second],
            vec![signing, bundle, signature, second, first],
            vec![signing, bundle, signature, first],
            vec![signing, bundle, signature, first, second, ""],
            vec![signing, bundle, signature, first, second, second],
            vec![&short, bundle, signature, first, second],
            vec![signing, &short, signature, first, second],
            vec![signing, bundle, &short, first, second],
            vec![signing, bundle],
            vec![signing],
            vec![""],
        ] {
            assert!(refused(&with_request(&link, &changed.join("."))));
        }
        // The signed document itself isn't a request value.
        assert!(refused(&with_request(&link, &enc::b64(&signed))));
    }

    #[test]
    fn test_approval_link_carries_the_handover_key_the_request_signs() {
        let keys = AppKeys::generate().unwrap();
        let (grant, auth, plain) = grant_for(&keys, "tasks.example", vec!["tasks".into()]);
        let public = || HandoverKey::generate().unwrap().public();
        let asking = |key| {
            let mut body = AppRequestBody::new(&keys, vec!["tasks".into()], &auth);
            body.handover_key = Some(key);
            let request = AppRequest::sign(&keys, body).unwrap();
            (serde_json::to_vec(request.signed()).unwrap(), request)
        };
        let key = public();
        let (signed, request) = asking(key);
        let origin = Some("https://dispatch.example");
        let link = ApprovalLink::attach(&grant, &signed, origin).unwrap();
        let parameter = |key: &[u8; 32]| format!("&{HANDOVER_KEY}={}", enc::b64(key));
        assert!(link.contains(&parameter(&key)));
        let parsed = ApprovalLink::parse(&link).unwrap();
        assert_eq!(parsed.request(), &request);
        assert_eq!(parsed.request().body().handover_key, Some(key));
        // The key is the signed one: changed, taken out, malformed or added, the link is
        // refused.
        for changed in [
            link.replace(&parameter(&key), &parameter(&public())),
            link.replace(&parameter(&key), ""),
            link.replace(&parameter(&key), &format!("&{HANDOVER_KEY}=")),
            link.replace(&parameter(&key), &format!("&{HANDOVER_KEY}=AA")),
            format!(
                "{}{}",
                ApprovalLink::attach(&grant, &plain, origin).unwrap(),
                parameter(&key)
            ),
        ] {
            assert!(refused(&changed), "{changed}");
        }
        for ambiguous in [
            ApprovalLink::parse(&format!("{link}{}", parameter(&key))).map(drop),
            ApprovalLink::attach(&format!("{grant}{}", parameter(&key)), &signed, None).map(drop),
        ] {
            assert!(matches!(ambiguous, Err(Error::InvalidLink)));
        }
    }

    #[test]
    fn test_approval_link_bounds_the_request_before_reading_it() {
        let (_, auth, _) = grant();
        let fixed = [enc::b64(&[1; 32]), enc::b64(&[2; 32]), enc::b64(&[3; 64])].join(".");
        let most = format!("{fixed}{}", ".s".repeat(MAX_SCOPES));
        assert!(read_request(&most, None, &auth).is_ok());
        assert!(read_request(&format!("{most}.s"), None, &auth).is_err());
        let longest = format!("{fixed}.{}", "s".repeat(MAX_REQUEST - fixed.len() - 1));
        assert!(read_request(&longest, None, &auth).is_ok());
        assert!(read_request(&format!("{longest}s"), None, &auth).is_err());
    }

    #[test]
    fn test_approval_link_refuses_a_body_it_cannot_rebuild() {
        let keys = AppKeys::generate().unwrap();
        let (grant, auth, signed) = grant_for(&keys, "tasks/example", vec!["tasks".into()]);
        ApprovalLink::attach(&grant, &signed, None).unwrap();
        let document: SignedDoc = parse_json(&signed).unwrap();
        let body = String::from_utf8(document.body_bytes().unwrap()).unwrap();
        let moved = body
            .replacen("\"v\":1,", "", 1)
            .replacen('}', ",\"v\":1}", 1);
        for other in [
            body.replacen(':', ": ", 1),
            format!("{body}\n"),
            body.replacen("tasks/example", "tasks\\/example", 1),
            body.replacen("tasks/example", "\\u0074asks/example", 1),
            moved,
        ] {
            assert_ne!(other, body);
            let label = pubky_dispatch_core::labels::sig::APP_REQUEST;
            let document = keys.sign_doc(label, &[], other.into_bytes());
            // The request is sound and binds the grant, but the link can't carry its bytes.
            assert!(AppRequest::verify(&document).unwrap().binds(&auth));
            let signed = serde_json::to_vec(&document).unwrap();
            assert!(matches!(
                ApprovalLink::attach(&grant, &signed, None),
                Err(Error::InvalidRequest)
            ));
        }
    }

    #[test]
    fn test_approval_link_rejects_ambiguous_or_incomplete_signin() {
        let (grant, auth, signed) = grant();
        let link = ApprovalLink::attach(&grant, &signed, None).unwrap();
        for invalid in [
            grant.clone(),
            link.replace("pubkyauth:", "https:"),
            link.replace("signin_grant", "signup_grant"),
            link.replace("secret=", "epk="),
            link.replace(&enc::b64(&auth.secret), &enc::b64(&[1; 31])),
            link.replace("relay=", "other="),
            link.replace("tasks.example", ""),
            link.replace(APPROVAL_CLAIM_TYPE, "other"),
            link.replace(REQUEST, "other"),
            format!("{link}&af=v1"),
            format!("{link}&epk={}", enc::b64(&[1; 32])),
            format!("{link}&spk=bad"),
            format!("{link}&%63id=tasks.example"),
            format!("{link}&x-success=other"),
            format!("{link}&{CLAIM_PARAMETER}={APPROVAL_CLAIM_TYPE}"),
            format!("{link}&{REQUEST}={}", request_value(&link)),
        ] {
            assert!(ApprovalLink::parse(&invalid).is_err());
        }
        let reserved = format!("{grant}&%78-pubky-dispatch-origin=https://dispatch.example");
        assert!(ApprovalLink::attach(&reserved, &signed, None).is_err());
        assert!(matches!(
            ApprovalLink::parse(&link.replace("%2Finbox%2F", "%2Flink%2F")),
            Err(Error::InvalidInbox)
        ));
        assert!(matches!(
            ApprovalLink::attach(&grant, &signed, Some("https://dispatch.example/path")),
            Err(Error::InvalidOrigin)
        ));
    }
}
