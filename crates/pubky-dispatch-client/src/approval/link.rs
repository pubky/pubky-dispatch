//! The shared-secret sign-in link carrying a signed app request (Dispatch wire 3.9, 3.10.1).

use std::borrow::Cow;
use std::collections::HashMap;

use pubky_dispatch_core::enc;
use pubky_dispatch_core::json::parse_json;
use pubky_dispatch_core::net::{UrlUse, check_url};
use pubky_dispatch_core::records::{
    APPROVAL_CLAIM_TYPE, AppRequest, AuthRequest, CLAIM_PARAMETER, is_origin,
};
use pubky_dispatch_core::sig::SignedDoc;
use url::Url;

use super::{Error, Inbox};

const REQUEST: &str = "x-pubky-dispatch-request";
const ORIGIN: &str = "x-pubky-dispatch-origin";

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

impl ApprovalLink {
    /// Append the claim, original signed app request JSON and optional Dispatch origin
    /// to a shared-secret sign-in grant. Keep the resulting link in protected storage.
    ///
    /// # Errors
    ///
    /// Refuses a grant that already carries Dispatch parameters or fails the checks of
    /// [`Self::parse`].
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
        if [CLAIM_PARAMETER, REQUEST, ORIGIN]
            .iter()
            .any(|key| query.contains_key(*key))
        {
            return Err(Error::InvalidLink);
        }
        Self::checked(&query, signed_request, origin, extra_ports)?;
        url.query_pairs_mut()
            .append_pair(CLAIM_PARAMETER, APPROVAL_CLAIM_TYPE)
            .append_pair(REQUEST, &enc::b64(signed_request));
        if let Some(origin) = origin {
            url.query_pairs_mut().append_pair(ORIGIN, origin);
        }
        Ok(url.into())
    }

    /// Read the Dispatch parameters and verify the signed request against the grant.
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
        let encoded = query.get(REQUEST).ok_or(Error::InvalidLink)?;
        let signed = enc::unb64(encoded).map_err(|_| Error::InvalidRequest)?;
        Self::checked(
            &query,
            &signed,
            query.get(ORIGIN).map(Cow::as_ref),
            extra_ports,
        )
    }

    fn checked(
        query: &Query<'_>,
        signed: &[u8],
        origin: Option<&str>,
        extra_ports: &[u16],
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

        // A signed document is a JSON object (Dispatch wire 2.2). A struct
        // deserializer alone would also accept a positional array.
        if !signed.trim_ascii_start().starts_with(b"{") {
            return Err(Error::InvalidRequest);
        }
        let doc: SignedDoc = parse_json(signed).map_err(|_| Error::InvalidRequest)?;
        let request = AppRequest::verify(&doc).map_err(|_| Error::InvalidRequest)?;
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

    /// The app request with its original signed document.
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
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::records::{AppRequestBody, app_record_path};

    fn grant() -> (String, AuthRequest, Vec<u8>) {
        let keys = AppKeys::generate().unwrap();
        let auth = AuthRequest {
            client_id: "tasks.example".into(),
            client_key: IdentityKey::generate().unwrap().public(),
            caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
            secret: enc::random_bytes().unwrap(),
        };
        let body = AppRequestBody::new(&keys, vec!["tasks".into()], &auth);
        let request = AppRequest::sign(&keys, body).unwrap();
        let mut url = Url::parse("pubkyauth://signin_grant").unwrap();
        url.query_pairs_mut()
            .append_pair("caps", &auth.caps)
            .append_pair("relay", "https://relay.example/inbox/")
            .append_pair("cid", &auth.client_id)
            .append_pair("cpk", &enc::pubky_id(&auth.client_key))
            .append_pair("secret", &enc::b64(&auth.secret))
            .append_pair("x-success", "tasks://done?id=42");
        // The app supplies exact bytes, even when their spacing differs.
        (
            url.into(),
            auth,
            serde_json::to_vec_pretty(request.signed()).unwrap(),
        )
    }

    #[test]
    fn test_approval_link_preserves_grant_and_signed_bytes() {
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
            let url = Url::parse(&link).unwrap();
            assert!(
                url.query_pairs()
                    .any(|(k, v)| k == REQUEST && v == enc::b64(&signed))
            );
            let parsed = ApprovalLink::parse(&link).unwrap();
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
