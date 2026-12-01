//! The receive key record (Dispatch wire 3.4, Dispatch spec 3.6 and 4.4).

use serde::{Deserialize, Serialize};

use super::{
    AppCert, SuiteKey, check_body_size, check_suite_keys, check_tag, decode, encode, fmt,
    open_value, reject_unknown_suite_key_members,
};
use crate::enc::{kid, serde_b64, x25519_low_order};
use crate::error::{Result, invalid};
use crate::json::{parse_json, reject_unknown_members};
use crate::keys::{AppKeys, ReceiveKey};
use crate::labels;
use crate::sig::SignedDoc;

/// The receive key record's `kind`.
pub const RECEIVE_KEY_KIND: &str = "pubky-dispatch.receive_key";

/// The most bytes a receive key record's decoded JSON body takes: room for four suite keys of
/// the largest size, with `n` at its largest (Dispatch wire 3.4 Size).
pub const MAX_RECEIVE_KEY_BODY_BYTES: usize = 22_198;

/// The members of a receive key record, which refuses any other (Dispatch wire 1.1, 3.4).
const RECEIVE_KEY_MEMBERS: [&str; 8] = [
    "v",
    "kind",
    "identity",
    "app_id",
    "n",
    "kid",
    "x25519",
    "suite_keys",
];

/// The members of a receive key record (Dispatch wire 3.4), as its app writes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveKeyBody {
    /// The app's identity.
    #[serde(with = "fmt::pubky")]
    pub identity: [u8; 32],
    /// The signing app.
    #[serde(with = "fmt::app_id")]
    pub app_id: [u8; 16],
    /// The registration number: 0 for an app's first key at a service, then one more each
    /// time.
    pub n: u64,
    /// The kid of `x25519`.
    #[serde(with = "serde_b64")]
    pub kid: [u8; 8],
    /// The X25519 public key.
    #[serde(with = "serde_b64")]
    pub x25519: [u8; 32],
    /// Receive keys of later suites; writers of this version leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite_keys: Option<Vec<SuiteKey>>,
}

impl ReceiveKeyBody {
    /// The record of `key` for the app `cert` certifies.
    pub fn new(cert: &AppCert, key: &ReceiveKey) -> Self {
        Self {
            identity: cert.identity(),
            app_id: cert.app_id(),
            n: key.n,
            kid: key.kid,
            x25519: key.public,
            suite_keys: None,
        }
    }

    /// Check the record's fields that don't depend on the certificate (Dispatch wire 3.4):
    /// `kid` derived from `x25519`, a key not of low order, and `suite_keys`, whose kids
    /// differ from `kid`.
    fn check_fields(&self) -> Result<()> {
        if kid(&self.x25519) != self.kid {
            return invalid("Dispatch wire 3.4: kid isn't derived from x25519");
        }
        if x25519_low_order(&self.x25519) {
            return invalid("Dispatch wire 3.4: x25519 is a key of low order");
        }
        if let Some(keys) = &self.suite_keys {
            check_suite_keys(keys)?;
            if keys.iter().any(|k| k.kid() == self.kid) {
                return invalid("Dispatch wire 3.4: a suite key's kid equals kid");
            }
        }
        Ok(())
    }

    /// Check the record for the app `cert` certifies (Dispatch wire 3.4): its identity and App
    /// ID, `kid` derived from `x25519`, a key not of low order, and `suite_keys`, whose kids
    /// differ from `kid`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] naming the first rule that fails.
    pub fn check(&self, cert: &AppCert) -> Result<()> {
        if self.identity != cert.identity() || self.app_id != cert.app_id() {
            return invalid("Dispatch wire 3.4: identity and app_id aren't the certificate's");
        }
        self.check_fields()
    }

    /// The body's exact JSON bytes, as its app writes them.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] if it can't be written.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        encode(RECEIVE_KEY_KIND, self)
    }
}

/// A verified receive key record (Dispatch wire 3.4): signed by the app's signing key, for the
/// app its certificate names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiveKeyRecord {
    body: ReceiveKeyBody,
    signed: SignedDoc,
}

impl ReceiveKeyRecord {
    /// The first step of verifying a record (Dispatch wire 3.4 Size): its decoded JSON body is
    /// at most [`MAX_RECEIVE_KEY_BODY_BYTES`]. A reader that reads anything of a record's body
    /// before it verifies the record checks this first.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a body over the cap, as for a malformed body, or one that
    /// isn't base64url.
    pub fn check_size(signed: &SignedDoc) -> Result<()> {
        check_body_size(
            &signed.body_bytes()?,
            MAX_RECEIVE_KEY_BODY_BYTES,
            "Dispatch wire 3.4",
        )
    }

    /// Check a receive key record's shape without checking its signature or its certificate
    /// (Dispatch wire 1.1, 3.4, 6.4 step 9): the body size cap ([`Self::check_size`]), strict
    /// JSON with no unknown members, `v: 1`, `kind`, well-formed fields, `kid` derived from
    /// `x25519`, a key not of low order, and `suite_keys`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] naming the first rule that fails.
    pub fn check_shape(signed: &SignedDoc) -> Result<()> {
        Self::check_size(signed)?;
        let value = parse_json(&signed.body_bytes()?)?;
        reject_unknown_members(&value, &RECEIVE_KEY_MEMBERS, "a receive key record")?;
        reject_unknown_suite_key_members(&value)?;
        check_tag(&value, RECEIVE_KEY_KIND, "Dispatch wire 3.4")?;
        let body: ReceiveKeyBody = decode(value)?;
        body.check_fields()
    }

    /// Sign a record with the app's signing key, for the app `cert` certifies.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] if `keys` aren't the certificate's or the body breaks a rule
    /// of Dispatch wire 3.4.
    pub fn sign(keys: &AppKeys, cert: &AppCert, body: ReceiveKeyBody) -> Result<Self> {
        if keys.signing_public() != cert.signing_key() {
            return invalid("Dispatch wire 3.4: the signing key isn't the certificate's");
        }
        body.check(cert)?;
        let json = body.to_json()?;
        check_body_size(&json, MAX_RECEIVE_KEY_BODY_BYTES, "Dispatch wire 3.4")?;
        let signed = keys.sign_doc(labels::sig::RECEIVE_KEY, &[], json);
        Ok(Self { body, signed })
    }

    /// Verify a record against the certificate of the app it is for (Dispatch wire 3.4): the
    /// body's size first ([`Self::check_size`]), then the signature with its signing key, then
    /// the body strictly, its unknown members refused.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Signature`] if the app's key didn't sign it, and
    /// [`crate::Error::Invalid`] for any rule it breaks. A sender skips such a record.
    pub fn verify(signed: &SignedDoc, cert: &AppCert) -> Result<Self> {
        Self::check_size(signed)?;
        let value = open_value(signed, &cert.signing_key(), labels::sig::RECEIVE_KEY)?;
        reject_unknown_members(&value, &RECEIVE_KEY_MEMBERS, "a receive key record")?;
        reject_unknown_suite_key_members(&value)?;
        check_tag(&value, RECEIVE_KEY_KIND, "Dispatch wire 3.4")?;
        let body: ReceiveKeyBody = decode(value)?;
        body.check(cert)?;
        Ok(Self {
            body,
            signed: signed.clone(),
        })
    }

    /// The members as read.
    pub fn body(&self) -> &ReceiveKeyBody {
        &self.body
    }

    /// The signed document, in its exact bytes.
    pub fn signed(&self) -> &SignedDoc {
        &self.signed
    }

    /// The registration number.
    pub fn n(&self) -> u64 {
        self.body.n
    }

    /// The kid.
    pub fn kid(&self) -> [u8; 8] {
        self.body.kid
    }

    /// The X25519 public key.
    pub fn x25519(&self) -> [u8; 32] {
        self.body.x25519
    }

    /// Whether this record may follow `current`, the app's current record at the service
    /// (Dispatch spec 3.6): `n` 0 without one, else exactly one higher. After a provider loss
    /// the first record at the new service may carry any higher `n`, which the caller judges.
    pub fn follows(&self, current: Option<&ReceiveKeyRecord>) -> bool {
        match current {
            None => self.body.n == 0,
            Some(c) => c.body.n.checked_add(1) == Some(self.body.n),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::fixtures::{app, cert, other_app};

    fn record(n: u64) -> ReceiveKeyRecord {
        let c = cert(&["scope-a"]);
        let key = ReceiveKey::from_secret(n, [n as u8 + 10; 32]);
        ReceiveKeyRecord::sign(&app(), &c, ReceiveKeyBody::new(&c, &key)).unwrap()
    }

    fn resign(value: &serde_json::Value) -> SignedDoc {
        app().sign_doc(
            labels::sig::RECEIVE_KEY,
            &[],
            serde_json::to_vec(value).unwrap(),
        )
    }

    fn value() -> serde_json::Value {
        serde_json::from_slice(&record(0).signed().body_bytes().unwrap()).unwrap()
    }

    #[test]
    fn test_receive_key_round_trip() {
        let r = record(0);
        let read = ReceiveKeyRecord::verify(r.signed(), &cert(&["scope-a"])).unwrap();
        assert_eq!(read, r);
        let text = String::from_utf8(r.signed().body_bytes().unwrap()).unwrap();
        assert!(text.starts_with(r#"{"v":1,"kind":"pubky-dispatch.receive_key","identity":""#));
    }

    #[test]
    fn test_receive_key_refuses_unknown_members_and_bad_keys() {
        let c = cert(&["scope-a"]);
        let mut extra = value();
        extra["future"] = serde_json::json!(1);
        assert!(ReceiveKeyRecord::verify(&resign(&extra), &c).is_err());
        let mut wrong_kid = value();
        wrong_kid["kid"] = serde_json::json!(crate::enc::b64(&[0; 8]));
        let error = ReceiveKeyRecord::verify(&resign(&wrong_kid), &c).unwrap_err();
        assert!(error.to_string().contains("kid"), "{error}");
        let mut low = value();
        low["x25519"] = serde_json::json!(crate::enc::b64(&[0; 32]));
        low["kid"] = serde_json::json!(crate::enc::b64(&kid(&[0; 32])));
        let error = ReceiveKeyRecord::verify(&resign(&low), &c).unwrap_err();
        assert!(error.to_string().contains("low order"), "{error}");
        let foreign = other_app().sign_doc(
            labels::sig::RECEIVE_KEY,
            &[],
            serde_json::to_vec(&value()).unwrap(),
        );
        assert!(ReceiveKeyRecord::verify(&foreign, &c).is_err());
    }

    #[test]
    fn test_receive_key_suite_keys_kids_differ() {
        let c = cert(&["scope-a"]);
        let mut body = record(0).body().clone();
        body.suite_keys = Some(vec![SuiteKey {
            suite: 2,
            key: vec![1; 32],
        }]);
        body.check(&c).unwrap();
        body.suite_keys = Some(vec![]);
        assert!(body.check(&c).is_err());
    }

    #[test]
    fn test_receive_key_numbers_follow_one_by_one() {
        let (first, second, third) = (record(0), record(1), record(2));
        assert!(first.follows(None));
        assert!(!second.follows(None));
        assert!(second.follows(Some(&first)));
        assert!(!third.follows(Some(&first)));
    }

    /// `value`'s JSON, padded with whitespace before its closing brace to `len` bytes, and
    /// signed with the app's key: a body that differs from the compact one only in size.
    fn padded(value: &serde_json::Value, len: usize) -> SignedDoc {
        let mut json = serde_json::to_vec(value).unwrap();
        let close = json.pop().unwrap();
        json.resize(len - 1, b' ');
        json.push(close);
        app().sign_doc(labels::sig::RECEIVE_KEY, &[], json)
    }

    #[test]
    fn test_receive_key_size_cap_takes_a_body_at_the_cap() {
        let doc = padded(&value(), MAX_RECEIVE_KEY_BODY_BYTES);
        assert_eq!(doc.body_bytes().unwrap().len(), MAX_RECEIVE_KEY_BODY_BYTES);
        assert!(ReceiveKeyRecord::verify(&doc, &cert(&["scope-a"])).is_ok());
    }

    #[test]
    fn test_receive_key_size_cap_refuses_a_body_over_it_as_malformed() {
        let c = cert(&["scope-a"]);
        let doc = padded(&value(), MAX_RECEIVE_KEY_BODY_BYTES + 1);
        let error = ReceiveKeyRecord::verify(&doc, &c).unwrap_err();
        assert!(matches!(error, crate::Error::Invalid(_)), "{error}");
        assert!(error.to_string().contains("size cap"), "{error}");
        // The size is checked first, so a body over the cap with a bad signature fails as
        // malformed, not as a signature (Dispatch wire 3.4 Size).
        let unsigned = SignedDoc::from_parts(&doc.body_bytes().unwrap(), &[0; 64]);
        let error = ReceiveKeyRecord::verify(&unsigned, &c).unwrap_err();
        assert!(matches!(error, crate::Error::Invalid(_)), "{error}");
    }

    #[test]
    fn test_receive_key_sign_refuses_a_body_over_the_cap() {
        // `n` above 2^53 - 1 writes four digits more than the largest record the rules allow
        // counts, so with four suite keys of the largest size the body passes the cap.
        let c = cert(&["scope-a"]);
        let mut body = ReceiveKeyBody::new(&c, &ReceiveKey::from_secret(u64::MAX, [4; 32]));
        body.suite_keys = Some(
            (252..=255)
                .map(|suite| SuiteKey {
                    suite,
                    key: vec![0xff; 4096],
                })
                .collect(),
        );
        let error = ReceiveKeyRecord::sign(&app(), &c, body).unwrap_err();
        assert!(error.to_string().contains("size cap"), "{error}");
    }

    #[test]
    fn test_receive_key_sign_takes_four_suite_keys_of_the_largest_size() {
        // The cap holds the largest record the rules allow, so an app signs it; a body over
        // the cap is refused at verification (above).
        let c = cert(&["scope-a"]);
        let mut body =
            ReceiveKeyBody::new(&c, &ReceiveKey::from_secret(crate::json::MAX_INT, [4; 32]));
        body.suite_keys = Some(
            (252..=255)
                .map(|suite| SuiteKey {
                    suite,
                    key: vec![0xff; 4096],
                })
                .collect(),
        );
        let record = ReceiveKeyRecord::sign(&app(), &c, body).unwrap();
        assert_eq!(
            record.signed().body_bytes().unwrap().len(),
            MAX_RECEIVE_KEY_BODY_BYTES
        );
        assert!(ReceiveKeyRecord::verify(record.signed(), &c).is_ok());
    }

    #[test]
    fn test_receive_key_check_shape_checks_tag_unknown_members_and_kid() {
        let unsigned = |v: &serde_json::Value| {
            SignedDoc::from_parts(&serde_json::to_vec(v).unwrap(), &[0; 64])
        };
        assert!(ReceiveKeyRecord::check_shape(&unsigned(&value())).is_ok());

        let mut no_v = value();
        no_v.as_object_mut().unwrap().remove("v");
        assert!(matches!(
            ReceiveKeyRecord::check_shape(&unsigned(&no_v)),
            Err(crate::Error::Invalid(_))
        ));

        let mut no_kind = value();
        no_kind.as_object_mut().unwrap().remove("kind");
        assert!(matches!(
            ReceiveKeyRecord::check_shape(&unsigned(&no_kind)),
            Err(crate::Error::Invalid(_))
        ));

        let mut extra = value();
        extra["future"] = serde_json::json!(1);
        assert!(matches!(
            ReceiveKeyRecord::check_shape(&unsigned(&extra)),
            Err(crate::Error::Invalid(_))
        ));

        let mut wrong_kid = value();
        wrong_kid["kid"] = serde_json::json!(crate::enc::b64(&[0; 8]));
        assert!(matches!(
            ReceiveKeyRecord::check_shape(&unsigned(&wrong_kid)),
            Err(crate::Error::Invalid(_))
        ));
    }
}
