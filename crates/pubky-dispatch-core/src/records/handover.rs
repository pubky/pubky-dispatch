//! The signer hand-over and the signer backup (Dispatch wire 3.12, 3.13; Dispatch spec 12.8).
//!
//! Both carry the signer's records, [`SignerRecords`]: the newest `identity.json` a service
//! accepted, the App IDs revoked for good, the certificates that document references, the
//! Dispatch's limits, the key bundle parts stored for its apps and the client IDs their requests
//! named. A hand-over also carries the identity key; a backup doesn't, since only a holder of
//! the key opens it. Their JSON is split into 1 to 128 parts, each sealed in its own envelope:
//!
//! - a hand-over to the one-time key the new signer's app request names, signed over
//!   `lp(label, identity, the new signer's App ID, u32_be(n), envelope_1, ..., envelope_n)`;
//! - a backup to the identity's backup key, which only a holder of the identity key derives,
//!   signed over `lp(label, identity, u32_be(n), envelope_1, ..., envelope_n)`.
//!
//! The signature binds the count and the order, so parts swapped, missing or added refuse
//! it. The hand-over's take-over and abort, and the backup's restore, are pure rules here;
//! the deliveries and the reads of the Dispatch's and the Homeserver's copies are the
//! signer's.
//!
//! Security: a hand-over's plaintext holds the identity secret. It is zeroized when dropped,
//! never shown by `Debug`, and opened only after the signature verifies. A backup's plaintext
//! holds no secret: a restore opens it with the identity key it already holds.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize as _, Zeroizing};

use super::app_request::is_client_id;
use super::{AppCert, AppRequest, IdentityBody, IdentityDoc, Limits, RemovedApp, StoredPart, fmt};
use crate::enc::{b64, kid, serde_b64, unb64, unb64_array, zbase32_encode};
use crate::envelope::{self, MAX_FRAMED_JSON_LEN, Recipient};
use crate::error::{Error, Result, invalid};
use crate::json::{Names, parse_json};
use crate::keys::{HandoverKey, IdentityKey};
use crate::labels;
use crate::sig::{self, SignedDoc};

/// The `kind` of a hand-over's plaintext (Dispatch wire 3.12).
pub const HANDOVER_KIND: &str = "pubky-dispatch.signer_handover";

/// The `kind` of a backup's plaintext (Dispatch wire 3.13).
pub const BACKUP_KIND: &str = "pubky-dispatch.signer_backup";

/// The most envelopes a hand-over or a backup holds (Dispatch wire 3.12).
pub const MAX_HANDOVER_ENVELOPES: usize = 128;

/// The most `bundle_parts` entries (Dispatch wire 3.12).
pub const MAX_BUNDLE_PARTS: usize = 2048;

/// The client ID of the auth request a listed app was approved with, as the signer keeps it and
/// a hand-over or a backup lists it (`clients`, Dispatch wire 3.12).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppClient {
    /// The app.
    #[serde(with = "fmt::app_id")]
    pub app_id: [u8; 16],
    /// The client ID (`cid`) its newest approved request named.
    pub client_id: String,
}

/// The signer's records (Dispatch wire 3.12, 3.13): the plaintext of a hand-over and of a
/// backup.
///
/// Holding one means its checks 1 and 2 held: the key is the identity's, `identity_doc`
/// verifies for it, and every certificate it references is among `certs` and verifies.
/// It holds the identity key, from a hand-over's plaintext or, for a backup, from the
/// restoring install, so its `Debug` shows only the identity and the version.
#[derive(Clone)]
pub struct SignerRecords {
    key: IdentityKey,
    identity_doc: IdentityDoc,
    account_created: u64,
    revoked_apps: Vec<[u8; 16]>,
    certs: Vec<AppCert>,
    limits: Limits,
    bundle_parts: Vec<StoredPart>,
    clients: Vec<AppClient>,
    prev: Option<[u8; 32]>,
    pending_distrust: Vec<RemovedApp>,
}

impl std::fmt::Debug for SignerRecords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SignerRecords({}, version {})",
            self.key.id(),
            self.identity_doc.version()
        )
    }
}

/// The members both plaintexts have, as they are read. They are written back only to tell a
/// member they lack ([`read_plaintext`]). Each form has one more, which is read apart
/// ([`SecretIn`], [`PrevIn`]): in the other form it is a member this version doesn't read,
/// whatever its value (Dispatch wire 3.12, 3.13).
#[derive(Serialize, Deserialize)]
struct RecordsIn {
    v: u64,
    kind: String,
    identity: String,
    identity_doc: SignedDoc,
    account_created: String,
    revoked_apps: Vec<String>,
    certs: Vec<SignedDoc>,
    limits: Limits,
    bundle_parts: Vec<StoredPart>,
    clients: Vec<AppClient>,
    #[serde(default)]
    pending_distrust: Vec<RemovedApp>,
}

/// The member only a hand-over's plaintext has (Dispatch wire 3.12).
#[derive(Deserialize)]
struct SecretIn {
    #[serde(default, deserialize_with = "secret_text")]
    identity_secret: Option<Zeroizing<String>>,
}

/// The member only a backup's plaintext has (Dispatch wire 3.13).
#[derive(Deserialize)]
struct PrevIn {
    #[serde(default)]
    prev: Option<String>,
}

/// The secret's text, wiped when dropped, also where a later member fails to read.
fn secret_text<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Zeroizing<String>>, D::Error> {
    Ok(Option::deserialize(deserializer)?.map(Zeroizing::new))
}

/// The plaintext as the signer writes it: the members in the order of Dispatch wire 3.12, the
/// secret only in a hand-over.
#[derive(Serialize)]
struct RecordsOut<'a> {
    v: u64,
    kind: &'a str,
    #[serde(with = "fmt::pubky")]
    identity: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none", with = "secret_b64")]
    identity_secret: Option<[u8; 32]>,
    identity_doc: &'a SignedDoc,
    account_created: String,
    revoked_apps: Vec<String>,
    certs: Vec<&'a SignedDoc>,
    limits: &'a Limits,
    bundle_parts: &'a [StoredPart],
    clients: &'a [AppClient],
    #[serde(skip_serializing_if = "Option::is_none")]
    prev: Option<String>,
    #[serde(skip_serializing_if = "<[RemovedApp]>::is_empty")]
    pending_distrust: &'a [RemovedApp],
}

impl Drop for RecordsOut<'_> {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.identity_secret {
            secret.zeroize();
        }
    }
}

/// `identity_secret` as base64url, written only when present.
mod secret_b64 {
    use serde::Serializer;

    #[allow(clippy::ref_option)] // serde's `with` passes the field by reference
    pub fn serialize<S: Serializer>(secret: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match secret {
            Some(bytes) => crate::enc::serde_b64::serialize(bytes, s),
            None => s.serialize_none(),
        }
    }
}

impl SignerRecords {
    /// The records a signer hands over or backs up (Dispatch wire 3.12, 3.13).
    ///
    /// `identity_doc` is the newest `identity.json` a service accepted from the signer, or
    /// for a backup the newest it signed. `account_created` binds that exact document to
    /// its original account at its authenticated inbox origin and key; it proves no
    /// service acceptance. `certs` keeps exactly the certificates it
    /// references, those of its `apps` and `renewed`, from `issued`. `revoked_apps` is kept
    /// unique and ascending by text. `bundle_parts` keeps the parts stored for each listed
    /// app made for its listed certificate, each once. `prev` is a backup's: the document
    /// hash of the version `identity_doc` builds on, `None` for a first version and in a
    /// hand-over.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `identity_doc` is of another identity, a certificate it
    /// references isn't among `issued`, or more than 2,048 parts remain.
    #[allow(clippy::too_many_arguments)] // Required records supplied together (wire 3.12).
    pub fn new(
        key: IdentityKey,
        identity_doc: IdentityDoc,
        account_created: u64,
        revoked_apps: &[[u8; 16]],
        issued: &[AppCert],
        limits: Limits,
        bundle_parts: &[StoredPart],
        prev: Option<[u8; 32]>,
    ) -> Result<Self> {
        if account_created > crate::time::MAX_TIME_MS {
            return invalid("Dispatch wire 3.12: account creation is not representable");
        }
        if identity_doc.identity() != key.public() {
            return invalid("Dispatch wire 3.12: identity_doc is of another identity");
        }
        let Some(certs) = referenced_certs(&identity_doc, issued) else {
            return invalid("Dispatch wire 3.12: a certificate identity_doc references isn't held");
        };
        let bundle_parts = listed_parts(&identity_doc, bundle_parts, true)?;
        Ok(Self {
            key,
            certs,
            revoked_apps: as_set(revoked_apps),
            limits,
            bundle_parts,
            clients: Vec::new(),
            prev,
            identity_doc,
            account_created,
            pending_distrust: Vec::new(),
        })
    }

    /// The records with `known`: for each app `identity_doc` lists, the client ID of the auth
    /// request it was approved with (Dispatch wire 3.12 `clients`). Every other entry is left
    /// out, and so is one whose client ID hasn't a client ID's length; each App ID is kept once,
    /// ascending by text.
    #[must_use]
    pub fn with_clients(mut self, known: &[AppClient]) -> Self {
        self.clients = listed_clients(&self.identity_doc, known);
        self
    }

    /// The records with `picked`: for each App ID of `revoked_apps` that `identity_doc` still
    /// lists, or removes from a later time, the earlier `distrust_from` picked, which no
    /// version carries yet (Dispatch wire 3.12, spec 12.2). Every other entry is left out, and
    /// each App ID is kept once, ascending by text.
    #[must_use]
    pub fn with_pending_distrust(mut self, picked: &[RemovedApp]) -> Self {
        self.pending_distrust = pending_distrust(&self.identity_doc, &self.revoked_apps, picked);
        self
    }

    /// Read the records from their JSON, the parts concatenated: checks 1 and 2 of Dispatch
    /// wire 3.12 that need no envelope. `v`, `kind` and `identity` are right and
    /// `identity_secret` is the secret of the identity's key (1); `identity_doc` verifies
    /// for the identity, every certificate it lists in `apps` and `renewed` is among `certs`,
    /// and each of `certs` verifies for the identity (2). A certificate it doesn't reference
    /// is dropped; so are `bundle_parts` entries for an app or a certificate it doesn't
    /// list, `clients` entries for an app it doesn't list, and repeated ones of either.
    ///
    /// # Errors
    ///
    /// [`Error::LaterVersion`] for records a later version wrote: `v` above 1, a member this
    /// version doesn't read, or an `identity_doc` it can't build on
    /// ([`IdentityDoc::next_base`]). [`Error::Invalid`] or [`Error::Signature`] naming the
    /// check that failed; the text never quotes the plaintext.
    pub fn parse(json: &[u8], identity: &[u8; 32]) -> Result<Self> {
        let wire = read_plaintext(json, HANDOVER_KIND, identity)?;
        let secret: SecretIn = serde_json::from_slice(json).map_err(|e| at_check(1, e.into()))?;
        let Some(text) = &secret.identity_secret else {
            return invalid("Dispatch wire 3.12 check 1: no identity_secret");
        };
        let secret =
            Zeroizing::new(unb64_array::<32>(text).map_err(|_| {
                Error::Invalid("Dispatch wire 3.12 check 1: identity_secret".into())
            })?);
        let key = IdentityKey::from_secret(*secret);
        if &key.public() != identity {
            return invalid("Dispatch wire 3.12 check 1: identity_secret isn't the identity key's");
        }
        Self::from_wire(&wire, key, None)
    }

    /// Read a backup's records from their JSON, the parts concatenated, with `key`, the
    /// identity key the restoring install holds (Dispatch wire 3.13 "Parts and plaintext"):
    /// the checks of [`SignerRecords::parse`], with `kind` `pubky-dispatch.signer_backup`; the
    /// records hold `key`.
    ///
    /// # Errors
    ///
    /// As [`SignerRecords::parse`].
    pub fn parse_backup(json: &[u8], key: &IdentityKey) -> Result<Self> {
        let wire = read_plaintext(json, BACKUP_KIND, &key.public())?;
        let read: PrevIn = serde_json::from_slice(json).map_err(|e| at_check(1, e.into()))?;
        let prev = read.prev.as_deref().map(unb64_array::<32>).transpose()?;
        Self::from_wire(&wire, key.clone(), prev)
    }

    /// Check 2 and the records, from a plaintext whose check 1 held for `key`'s identity, with
    /// a backup's `prev`.
    fn from_wire(wire: &RecordsIn, key: IdentityKey, prev: Option<[u8; 32]>) -> Result<Self> {
        let identity = &key.public();
        let account_created = crate::http::parse_created(&wire.account_created)?;
        let identity_doc =
            IdentityDoc::verify(&wire.identity_doc, identity).map_err(|e| at_check(2, e))?;
        // Refused here, before anything is kept or sent for the version built on it.
        identity_doc.next_base().map_err(|e| at_check(2, e))?;
        let all = wire
            .certs
            .iter()
            .map(|signed| AppCert::verify(signed, identity))
            .collect::<Result<Vec<_>>>()
            .map_err(|e| at_check(2, e))?;
        let Some(certs) = referenced_certs(&identity_doc, &all) else {
            return invalid(
                "Dispatch wire 3.12 check 2: a certificate identity_doc lists isn't among certs",
            );
        };
        let revoked_apps = wire
            .revoked_apps
            .iter()
            .map(|text| crate::enc::app_id_decode(text))
            .collect::<Result<Vec<_>>>()?;
        let bundle_parts = listed_parts(&identity_doc, &wire.bundle_parts, false)?;
        let clients = listed_clients(&identity_doc, &wire.clients);
        let revoked_apps = as_set(&revoked_apps);
        let pending_distrust =
            pending_distrust(&identity_doc, &revoked_apps, &wire.pending_distrust);
        Ok(Self {
            key,
            identity_doc,
            account_created,
            revoked_apps,
            certs,
            limits: wire.limits,
            bundle_parts,
            clients,
            prev,
            pending_distrust,
        })
    }

    /// The records' JSON as a hand-over's plaintext, compact, with the members in the order of
    /// Dispatch wire 3.12, without `prev`, a backup's. It holds the identity secret, so it is
    /// zeroized when dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if it can't be written.
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.write(HANDOVER_KIND, Some(self.key.secret_bytes()), None)
    }

    /// The records' JSON as a backup's plaintext (Dispatch wire 3.13): as [`Self::to_json`],
    /// with `kind` `pubky-dispatch.signer_backup`, without `identity_secret`, and with `prev`
    /// when there is one.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if it can't be written.
    pub fn to_backup_json(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.write(BACKUP_KIND, None, self.prev)
    }

    fn write(
        &self,
        kind: &str,
        identity_secret: Option<[u8; 32]>,
        prev: Option<[u8; 32]>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let out = RecordsOut {
            v: 1,
            kind,
            identity: self.key.public(),
            identity_secret,
            identity_doc: self.identity_doc.signed(),
            account_created: crate::time::rfc3339(self.account_created),
            revoked_apps: self
                .revoked_apps
                .iter()
                .map(|id| zbase32_encode(id))
                .collect(),
            certs: self.certs.iter().map(AppCert::signed).collect(),
            limits: &self.limits,
            bundle_parts: &self.bundle_parts,
            clients: &self.clients,
            prev: prev.map(|hash| b64(&hash)),
            pending_distrust: &self.pending_distrust,
        };
        serde_json::to_vec(&out).map(Zeroizing::new).map_err(|_| {
            Error::Invalid("Dispatch wire 3.12: the records can't be written as JSON".into())
        })
    }

    /// The identity key. Sensitive.
    pub fn key(&self) -> &IdentityKey {
        &self.key
    }

    /// The handed-over `identity.json`: its version, generation and document hash are the
    /// old signer's high-water mark.
    pub fn identity_doc(&self) -> &IdentityDoc {
        &self.identity_doc
    }

    /// The original account creation bound to this exact identity document, in Unix
    /// milliseconds (Dispatch wire 3.12-3.13). It proves neither acceptance nor current hosting.
    pub fn account_created(&self) -> u64 {
        self.account_created
    }

    /// The App IDs revoked or departed, kept for good, ascending by text.
    pub fn revoked_apps(&self) -> &[[u8; 16]] {
        &self.revoked_apps
    }

    /// The certificates `identity_doc` references, those of `apps` then `renewed`.
    pub fn certs(&self) -> &[AppCert] {
        &self.certs
    }

    /// The Dispatch's limits, from its enrollment answer.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The key bundle parts stored for the listed apps, made for their listed certificates.
    /// The receiver counts these ranges as stored for that certificate (Dispatch wire 3.5).
    pub fn bundle_parts(&self) -> &[StoredPart] {
        &self.bundle_parts
    }

    /// The client IDs the listed apps were approved with, ascending by App ID text. An app
    /// without one here is one whose client ID isn't known.
    pub fn clients(&self) -> &[AppClient] {
        &self.clients
    }

    /// A backup's `prev`: the document hash of the version `identity_doc` builds on.
    pub fn prev(&self) -> Option<[u8; 32]> {
        self.prev
    }

    /// For each app revoked that `identity_doc` still lists, or removes from a later time, the
    /// earlier `distrust_from` picked, ascending by App ID text; empty in records written
    /// without it.
    pub fn pending_distrust(&self) -> &[RemovedApp] {
        &self.pending_distrust
    }
}

/// Check 1 of a plaintext that needs no envelope: it parses, `v` is 1, `kind` is `kind`,
/// `identity` is `identity`, and it holds no member this version doesn't read, which its next
/// backup would drop (Dispatch wire 3.12, 3.13).
fn read_plaintext(json: &[u8], kind: &str, identity: &[u8; 32]) -> Result<RecordsIn> {
    // The names alone first: a later version's hand-over holds the identity secret where this
    // version may not look for it, so none of its text is copied.
    let Names::Object(mut members) = parse_json(json).map_err(|e| at_check(1, e))? else {
        return invalid("Dispatch wire 3.12 check 1: not a JSON object");
    };
    // Before every other rule: a later version may change any other member.
    match members.get("v") {
        Some(Names::Integer(1)) => {}
        Some(Names::Integer(2..)) => return later("Dispatch wire 3.12 check 1: v is above 1"),
        _ => return invalid("Dispatch wire 3.12 check 1: v isn't 1"),
    }
    let wire: RecordsIn = serde_json::from_slice(json).map_err(|e| at_check(1, e.into()))?;
    if wire.kind != kind {
        return Err(Error::Invalid(format!(
            "Dispatch wire 3.12 check 1: kind isn't {kind}"
        )));
    }
    if crate::enc::pubky_key(&wire.identity).ok().as_ref() != Some(identity) {
        return invalid("Dispatch wire 3.12 check 1: another identity");
    }
    // The one member only this form has is read by the caller (Dispatch wire 3.12, 3.13).
    members.remove(if kind == HANDOVER_KIND {
        "identity_secret"
    } else {
        "prev"
    });
    let read: Names = serde_json::from_value(serde_json::to_value(&wire)?)?;
    if Names::Object(members).holds_unread(&read) {
        return later("Dispatch wire 3.12 check 1: a member this version doesn't read");
    }
    Ok(wire)
}

/// An [`Error::LaterVersion`].
fn later<T>(why: &str) -> Result<T> {
    Err(Error::LaterVersion(why.into()))
}

/// The entries of `picked` for App IDs of `revoked` that `doc` still lists, or removes from a
/// later time, each once, ascending by App ID text (Dispatch wire 3.12).
fn pending_distrust(
    doc: &IdentityDoc,
    revoked: &[[u8; 16]],
    picked: &[RemovedApp],
) -> Vec<RemovedApp> {
    let mut kept: Vec<RemovedApp> = Vec::new();
    for entry in picked {
        let pending = revoked.contains(&entry.app_id) && doc.trusts_past(entry);
        if pending && !kept.iter().any(|k| k.app_id == entry.app_id) {
            kept.push(*entry);
        }
    }
    kept.sort_by_cached_key(|entry| zbase32_encode(&entry.app_id));
    kept
}

/// The certificates `doc` references, those of its `apps` then its `renewed`, each once,
/// from `held`; `None` when one isn't held.
fn referenced_certs(doc: &IdentityDoc, held: &[AppCert]) -> Option<Vec<AppCert>> {
    let body = doc.body();
    let mut certs: Vec<AppCert> = Vec::new();
    for hash in body
        .apps
        .iter()
        .map(|app| app.cert)
        .chain(body.renewed.iter().map(|renewed| renewed.cert))
    {
        let cert = held.iter().find(|cert| cert.hash() == hash)?;
        if !certs.iter().any(|kept| kept.hash() == hash) {
            certs.push(cert.clone());
        }
    }
    Some(certs)
}

/// The parts of `parts` stored for an app `doc` lists and made for its listed certificate,
/// each once, in order; refused for more than 2,048 entries.
///
/// A writer (`strict`) also refuses a range that isn't from 1, first at most last. A reader
/// drops such an entry instead, as it drops one for an app or a certificate `doc` doesn't
/// list: a part left out is one the receiver can't tell, so it only stores it again (Dispatch
/// wire 3.12 `bundle_parts`).
fn listed_parts(doc: &IdentityDoc, parts: &[StoredPart], strict: bool) -> Result<Vec<StoredPart>> {
    if parts.len() > MAX_BUNDLE_PARTS {
        return invalid("Dispatch wire 3.12: more than 2,048 bundle_parts");
    }
    let mut kept: Vec<StoredPart> = Vec::new();
    for part in parts {
        let well_formed = part.first_epoch != 0 && part.first_epoch <= part.last_epoch;
        if !well_formed {
            if strict {
                return invalid(
                    "Dispatch wire 3.12: a bundle part's range isn't from 1, first at most last",
                );
            }
            continue;
        }
        if doc.listed_cert(&part.app_id) == Some(part.cert) && !kept.contains(part) {
            kept.push(*part);
        }
    }
    Ok(kept)
}

/// The entries of `clients` for an app `doc` lists, with a client ID's length, each App ID once,
/// ascending by its text. One left out is an app whose client ID isn't known, which changes no
/// decision (Dispatch wire 3.12 `clients`).
fn listed_clients(doc: &IdentityDoc, clients: &[AppClient]) -> Vec<AppClient> {
    let mut kept: Vec<AppClient> = Vec::new();
    for client in clients {
        let listed = doc.listed_cert(&client.app_id).is_some();
        if listed
            && is_client_id(&client.client_id)
            && !kept.iter().any(|k| k.app_id == client.app_id)
        {
            kept.push(client.clone());
        }
    }
    kept.sort_by_cached_key(|client| zbase32_encode(&client.app_id));
    kept
}

/// App IDs as a set, ascending by their text (Dispatch wire 3.7, 3.12).
fn as_set(ids: &[[u8; 16]]) -> Vec<[u8; 16]> {
    let mut texts: Vec<(String, [u8; 16])> =
        ids.iter().map(|id| (zbase32_encode(id), *id)).collect();
    texts.sort();
    texts.dedup();
    texts.into_iter().map(|(_, id)| id).collect()
}

/// `error`, its text prefixed with the check of Dispatch wire 3.12 that refused it.
fn at_check(check: u8, error: Error) -> Error {
    let prefix = |why: String| format!("Dispatch wire 3.12 check {check}: {why}");
    match error {
        Error::Invalid(why) => Error::Invalid(prefix(why)),
        Error::Signature(why) => Error::Signature(prefix(why)),
        Error::Crypto(why) => Error::Crypto(prefix(why)),
        Error::LaterVersion(why) => Error::LaterVersion(prefix(why)),
    }
}

/// Envelopes and their signature, as a hand-over and a backup carry them: `{ "envelopes":
/// [b64], "sig": b64 }`. Readers ignore unknown members (Dispatch wire 1.1).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SealedParts {
    #[serde(serialize_with = "b64_list", deserialize_with = "unb64_list")]
    envelopes: Vec<Vec<u8>>,
    #[serde(with = "serde_b64")]
    sig: [u8; 64],
}

fn b64_list<S: Serializer>(list: &[Vec<u8>], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_seq(list.iter().map(|bytes| b64(bytes)))
}

fn unb64_list<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Vec<u8>>, D::Error> {
    use serde::de::Error as _;
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|text| unb64(text).map_err(|_| D::Error::custom("an envelope isn't base64url")))
        .collect()
}

impl SealedParts {
    /// Split `json` into parts of at most the largest framed JSON, seal each to
    /// `recipient` and sign them (Dispatch wire 3.12 "Parts").
    fn seal(
        key: &IdentityKey,
        target: Option<&[u8; 16]>,
        recipient: &Recipient,
        json: &[u8],
    ) -> Result<Self> {
        let identity = key.public();
        let parts: Vec<&[u8]> = json.chunks(MAX_FRAMED_JSON_LEN).collect();
        check_count(parts.len())?;
        let envelopes = parts
            .iter()
            .map(|part| envelope::seal_framed(&identity, recipient, part))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::signed(key, target, envelopes))
    }

    #[cfg(any(test, feature = "test-vectors"))]
    fn seal_with(
        key: &IdentityKey,
        target: Option<&[u8; 16]>,
        recipient: &Recipient,
        parts: &[&[u8]],
        randomness: &[envelope::FixedRandomness],
    ) -> Result<Self> {
        check_count(parts.len())?;
        if randomness.len() != parts.len() {
            return invalid("Dispatch wire 3.12: one fixed randomness per part");
        }
        let identity = key.public();
        let envelopes = parts
            .iter()
            .zip(randomness)
            .map(|(part, fixed)| fixed.seal_framed(&identity, recipient, part))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::signed(key, target, envelopes))
    }

    fn signed(key: &IdentityKey, target: Option<&[u8; 16]>, envelopes: Vec<Vec<u8>>) -> Self {
        let identity = key.public();
        let count = count_bytes(envelopes.len());
        let sig = match target {
            Some(app_id) => key.sign(
                labels::sig::SIGNER_HANDOVER,
                &fields(&identity, Some(app_id), &count, &envelopes),
            ),
            None => key.sign(
                labels::sig::SIGNER_BACKUP,
                &fields(&identity, None, &count, &envelopes),
            ),
        };
        Self { envelopes, sig }
    }

    /// Check 1's count and signature.
    fn verify(&self, identity: &[u8; 32], target: Option<&[u8; 16]>) -> Result<()> {
        check_count(self.envelopes.len())?;
        let count = count_bytes(self.envelopes.len());
        let label = match target {
            Some(_) => labels::sig::SIGNER_HANDOVER,
            None => labels::sig::SIGNER_BACKUP,
        };
        sig::verify(
            identity,
            label,
            &fields(identity, target, &count, &self.envelopes),
            &self.sig,
        )
        .map_err(|e| at_check(1, e))
    }

    /// Refuse an envelope of a later version or suite. The signature verified first, so it is a
    /// later signer's, not a damaged one.
    fn check_version(&self) -> Result<()> {
        if self
            .envelopes
            .iter()
            .any(|envelope| envelope::is_of_later_version(envelope))
        {
            return later("Dispatch wire 3.12 check 1: an envelope of a later version or suite");
        }
        Ok(())
    }

    /// Open every envelope with `secret` and concatenate the parts, in order (check 1).
    fn open(&self, identity: &[u8; 32], secret: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let mut json = Zeroizing::new(Vec::new());
        for envelope in &self.envelopes {
            let part =
                envelope::open_framed(envelope, identity, secret).map_err(|e| at_check(1, e))?;
            json.extend_from_slice(&part);
        }
        Ok(json)
    }
}

impl std::fmt::Debug for SealedParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} envelopes", self.envelopes.len())
    }
}

/// 1 to 128 envelopes (Dispatch wire 3.12 check 1).
fn check_count(count: usize) -> Result<()> {
    if !(1..=MAX_HANDOVER_ENVELOPES).contains(&count) {
        return invalid("Dispatch wire 3.12 check 1: 1 to 128 envelopes");
    }
    Ok(())
}

/// `u32_be(n)`; at most 128 after [`check_count`].
fn count_bytes(count: usize) -> [u8; 4] {
    u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes()
}

/// The signed fields after the label: identity, the target App ID for a hand-over,
/// `u32_be(n)`, then each envelope's bytes (Dispatch wire 2.3).
fn fields<'a>(
    identity: &'a [u8; 32],
    target: Option<&'a [u8; 16]>,
    count: &'a [u8; 4],
    envelopes: &'a [Vec<u8>],
) -> Vec<&'a [u8]> {
    let mut out: Vec<&[u8]> = vec![identity];
    if let Some(app_id) = target {
        out.push(app_id);
    }
    out.push(count);
    out.extend(envelopes.iter().map(Vec::as_slice));
    out
}

/// A signer hand-over (Dispatch wire 3.12): the signer's records, sealed in parts to the new
/// signer's one-time key and signed for its App ID. It travels through the Dispatch
/// (`PUT` and `GET /v1/{id}/handover`, Dispatch wire 7.4.17).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SignerHandover(SealedParts);

impl SignerHandover {
    /// Seal `records` to the one-time key that `request`, the app request of the app taking
    /// over, names (Dispatch wire 3.12). The old signer seals only to an app its newest
    /// `identity.json` lists as current, with exactly the keys the request names; that the
    /// version is delivered, that no closing delivery is owed and that no move is under way are
    /// the caller's to check. From then on it is handing over: it signs nothing for the
    /// identity but an abort ([`abort_body`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `records` are of another identity, `request` names no
    /// `handover_key`, the records' `identity_doc` doesn't list its app with its keys, or the
    /// JSON needs more than [`MAX_HANDOVER_ENVELOPES`] envelopes; [`Error::Crypto`] as
    /// [`envelope::seal`].
    pub fn seal(key: &IdentityKey, request: &AppRequest, records: &SignerRecords) -> Result<Self> {
        if records.key.public() != key.public() {
            return invalid("Dispatch wire 3.12: the records are of another identity");
        }
        let body = request.body();
        let Some(handover_key) = body.handover_key else {
            return invalid("Dispatch wire 3.12: the app request names no handover_key");
        };
        let listed = records.identity_doc.listed_cert(&body.app_id);
        if !records
            .certs
            .iter()
            .any(|cert| Some(cert.hash()) == listed && request.has_keys_of(cert))
        {
            return invalid(
                "Dispatch wire 3.12: the new signer isn't a current app with the request's keys",
            );
        }
        let json = records.to_json()?;
        SealedParts::seal(
            key,
            Some(&body.app_id),
            &Recipient::new(handover_key),
            &json,
        )
        .map(Self)
    }

    /// Seal the given parts of a JSON, in order, to `handover_key` for the app `target`, with
    /// fixed randomness per part, and sign them, to rebuild the shared vectors. Test builds
    /// only.
    ///
    /// # Errors
    ///
    /// As [`SignerHandover::seal`].
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_parts_with(
        key: &IdentityKey,
        target: &[u8; 16],
        handover_key: &[u8; 32],
        parts: &[&[u8]],
        randomness: &[envelope::FixedRandomness],
    ) -> Result<Self> {
        SealedParts::seal_with(
            key,
            Some(target),
            &Recipient::new(*handover_key),
            parts,
            randomness,
        )
        .map(Self)
    }

    /// A hand-over from its envelopes and signature, as the new signer receives it.
    pub fn from_parts(envelopes: Vec<Vec<u8>>, sig: [u8; 64]) -> Self {
        Self(SealedParts { envelopes, sig })
    }

    /// The envelopes, in order.
    pub fn envelopes(&self) -> &[Vec<u8>] {
        &self.0.envelopes
    }

    /// The identity key's signature.
    pub fn sig(&self) -> [u8; 64] {
        self.0.sig
    }

    /// Check 1's count and signature: 1 to 128 envelopes, and `sig` verifies with the
    /// identity key over `target`, their number and their bytes, in order.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a count outside 1 to 128, [`Error::Signature`] for a signature
    /// that doesn't verify.
    pub fn verify(&self, identity: &[u8; 32], target: &[u8; 16]) -> Result<()> {
        self.0.verify(identity, Some(target))
    }

    /// The Dispatch's checks when the signer stores the hand-over for `target`, a current app,
    /// without opening anything (Dispatch wire 7.4.17): 1 to 128 envelopes, each passing the
    /// inbox's checks (Dispatch wire 4.4) with one recipient, the same in all and never
    /// `target`'s certified bundle key, and the signature over `target`, the count and the
    /// bytes. Whose key the recipient is, the Dispatch can't tell.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] naming the rule that fails, [`Error::Signature`] for the signature.
    pub fn check_stored(
        &self,
        identity: &[u8; 32],
        target: &[u8; 16],
        target_bundle_key: &[u8; 32],
    ) -> Result<()> {
        check_count(self.0.envelopes.len())?;
        let bundle_kid = kid(target_bundle_key);
        let mut sealed_to = None;
        for envelope in &self.0.envelopes {
            let header = envelope::check_at_inbox(envelope)?;
            let mut kids = header.kids();
            let (Some(recipient), None) = (kids.next(), kids.next()) else {
                return invalid("Dispatch wire 7.4.17: an envelope with more than one recipient");
            };
            if recipient == bundle_kid {
                return invalid(
                    "Dispatch wire 7.4.17: an envelope for the target's certified bundle key",
                );
            }
            if *sealed_to.get_or_insert(recipient) != recipient {
                return invalid("Dispatch wire 7.4.17: envelopes for different recipients");
            }
        }
        self.verify(identity, target)
    }

    /// Whether it holds envelopes and each is for the one-time key `handover_key` alone. A new
    /// signer that made another key since can't open the hand-over (Dispatch wire 3.12).
    pub fn is_sealed_to(&self, handover_key: &HandoverKey) -> bool {
        let recipient = kid(&handover_key.public());
        let envelopes = &self.0.envelopes;
        !envelopes.is_empty()
            && envelopes.iter().all(|envelope| {
                envelope::parse_header(envelope).is_ok_and(|header| header.kids().eq([recipient]))
            })
    }

    /// The new signer's checks 1 and 2 (Dispatch wire 3.12), refusing at the first failure:
    /// the count and the signature over its own App ID `app_id`; every envelope is for its
    /// one-time key alone, which is checked before any is opened, and opens with it; the parts,
    /// concatenated in order, parse as the records ([`SignerRecords::parse`]); and
    /// `identity_doc` lists the new signer's app. Check 3 is [`check_handover_copies`].
    ///
    /// A new signer that refuses a hand-over once an envelope has opened deletes what it
    /// received and tells the user; nothing here keeps a copy of the secret.
    ///
    /// # Errors
    ///
    /// The error of the first check that fails, its text naming the check.
    pub fn open(
        &self,
        identity: &[u8; 32],
        app_id: &[u8; 16],
        handover_key: &HandoverKey,
    ) -> Result<SignerRecords> {
        self.verify(identity, app_id)?;
        self.0.check_version()?;
        if !self.is_sealed_to(handover_key) {
            return invalid(
                "Dispatch wire 3.12 check 1: an envelope that isn't for the one-time key alone",
            );
        }
        let json = self.0.open(identity, handover_key.secret())?;
        let records = SignerRecords::parse(&json, identity)?;
        if records.identity_doc.listed_cert(app_id).is_none() {
            return invalid(
                "Dispatch wire 3.12 check 2: identity_doc doesn't list the new signer's app",
            );
        }
        Ok(records)
    }
}

/// The new signer's check 3 (Dispatch wire 3.12): neither the Dispatch's copy of
/// `identity.json` (`GET /apps` `identity`, Dispatch wire 7.4.12) nor the Homeserver's is newer
/// than the handed-over one, by version or generation, or another document at its version.
/// An abort that won fails it.
///
/// # Errors
///
/// [`Error::Invalid`] naming the copy's fault.
pub fn check_handover_copies(records: &SignerRecords, copies: &[&IdentityDoc]) -> Result<()> {
    for copy in copies {
        check_not_ahead(&records.identity_doc, copy, "Dispatch wire 3.12 check 3")?;
    }
    Ok(())
}

/// A copy is neither newer than `held`, by version or generation, nor another document at
/// its version. Documents are compared whole (Dispatch wire 2.1, "Sign once").
fn check_not_ahead(held: &IdentityDoc, copy: &IdentityDoc, section: &str) -> Result<()> {
    if copy.version() > held.version() || copy.generation() > held.generation() {
        return invalid(format!("{section}: a copy of identity.json is newer"));
    }
    if copy.version() == held.version() && copy.signed() != held.signed() {
        return invalid(format!(
            "{section}: another identity.json at the same version"
        ));
    }
    Ok(())
}

/// The App IDs the new signer, or a restored install, takes as revoked (Dispatch wire 3.12,
/// 3.13): those of `revoked_apps`, of `identity_doc`'s `removed`, and those the Dispatch's
/// `GET /apps` shows revoked or departed, each once, ascending by text.
pub fn revoked_after(records: &SignerRecords, dispatch_revoked: &[[u8; 16]]) -> Vec<[u8; 16]> {
    let all: Vec<[u8; 16]> = records
        .revoked_apps
        .iter()
        .copied()
        .chain(records.identity_doc.body().removed.iter().map(|r| r.app_id))
        .chain(dispatch_revoked.iter().copied())
        .collect();
    as_set(&all)
}

/// The new signer's first delivery (Dispatch wire 3.12), and a restore's next one (3.13):
/// `identity_doc`'s content at its version plus 1, naming `signer`, its own install's ID,
/// and the `prev` it delivers with, the document hash of `identity_doc` (Dispatch wire 7.4.2).
/// The hand-over takes effect when that delivery wins the compare-and-swap.
///
/// # Errors
///
/// [`Error::Invalid`] past the integer range, or as [`IdentityDoc::next_base`].
pub fn take_over_body(
    records: &SignerRecords,
    signer: [u8; 16],
) -> Result<(IdentityBody, [u8; 32])> {
    let mut body = records.identity_doc.next_base()?;
    body.version = body
        .version
        .checked_add(1)
        .ok_or_else(|| Error::Invalid("Dispatch wire 3.12: the version can't grow".into()))?;
    body.signer = signer;
    Ok((body, records.identity_doc.hash()))
}

/// The old signer's abort (Dispatch wire 3.12, Dispatch spec 12.8), until the hand-over takes
/// effect: `identity_doc`'s content again at its version plus 2, never plus 1, so it never
/// shares a version with the new signer's first one, and its `prev`, the document hash of
/// `identity_doc`. Both build on that hash, so exactly one wins the compare-and-swap. The
/// abort is signed once and sent again, the same bytes, after a lost answer.
///
/// # Errors
///
/// [`Error::Invalid`] past the integer range, or as [`IdentityDoc::next_base`].
pub fn abort_body(identity_doc: &IdentityDoc) -> Result<(IdentityBody, [u8; 32])> {
    let mut body = identity_doc.next_base()?;
    body.version = body
        .version
        .checked_add(2)
        .ok_or_else(|| Error::Invalid("Dispatch wire 3.12: the version can't grow".into()))?;
    Ok((body, identity_doc.hash()))
}

/// What the new signer's take-over delivery came to (Dispatch wire 3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeOver {
    /// It won the compare-and-swap, a retry of the same bytes included: the new signer is
    /// the signer. It writes its backup now (Dispatch wire 3.13).
    Effective,
    /// `409 stale_identity`: an abort, or another signer, got ahead. The new signer deletes
    /// `identity_secret` and the records it received, and tells the user.
    Cancelled,
}

impl TakeOver {
    /// Read the delivery's answer: a `2xx` makes it take effect, `409 stale_identity`
    /// cancels it, and any other answer decides nothing yet (`None`): the delivery is sent
    /// again, the same bytes.
    pub fn from_answer(status: u16, code: Option<&str>) -> Option<Self> {
        match (status, code) {
            (200..=299, _) => Some(Self::Effective),
            (409, Some("stale_identity")) => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Whether the old signer has been succeeded (Dispatch wire 3.12, Dispatch spec 12.8): a copy of
/// `identity.json` at `version` with document hash `hash`, from the Dispatch or the `current`
/// of a `409 stale_identity` that answers its abort, is newer than the handed-over version
/// and isn't one it delivered. Then it deletes the key and its records. It never takes its
/// own abort, held at the Dispatch, for the new signer's version: `delivered` holds the
/// abort's hash too.
pub fn succeeded(
    handed_over: &IdentityDoc,
    delivered: &[[u8; 32]],
    version: u64,
    hash: &[u8; 32],
) -> bool {
    version > handed_over.version() && !delivered.contains(hash)
}

/// A signer backup (Dispatch wire 3.13): the signer's records, without the identity key, sealed
/// in parts to the identity's backup key and signed, kept on the Homeserver at
/// [`super::SIGNER_BACKUP_PATH`], under `/priv`. Sealed to the backup key, it opens only for a
/// holder of the identity key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SignerBackup(SealedParts);

impl SignerBackup {
    /// Seal `records` to the backup key of `key`'s identity and sign them (Dispatch wire 3.13).
    /// `records` holds the newest version the signer signed, and its `prev`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `records` are of another identity or need more than [`MAX_HANDOVER_ENVELOPES`]
    /// envelopes; [`Error::Crypto`] as [`envelope::seal`].
    pub fn seal(key: &IdentityKey, records: &SignerRecords) -> Result<Self> {
        if records.key.public() != key.public() {
            return invalid("Dispatch wire 3.13: the records are of another identity");
        }
        let json = records.to_backup_json()?;
        SealedParts::seal(key, None, &Recipient::new(key.backup_public()), &json).map(Self)
    }

    /// Seal the given parts, in order, to the identity's backup key with fixed randomness per
    /// part, and sign them, to rebuild the shared vectors. Test builds only.
    ///
    /// # Errors
    ///
    /// As [`SignerBackup::seal`].
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_parts_with(
        key: &IdentityKey,
        parts: &[&[u8]],
        randomness: &[envelope::FixedRandomness],
    ) -> Result<Self> {
        SealedParts::seal_with(
            key,
            None,
            &Recipient::new(key.backup_public()),
            parts,
            randomness,
        )
        .map(Self)
    }

    /// A backup from its envelopes and signature, as it is read from the Homeserver.
    pub fn from_parts(envelopes: Vec<Vec<u8>>, sig: [u8; 64]) -> Self {
        Self(SealedParts { envelopes, sig })
    }

    /// The envelopes, in order.
    pub fn envelopes(&self) -> &[Vec<u8>] {
        &self.0.envelopes
    }

    /// The identity key's signature.
    pub fn sig(&self) -> [u8; 64] {
        self.0.sig
    }

    /// The count and the signature: 1 to 128 envelopes, and `sig` verifies with the identity
    /// key over their number and their bytes, in order.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a count outside 1 to 128, [`Error::Signature`] for a signature
    /// that doesn't verify.
    pub fn verify(&self, identity: &[u8; 32]) -> Result<()> {
        self.0.verify(identity, None)
    }

    /// Open the backup with the identity key, as a restore checks it (Dispatch wire 3.13
    /// "Restoring"): a new signer's checks 1 and 2 with the backup's label, fields and
    /// plaintext ([`SignerRecords::parse_backup`]) and the backup key derived from `key`,
    /// without asking that `identity_doc` list an app of the restoring install's own. The
    /// records hold `key`. Check 3 is [`check_restore_copies`].
    ///
    /// # Errors
    ///
    /// The error of the first check that fails.
    pub fn open(&self, key: &IdentityKey) -> Result<SignerRecords> {
        let identity = key.public();
        self.verify(&identity)?;
        self.0.check_version()?;
        let secret = Zeroizing::new(key.backup_secret());
        let json = self.0.open(&identity, &secret)?;
        SignerRecords::parse_backup(&json, key)
    }
}

/// Where a restore starts (Dispatch wire 3.13, check 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreStart {
    /// The Dispatch holds `identity_doc` itself: the install delivers the next version.
    AtBackup,
    /// The Dispatch holds the version whose document hash is `prev`, or no copy under a backup
    /// of the account's first document: the signer stopped between writing the backup and
    /// delivering, so the restore delivers `identity_doc` first, then the next version.
    DeliverBackupFirst,
}

/// A restore's check 3 (Dispatch wire 3.13): the Dispatch's copy (`GET /apps` `identity`) is
/// `identity_doc` itself, or the version whose document hash is `prev`; a Dispatch with no
/// copy counts as at `prev` only when the backup has none; and the Homeserver's copy is
/// neither newer than `identity_doc` nor another one at its version. Any other copy makes
/// the backup stale.
///
/// # Errors
///
/// [`Error::Invalid`] naming why the restore is refused.
pub fn check_restore_copies(
    records: &SignerRecords,
    dispatch_copy: Option<&IdentityDoc>,
    homeserver_copy: Option<&IdentityDoc>,
) -> Result<RestoreStart> {
    let start = match dispatch_copy {
        Some(copy) if copy.signed() == records.identity_doc.signed() => RestoreStart::AtBackup,
        Some(copy) if records.prev == Some(copy.hash()) => RestoreStart::DeliverBackupFirst,
        Some(_) => {
            return invalid(
                "Dispatch wire 3.13 check 3: the Dispatch holds neither the backup's version nor the one it builds on",
            );
        }
        None if records.prev.is_none() => RestoreStart::DeliverBackupFirst,
        None => {
            return invalid(
                "Dispatch wire 3.13 check 3: the Dispatch holds no copy, and the backup builds on one",
            );
        }
    };
    if let Some(copy) = homeserver_copy {
        check_not_ahead(&records.identity_doc, copy, "Dispatch wire 3.13 check 3")?;
    }
    Ok(start)
}

/// Whether a backup found before writing shows that another install has taken over (Dispatch
/// wire 3.13 "Another install's backup"): it names another install than `own_signer`, at or
/// past `own_newest`, the newest version a service accepted from this signer, which built on
/// `own_prev`. Then the signer writes nothing and refuses this and every later signing call.
/// With no such version yet, any other install's backup shows it.
///
/// `own_created` is the creation of the account `own_newest` was accepted at. Within that one
/// account neither the generation nor the version goes back (Dispatch wire 3.3). Of two accounts
/// at one service the one created later is the later one, whatever their versions: a service
/// creates an account of an identity only after the one before is gone (Dispatch wire 7.3,
/// Table 3), and its versions can start again at 1. Between two services, or without
/// `own_created`, the generation comes first, as in Dispatch spec 12.8: a provider loss declared
/// elsewhere can start below the newest version of the generation lost.
///
/// The exception is a losing delivery's backup: one that builds on `own_prev` too and isn't
/// `own_newest` itself, whatever its version. The service accepted this signer's version on
/// that `prev`, so it accepted no other document there; this signer's write replaces it. A
/// take-over builds on the version the service held, or a later one, never on `own_prev`.
/// Two first versions build on none: they name the same account when its origin and its
/// creation, `own_created` for `own_newest`, are the same.
pub fn taken_over(
    found: &SignerRecords,
    own_signer: &[u8; 16],
    own_newest: Option<&IdentityDoc>,
    own_prev: Option<[u8; 32]>,
    own_created: Option<u64>,
) -> bool {
    backup_taken_over(
        &found.identity_doc,
        found.prev,
        found.account_created,
        own_signer,
        own_newest,
        own_prev,
        own_created,
    )
}

/// [`taken_over`] for a backup's document `doc`, the `prev` it built on and its account's
/// creation `created`, as a signer keeps them once it has dropped the records' key.
pub fn backup_taken_over(
    doc: &IdentityDoc,
    prev: Option<[u8; 32]>,
    created: u64,
    own_signer: &[u8; 16],
    own_newest: Option<&IdentityDoc>,
    own_prev: Option<[u8; 32]>,
    own_created: Option<u64>,
) -> bool {
    if &doc.body().signer == own_signer {
        return false;
    }
    let Some(mark) = own_newest else {
        return true;
    };
    // Of the documents that build on none, only version 1 is a first version: a provider
    // loss's starts a later generation, which the account can still take.
    let first = |doc: &IdentityDoc| (doc.generation(), doc.version()) == (1, 1);
    let same_service = doc.inbox().url == mark.inbox().url;
    let same_base = prev == own_prev
        && (prev.is_some()
            || first(doc) && first(mark) && same_service && own_created == Some(created));
    let losing = same_base && doc.signed() != mark.signed();
    let past = match own_created.filter(|_| same_service) {
        Some(own) if own == created => {
            doc.generation() >= mark.generation() && doc.version() >= mark.version()
        }
        Some(own) => created > own,
        None => (doc.generation(), doc.version()) >= (mark.generation(), mark.version()),
    };
    !losing && past
}

/// Whether a verified backup's document `doc` built on `prev` proves a conflicting hand-over
/// outcome against a mark that is itself a hand-over's take-over or abort built on `own_prev`
/// (Dispatch spec 12.8; Dispatch wire 3.12, 3.13): another install's verified backup built on
/// the same handed-over document (`prev == own_prev`, at any version, whether higher, equal or
/// lower than the mark) is never a losing delivery, because neither a take-over nor an abort
/// writes a backup before winning at the Dispatch.
pub fn backup_handover_conflict(
    doc: &IdentityDoc,
    prev: Option<[u8; 32]>,
    own_signer: &[u8; 16],
    own_newest: Option<&IdentityDoc>,
    own_prev: Option<[u8; 32]>,
) -> bool {
    if &doc.body().signer == own_signer {
        return false;
    }
    let Some(mark) = own_newest else {
        return false;
    };
    prev.is_some() && prev == own_prev && doc.signed() != mark.signed()
}

/// A delivery of a new `identity.json` version, by when it writes the backup (Dispatch wire
/// 3.13 "When it is written").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryKind {
    /// An ordinary new version.
    NewVersion,
    /// A new signer's first version after a hand-over.
    TakeOver,
    /// A restored install's deliveries.
    Restore,
    /// An old signer's abort.
    Abort,
}

impl DeliveryKind {
    /// Whether the backup is written before the delivery, holding its version, so it is
    /// never behind the Dispatch's copy and a write that fails stops the delivery; otherwise,
    /// for the deliveries that race another signer, once the delivery has won, so one that
    /// loses never overwrites the winner's backup.
    pub fn backup_before(self) -> bool {
        matches!(self, Self::NewVersion)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn test_handover_count_takes_one_to_128_envelopes() {
        assert!(check_count(1).is_ok());
        assert!(check_count(MAX_HANDOVER_ENVELOPES).is_ok());
        assert_eq!(MAX_HANDOVER_ENVELOPES, 128);
        assert!(check_count(0).is_err());
        assert!(check_count(MAX_HANDOVER_ENVELOPES + 1).is_err());
    }
    use crate::keys::{AppKeys, ReceiveKey};
    use crate::records::fixtures::{
        app, cert, cert_body_for, handover_key, handover_request, identity, other_app,
    };
    use crate::records::{
        IdentityPolicy, Inbox, ListedApp, MAX_CLIENT_ID_LEN, RemovedApp, RenewedCert,
    };

    fn certs() -> (AppCert, AppCert) {
        let mine = cert(&["scope-a"]);
        let other = AppCert::issue(&identity(), cert_body_for(&other_app(), &["scope-a"])).unwrap();
        (mine, other)
    }

    fn doc(version: u64, listed: &[&AppCert]) -> IdentityDoc {
        let mut body = IdentityBody::first(
            identity().public(),
            [1; 16],
            Inbox::new("https://inbox.example", [5; 32]),
            IdentityPolicy::default(),
        );
        body.version = version;
        for cert in listed {
            body.apps.push(ListedApp {
                app_id: cert.app_id(),
                cert: cert.hash(),
            });
        }
        body.removed.push(RemovedApp {
            app_id: [3; 16],
            distrust_from: 1,
        });
        IdentityDoc::sign(&identity(), body).unwrap()
    }

    fn client(cert: &AppCert, client_id: &str) -> AppClient {
        AppClient {
            app_id: cert.app_id(),
            client_id: client_id.into(),
        }
    }

    fn records(prev: Option<[u8; 32]>) -> SignerRecords {
        let (mine, other) = certs();
        let d = doc(3, &[&mine, &other]);
        let part = StoredPart {
            app_id: other.app_id(),
            first_epoch: 1,
            last_epoch: 1,
            cert: other.hash(),
        };
        let stray = StoredPart {
            cert: [9; 32],
            ..part
        };
        SignerRecords::new(
            identity(),
            d,
            1_767_225_600_123,
            &[[2; 16], [1; 16], [2; 16]],
            &[other.clone(), mine.clone(), other],
            Limits::default(),
            &[part, stray, part],
            prev,
        )
        .unwrap()
        .with_clients(&[client(&certs().0, "app.example")])
    }

    #[test]
    fn test_signer_records_creation_keeps_original_document_binding() {
        let r = records(Some([4; 32]));
        assert_eq!(r.account_created(), 1_767_225_600_123);
        for backup in [false, true] {
            let bytes = if backup {
                r.to_backup_json().unwrap()
            } else {
                r.to_json().unwrap()
            };
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["account_created"], "2026-01-01T00:00:00.123Z");
            let read = if backup {
                SignerRecords::parse_backup(&bytes, &identity()).unwrap()
            } else {
                SignerRecords::parse(&bytes, &identity().public()).unwrap()
            };
            assert_eq!(read.account_created(), r.account_created());
            assert_eq!(read.identity_doc().hash(), r.identity_doc().hash());
            assert_eq!(read.identity_doc().inbox(), r.identity_doc().inbox());
        }
        let sealed = SignerBackup::seal(&identity(), &r).unwrap();
        let opened = sealed.open(&identity()).unwrap();
        assert_eq!(opened.account_created(), r.account_created());
        assert_eq!(opened.identity_doc().hash(), r.identity_doc().hash());
    }

    /// The plaintext of a backup or a hand-over of [`records`], edited, as each reads.
    fn read_edited(backup: bool, edit: &dyn Fn(&mut Value)) -> Result<SignerRecords> {
        let r = records(Some([4; 32]));
        let json = if backup {
            r.to_backup_json().unwrap()
        } else {
            r.to_json().unwrap()
        };
        let mut value: Value = serde_json::from_slice(&json).unwrap();
        edit(&mut value);
        let json = serde_json::to_vec(&value).unwrap();
        if backup {
            SignerRecords::parse_backup(&json, &identity())
        } else {
            SignerRecords::parse(&json, &identity().public())
        }
    }

    #[test]
    fn test_signer_records_of_a_later_version_are_told_from_unreadable_ones() {
        let later: [&dyn Fn(&mut Value); 9] = [
            &|v| v["v"] = 2.into(),
            // `v` comes before every other member, whatever a later version made of them.
            &|v| *v = serde_json::json!({ "v": 3, "kind": 1, "identity_secret": [2] }),
            &|v| v["later_member"] = 1.into(),
            &|v| v["later_member"] = Value::Null,
            &|v| v["limits"]["later_member"] = 1.into(),
            &|v| v["bundle_parts"][0]["later_member"] = 1.into(),
            &|v| v["clients"][0]["later_member"] = 1.into(),
            &|v| v["certs"][0]["later_member"] = 1.into(),
            &|v| {
                let json = doc(3, &[&certs().0]).body().to_json().unwrap();
                let mut body: Value = serde_json::from_slice(&json).unwrap();
                body["later_member"] = 1.into();
                let body = serde_json::to_vec(&body).unwrap();
                let signed = identity().sign_doc(labels::sig::IDENTITY, &[], body);
                v["identity_doc"] = serde_json::to_value(signed).unwrap();
            },
        ];
        let damaged: [&dyn Fn(&mut Value); 5] = [
            &|v| v["v"] = 0.into(),
            &|v| v["v"] = "2".into(),
            &|v| *v = Value::from(2),
            &|v| {
                v.as_object_mut().unwrap().remove("v");
            },
            &|v| v["limits"] = 1.into(),
        ];
        for backup in [false, true] {
            assert!(read_edited(backup, &|_| {}).is_ok());
            for (nth, edit) in later.iter().enumerate() {
                let read = read_edited(backup, *edit);
                assert!(
                    matches!(read, Err(Error::LaterVersion(_))),
                    "{backup} {nth}"
                );
            }
            for (nth, edit) in damaged.iter().enumerate() {
                let error = read_edited(backup, *edit).unwrap_err();
                assert!(
                    !matches!(error, Error::LaterVersion(_)),
                    "{backup} {nth}: {error}"
                );
            }
        }
        // A backup holds no identity secret (Dispatch wire 3.13), so any value is a member this
        // version doesn't read. A hand-over's is read: a value of another type is damage.
        for secret in [
            Value::Null,
            1.into(),
            serde_json::json!({}),
            serde_json::json!([]),
            b64(&identity().secret_bytes()).into(),
        ] {
            let edit = |v: &mut Value| v["identity_secret"] = secret.clone();
            let read = read_edited(true, &edit);
            assert!(matches!(read, Err(Error::LaterVersion(_))), "{read:?}");
            if !secret.is_string() {
                let read = read_edited(false, &edit);
                assert!(matches!(read, Err(Error::Invalid(_))), "{read:?}");
            }
        }
        // The other way round for `prev`, which only a backup has.
        for prev in [Value::Null, 1.into(), b64(&[4; 32]).into()] {
            let edit = |v: &mut Value| v["prev"] = prev.clone();
            let read = read_edited(false, &edit);
            assert!(matches!(read, Err(Error::LaterVersion(_))), "{read:?}");
        }
        let read = read_edited(true, &|v| v["prev"] = 1.into());
        assert!(matches!(read, Err(Error::Invalid(_))), "{read:?}");
    }

    #[test]
    fn test_signer_records_in_a_later_envelope_need_the_signature() {
        let key = identity();
        let backup = SignerBackup::seal(&key, &records(None)).unwrap();
        // Byte 4 is the version and byte 5 the suite (Dispatch wire 4.1).
        for at in [4, 5] {
            let mut envelopes = backup.envelopes().to_vec();
            envelopes[0][at] = 2;
            // Signed so by the identity key, it is a later version's; altered, a damaged one.
            let later = SignerBackup(SealedParts::signed(&key, None, envelopes.clone()));
            assert!(matches!(later.open(&key), Err(Error::LaterVersion(_))));
            let altered = SignerBackup::from_parts(envelopes, backup.sig());
            assert!(matches!(altered.open(&key), Err(Error::Signature(_))));
        }
    }

    #[test]
    fn test_signer_records_creation_is_required() {
        for backup in [false, true] {
            let r = records(None);
            let bytes = if backup {
                r.to_backup_json().unwrap()
            } else {
                r.to_json().unwrap()
            };
            let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            value.as_object_mut().unwrap().remove("account_created");
            let bytes = serde_json::to_vec(&value).unwrap();
            let read = if backup {
                SignerRecords::parse_backup(&bytes, &identity())
            } else {
                SignerRecords::parse(&bytes, &identity().public())
            };
            assert!(read.is_err());
        }
    }

    #[test]
    fn test_signer_records_creation_cannot_be_null() {
        for backup in [false, true] {
            let r = records(None);
            let bytes = if backup {
                r.to_backup_json().unwrap()
            } else {
                r.to_json().unwrap()
            };
            let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            value["account_created"] = serde_json::Value::Null;
            let bytes = serde_json::to_vec(&value).unwrap();
            let read = if backup {
                SignerRecords::parse_backup(&bytes, &identity())
            } else {
                SignerRecords::parse(&bytes, &identity().public())
            };
            assert!(read.is_err());
        }
    }

    #[test]
    fn test_signer_records_creation_requires_canonical_milliseconds() {
        let r = records(None);
        for created in [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.123+00:00",
            "2026-01-01T00:00:00.12Z",
            "2026-13-01T00:00:00.123Z",
        ] {
            let mut value: serde_json::Value =
                serde_json::from_slice(&r.to_backup_json().unwrap()).unwrap();
            value["account_created"] = created.into();
            assert!(
                SignerRecords::parse_backup(&serde_json::to_vec(&value).unwrap(), &identity())
                    .is_err()
            );
        }
        assert!(
            SignerRecords::new(
                identity(),
                r.identity_doc().clone(),
                crate::time::MAX_TIME_MS + 1,
                &[],
                r.certs(),
                Limits::default(),
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn test_handover_records_carry_an_earlier_time_for_a_removed_app() {
        // For an app the document removes, an entry is kept only when its time is earlier
        // than the `removed` entry's, and only for a revoked App ID (Dispatch wire 3.12).
        let (mine, _) = certs();
        let entry = |byte: u8, distrust_from: u64| RemovedApp {
            app_id: [byte; 16],
            distrust_from,
        };
        let mut body = doc(3, &[&mine]).body().clone();
        body.removed = vec![entry(1, 7), entry(2, 7), entry(3, 7)];
        let d = IdentityDoc::sign(&identity(), body).unwrap();
        let r = SignerRecords::new(
            identity(),
            d,
            1_767_225_600_123,
            &[[1; 16], [2; 16]],
            std::slice::from_ref(&mine),
            Limits::default(),
            &[],
            None,
        )
        .unwrap()
        .with_pending_distrust(&[entry(1, 6), entry(2, 7), entry(3, 6)]);
        assert_eq!(r.pending_distrust(), &[entry(1, 6)]);
        let json = r.to_json().unwrap();
        let back = SignerRecords::parse(&json, &identity().public()).unwrap();
        assert_eq!(back.pending_distrust(), &[entry(1, 6)]);
    }

    #[test]
    fn test_handover_records_carry_the_pending_distrust_of_listed_revocations() {
        // Kept for a revoked App ID the document still lists, written only when there is one,
        // and records without the member read as before (Dispatch wire 3.12).
        let (mine, other) = certs();
        let d = doc(3, &[&mine, &other]);
        let picked = |app_id: [u8; 16]| RemovedApp {
            app_id,
            distrust_from: 7,
        };
        let r = SignerRecords::new(
            identity(),
            d,
            1_767_225_600_123,
            &[other.app_id(), [1; 16]],
            &[mine.clone(), other.clone()],
            Limits::default(),
            &[],
            None,
        )
        .unwrap()
        .with_pending_distrust(&[
            picked(other.app_id()),
            picked([1; 16]),
            picked(mine.app_id()),
            picked(other.app_id()),
        ]);
        assert_eq!(r.pending_distrust(), &[picked(other.app_id())]);
        // The entry's size the bound counts (Dispatch wire 3.12).
        assert_eq!(
            serde_json::to_vec(&picked(other.app_id())).unwrap().len(),
            82
        );
        let json = r.to_json().unwrap();
        assert!(
            std::str::from_utf8(&json)
                .unwrap()
                .contains(r#","pending_distrust":["#)
        );
        let back = SignerRecords::parse(&json, &identity().public()).unwrap();
        assert_eq!(back.pending_distrust(), r.pending_distrust());
        let older = records(None).to_json().unwrap();
        assert!(
            !std::str::from_utf8(&older)
                .unwrap()
                .contains("pending_distrust")
        );
        let read = SignerRecords::parse(&older, &identity().public()).unwrap();
        assert!(read.pending_distrust().is_empty());
    }

    #[test]
    fn test_handover_records_carry_the_client_ids_of_listed_apps() {
        // One for each listed app, ascending by App ID text; an entry for another app, a
        // repeated one and one without a client ID's length count for nothing, for a writer and
        // a reader alike (Dispatch wire 3.12 `clients`).
        let (mine, other) = certs();
        let unlisted = AppClient {
            app_id: [1; 16],
            client_id: "removed.example".into(),
        };
        let longest = "\u{1}".repeat(MAX_CLIENT_ID_LEN);
        let given = [
            client(&other, ""),
            client(&other, &format!("{longest}x")),
            client(&other, &longest),
            unlisted,
            client(&mine, "tasks.example"),
            client(&mine, "another.example"),
        ];
        let mut expected = vec![client(&other, &longest), client(&mine, "tasks.example")];
        expected.sort_by_key(|client| zbase32_encode(&client.app_id));
        let r = records(Some([4; 32])).with_clients(&given);
        assert_eq!(r.clients(), expected);
        for backup in [false, true] {
            let read = read_edited(backup, &|v| {
                v["clients"] = serde_json::to_value(&given).unwrap();
            });
            assert_eq!(read.unwrap().clients(), expected, "{backup}");
            // The member is always there, also with nothing to say.
            let none = read_edited(backup, &|v| v["clients"] = Value::Array(Vec::new()));
            let none = none.unwrap();
            assert!(none.clients().is_empty(), "{backup}");
            let json = none.to_json().unwrap();
            let text = std::str::from_utf8(&json).unwrap();
            assert!(text.contains(r#","clients":[]"#), "{backup}");
            let missing = read_edited(backup, &|v| {
                v.as_object_mut().unwrap().remove("clients");
            });
            assert!(matches!(missing, Err(Error::Invalid(_))), "{backup}");
        }
        // The entry's size the bound counts (Dispatch wire 3.12).
        let largest = serde_json::to_vec(&client(&other, &longest)).unwrap();
        assert_eq!(largest.len(), 1_572);
    }

    #[test]
    fn test_handover_records_round_trip_in_table_order() {
        let r = records(None);
        assert_eq!(r.certs().len(), 2, "each referenced certificate once");
        assert_eq!(r.bundle_parts().len(), 1, "listed and once");
        assert_eq!(r.revoked_apps().len(), 2);
        let json = r.to_json().unwrap();
        let text = std::str::from_utf8(&json).unwrap();
        assert!(text.starts_with(r#"{"v":1,"kind":"pubky-dispatch.signer_handover","identity":""#));
        assert!(text.contains(r#","identity_secret":""#));
        assert!(text.contains(r#","limits":{"app_limit":32,"#));
        assert!(!text.contains("prev"));
        let back = SignerRecords::parse(&json, &identity().public()).unwrap();
        assert_eq!(*back.to_json().unwrap(), *json);
        assert!(!format!("{back:?}").contains(&b64(&identity().secret_bytes())));

        // `prev` is a backup's only (Dispatch wire 3.12).
        assert_eq!(records(Some([4; 32])).to_json().unwrap(), json);
    }

    #[test]
    fn test_handover_records_refuse_each_check() {
        let good: serde_json::Value =
            serde_json::from_slice(&records(None).to_json().unwrap()).unwrap();
        let refuse = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good.clone();
            change(&mut v);
            SignerRecords::parse(&serde_json::to_vec(&v).unwrap(), &identity().public())
                .unwrap_err()
                .to_string()
        };
        assert!(refuse(&|v| v["v"] = 2.into()).contains("check 1"));
        assert!(refuse(&|v| v["kind"] = "other.kind".into()).contains("check 1"));
        let stranger = IdentityKey::from_secret([9; 32]);
        assert!(refuse(&|v| v["identity"] = stranger.id().into()).contains("check 1"));
        assert!(refuse(&|v| v["identity_secret"] = b64(&[9; 32]).into()).contains("check 1"));
        let other_doc = serde_json::to_value(doc(4, &[]).signed()).unwrap();
        // A document listing an app whose certificate isn't among certs.
        let (mine, _) = certs();
        let unknown = AppCert::issue(
            &identity(),
            crate::records::fixtures::cert_body(&["scope-b"]),
        )
        .unwrap();
        let listing_unknown = serde_json::to_value(doc(3, &[&unknown]).signed()).unwrap();
        assert!(refuse(&|v| v["identity_doc"] = listing_unknown.clone()).contains("check 2"));
        let mut forged = good["identity_doc"].clone();
        forged["sig"] = b64(&[0; 64]).into();
        assert!(refuse(&|v| v["identity_doc"] = forged.clone()).contains("check 2"));
        let mut bad_cert = good["certs"][0].clone();
        bad_cert["sig"] = b64(&[0; 64]).into();
        assert!(refuse(&|v| v["certs"][0] = bad_cert.clone()).contains("check 2"));
        // A malformed bundle part, an unreferenced certificate and a document without apps
        // are dropped, not refused.
        let mut v = good.clone();
        v["bundle_parts"][0]["first_epoch"] = 0.into();
        let r =
            SignerRecords::parse(&serde_json::to_vec(&v).unwrap(), &identity().public()).unwrap();
        assert!(r.bundle_parts().is_empty());
        let mut bad_range = r.bundle_parts().to_vec();
        bad_range.push(StoredPart {
            app_id: certs().0.app_id(),
            first_epoch: 2,
            last_epoch: 1,
            cert: certs().0.hash(),
        });
        let d = doc(3, &[&certs().0]);
        assert!(
            SignerRecords::new(
                identity(),
                d,
                1_767_225_600_123,
                &[],
                &[certs().0],
                Limits::default(),
                &bad_range,
                None
            )
            .is_err()
        );
        let mut v = good.clone();
        v["certs"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::to_value(unknown.signed()).unwrap());
        let r =
            SignerRecords::parse(&serde_json::to_vec(&v).unwrap(), &identity().public()).unwrap();
        assert_eq!(r.certs().len(), 2);
        let mut v = good.clone();
        v["identity_doc"] = other_doc;
        SignerRecords::parse(&serde_json::to_vec(&v).unwrap(), &identity().public()).unwrap();
        // The writer refuses certificates it doesn't hold.
        assert!(
            SignerRecords::new(
                identity(),
                doc(3, &[&mine]),
                1_767_225_600_123,
                &[],
                &[],
                Limits::default(),
                &[],
                None
            )
            .is_err()
        );
        let too_many = vec![
            StoredPart {
                app_id: mine.app_id(),
                first_epoch: 1,
                last_epoch: 1,
                cert: mine.hash()
            };
            MAX_BUNDLE_PARTS + 1
        ];
        assert!(
            SignerRecords::new(
                identity(),
                doc(3, &[&mine]),
                1_767_225_600_123,
                &[],
                std::slice::from_ref(&mine),
                Limits::default(),
                &too_many,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn test_handover_seal_opens_with_the_one_time_key_only() {
        let (mine, other) = certs();
        let r = records(None);
        let handover = SignerHandover::seal(&identity(), &handover_request(&app()), &r).unwrap();
        assert_eq!(handover.envelopes().len(), 1);
        let id = identity().public();
        let opened = handover.open(&id, &mine.app_id(), &handover_key()).unwrap();
        assert_eq!(*opened.to_json().unwrap(), *r.to_json().unwrap());
        // Not for another App ID, nor with the app's bundle secret, a receive key or another
        // one-time key.
        assert!(matches!(
            handover.open(&id, &other.app_id(), &handover_key()),
            Err(Error::Signature(_))
        ));
        let receive = ReceiveKey::generate(1).unwrap();
        for secret in [app().bundle_secret(), receive.secret(), [7; 32]] {
            let key = HandoverKey::from_secret(secret);
            let error = handover.open(&id, &mine.app_id(), &key).unwrap_err();
            assert!(error.to_string().contains("check 1"), "{error}");
            assert!(!handover.is_sealed_to(&key));
        }
        assert!(handover.is_sealed_to(&handover_key()));
        // Its JSON round-trips.
        let text = serde_json::to_string(&handover).unwrap();
        assert!(text.starts_with(r#"{"envelopes":[""#));
        assert_eq!(
            serde_json::from_str::<SignerHandover>(&text).unwrap(),
            handover
        );
    }

    #[test]
    fn test_handover_seals_only_as_a_listed_apps_request_asks() {
        let (mine, other) = certs();
        let r = records(None);
        let refused = |request: &AppRequest, records: &SignerRecords| {
            SignerHandover::seal(&identity(), request, records)
                .unwrap_err()
                .to_string()
        };
        // A request that asks for no hand-over.
        let mut body = handover_request(&app()).body().clone();
        body.handover_key = None;
        let plain = AppRequest::sign(&app(), body).unwrap();
        assert!(refused(&plain, &r).contains("names no handover_key"));
        // The listed App ID with another bundle key, and an app that isn't listed.
        let rekeyed = AppKeys::from_secrets([2; 32], other_app().bundle_secret());
        assert_eq!(rekeyed.app_id_bytes(), mine.app_id());
        let stranger = AppKeys::from_secrets([9; 32], [9; 32]);
        for keys in [rekeyed, stranger] {
            let error = refused(&handover_request(&keys), &r);
            assert!(error.contains("isn't a current app"), "{error}");
        }
        // The other listed app's request is sealed to that app.
        let request = handover_request(&other_app());
        let handover = SignerHandover::seal(&identity(), &request, &r).unwrap();
        handover
            .verify(&identity().public(), &other.app_id())
            .unwrap();
    }

    #[test]
    fn test_handover_check_stored_takes_one_recipient_that_is_not_the_bundle_key() {
        let (mine, other) = certs();
        let id = identity().public();
        let (target, bundle_key) = (mine.app_id(), mine.bundle_key());
        let seal = |recipients: &[Recipient]| {
            let part = envelope::frame(b"{}").unwrap();
            envelope::seal(&id, recipients, &part, false).unwrap()
        };
        let signed =
            |envelopes| SignerHandover(SealedParts::signed(&identity(), Some(&target), envelopes));
        let one_time = Recipient::new(handover_key().public());
        let another = Recipient::new([9; 32]);
        let bundle = Recipient::new(bundle_key);
        let good = signed(vec![seal(&[one_time]), seal(&[one_time])]);
        good.check_stored(&id, &target, &bundle_key).unwrap();
        assert!(matches!(
            good.check_stored(&id, &other.app_id(), &other.bundle_key()),
            Err(Error::Signature(_))
        ));
        for (envelopes, rule) in [
            (
                vec![seal(&[one_time]), seal(&[bundle])],
                "the target's certified bundle key",
            ),
            (vec![seal(&[one_time, another])], "more than one recipient"),
            (
                vec![seal(&[one_time]), seal(&[another])],
                "different recipients",
            ),
        ] {
            let error = signed(envelopes)
                .check_stored(&id, &target, &bundle_key)
                .unwrap_err();
            assert!(error.to_string().contains(rule), "{error}");
        }
    }

    #[test]
    fn test_handover_open_refuses_an_envelope_another_key_opens_too() {
        let (mine, _) = certs();
        let id = identity().public();
        let target = mine.app_id();
        let json = records(None).to_json().unwrap();
        let part = envelope::frame(&json).unwrap();
        let one_time = Recipient::new(handover_key().public());
        let signed_for = |recipients: &[Recipient]| {
            let envelopes = vec![envelope::seal(&id, recipients, &part, false).unwrap()];
            SignerHandover(SealedParts::signed(&identity(), Some(&target), envelopes))
        };
        signed_for(&[one_time])
            .open(&id, &target, &handover_key())
            .unwrap();
        // Refused before anything is opened: the body doesn't decrypt either.
        let mut envelope =
            signed_for(&[one_time, Recipient::new(mine.bundle_key())]).envelopes()[0].clone();
        *envelope.last_mut().unwrap() ^= 1;
        let two = SignerHandover(SealedParts::signed(
            &identity(),
            Some(&target),
            vec![envelope],
        ));
        let error = two.open(&id, &target, &handover_key()).unwrap_err();
        assert!(
            error.to_string().contains("for the one-time key alone"),
            "{error}"
        );
    }

    #[test]
    fn test_handover_is_sealed_to_a_key_by_its_recipients_only() {
        let one_time = Recipient::new(handover_key().public());
        let part = envelope::frame(b"{}").unwrap();
        let id = identity().public();
        let good = envelope::seal(&id, &[one_time], &part, false).unwrap();
        let mut longer = good.clone();
        longer.push(0);
        assert!(envelope::check_at_inbox(&longer).is_err());
        let sealed = |envelopes| {
            SignerHandover::from_parts(envelopes, [0; 64]).is_sealed_to(&handover_key())
        };
        assert!(sealed(vec![good.clone()]));
        assert!(sealed(vec![good.clone(), longer]));
        assert!(!sealed(vec![good, b"PDI1".to_vec()]));
        assert!(!sealed(Vec::new()));
    }

    #[test]
    fn test_handover_signature_binds_count_and_order() {
        let (mine, _) = certs();
        let r = records(None);
        let json = r.to_json().unwrap();
        let (a, b) = json.split_at(json.len() / 2);
        let fixed = |n: u8| envelope::FixedRandomness {
            content_key: [n; 32],
            nonce: [n; 24],
            ikm_e: [n.wrapping_add(1); 32],
        };
        let one_time = handover_key();
        let key = one_time.public();
        let target = mine.app_id();
        let h = SignerHandover::seal_parts_with(
            &identity(),
            &target,
            &key,
            &[a, b],
            &[fixed(1), fixed(2)],
        )
        .unwrap();
        let id = identity().public();
        h.open(&id, &target, &one_time).unwrap();
        let envs = h.envelopes().to_vec();
        let swapped = SignerHandover::from_parts(vec![envs[1].clone(), envs[0].clone()], h.sig());
        let missing = SignerHandover::from_parts(vec![envs[0].clone()], h.sig());
        for bad in [swapped, missing] {
            let error = bad.open(&id, &target, &one_time).unwrap_err();
            assert!(matches!(error, Error::Signature(_)), "{error}");
            assert!(error.to_string().contains("check 1"));
        }
        assert!(
            SignerHandover::from_parts(vec![], h.sig())
                .open(&id, &target, &one_time)
                .is_err()
        );
        let err =
            SignerHandover::from_parts(vec![envs[0].clone(); MAX_HANDOVER_ENVELOPES + 1], h.sig())
                .verify(&id, &target)
                .unwrap_err();
        assert!(
            matches!(err, Error::Invalid(ref msg) if msg.contains("1 to 128 envelopes")),
            "{err}"
        );
        // Parts that don't parse once joined, under a valid signature.
        let half =
            SignerHandover::seal_parts_with(&identity(), &target, &key, &[a], &[fixed(3)]).unwrap();
        assert!(
            half.open(&id, &target, &one_time)
                .unwrap_err()
                .to_string()
                .contains("check 1")
        );
        assert!(
            SignerHandover::seal_parts_with(&identity(), &target, &key, &[a, b], &[fixed(1)])
                .is_err()
        );
    }

    #[test]
    fn test_handover_copies_and_revoked() {
        let r = records(None);
        let held = r.identity_doc().clone();
        check_handover_copies(&r, &[&held]).unwrap();
        let (mine, other) = certs();
        let older = doc(2, &[&mine]);
        check_handover_copies(&r, &[&older]).unwrap();
        let newer = doc(4, &[&mine, &other]);
        assert!(check_handover_copies(&r, &[&older, &newer]).is_err());
        let beside = doc(3, &[&mine]);
        assert!(check_handover_copies(&r, &[&beside]).is_err());
        let mut later_generation = held.body().clone();
        later_generation.version = 2;
        later_generation.generation = 2;
        let later_generation = IdentityDoc::sign(&identity(), later_generation).unwrap();
        assert!(check_handover_copies(&r, &[&later_generation]).is_err());

        let revoked = revoked_after(&r, &[[1; 16], [7; 16]]);
        let expected = as_set(&[[1; 16], [2; 16], [3; 16], [7; 16]]);
        assert_eq!(revoked, expected);
    }

    #[test]
    fn test_handover_take_over_and_abort_versions() {
        let r = records(None);
        let (body, prev) = take_over_body(&r, [8; 16]).unwrap();
        assert_eq!(body.version, 4);
        assert_eq!(body.signer, [8; 16]);
        assert_eq!(prev, r.identity_doc().hash());
        let (abort, prev) = abort_body(r.identity_doc()).unwrap();
        assert_eq!(abort.version, 5);
        assert_eq!(abort.signer, r.identity_doc().body().signer);
        assert_eq!(prev, r.identity_doc().hash());
        let mut end = r.identity_doc().body().clone();
        end.version = u64::MAX - 1;
        let end = IdentityDoc::sign(&identity(), end).unwrap();
        assert!(abort_body(&end).is_err());

        assert_eq!(TakeOver::from_answer(200, None), Some(TakeOver::Effective));
        assert_eq!(
            TakeOver::from_answer(409, Some("stale_identity")),
            Some(TakeOver::Cancelled)
        );
        assert_eq!(TakeOver::from_answer(409, Some("conflict")), None);
        assert_eq!(TakeOver::from_answer(503, None), None);

        let handed = r.identity_doc();
        let abort_doc = IdentityDoc::sign(&identity(), abort).unwrap();
        assert!(!succeeded(
            handed,
            &[abort_doc.hash()],
            5,
            &abort_doc.hash()
        ));
        assert!(succeeded(handed, &[abort_doc.hash()], 4, &[6; 32]));
        assert!(!succeeded(handed, &[], 3, &handed.hash()));
    }

    #[test]
    fn test_backup_round_trip_and_restore_checks() {
        let first_hash = doc(1, &[]).hash();
        let r = records(Some(first_hash));
        let backup = SignerBackup::seal(&identity(), &r).unwrap();
        let opened = backup.open(&identity()).unwrap();
        assert_eq!(
            *opened.to_backup_json().unwrap(),
            *r.to_backup_json().unwrap()
        );
        assert!(backup.open(&IdentityKey::from_secret([9; 32])).is_err());
        // A hand-over's signature isn't a backup's.
        let handover = SignerHandover::seal(&identity(), &handover_request(&app()), &r).unwrap();
        let as_backup = SignerBackup::from_parts(handover.envelopes().to_vec(), handover.sig());
        assert!(matches!(
            as_backup.verify(&identity().public()),
            Err(Error::Signature(_))
        ));

        let held = opened.identity_doc().clone();
        let at_prev = doc(1, &[]);
        assert_eq!(
            check_restore_copies(&opened, Some(&held), None).unwrap(),
            RestoreStart::AtBackup
        );
        assert_eq!(
            check_restore_copies(&opened, Some(&at_prev), Some(&held)).unwrap(),
            RestoreStart::DeliverBackupFirst
        );
        let stale = doc(2, &[]);
        assert!(check_restore_copies(&opened, Some(&stale), None).is_err());
        assert!(check_restore_copies(&opened, None, None).is_err());
        let newer = doc(4, &[]);
        assert!(check_restore_copies(&opened, Some(&held), Some(&newer)).is_err());
        let first = records(None);
        assert_eq!(
            check_restore_copies(&first, None, None).unwrap(),
            RestoreStart::DeliverBackupFirst
        );

        // At or past this signer's newest version, built on something else: taken over.
        let other = Some([7; 32]);
        assert!(taken_over(
            &opened,
            &[8; 16],
            Some(&doc(2, &[])),
            other,
            None
        ));
        assert!(taken_over(
            &opened,
            &[8; 16],
            Some(&held),
            Some(first_hash),
            None
        ));
        let other_at_mark = doc(3, &[]);
        assert_eq!(other_at_mark.version(), held.version());
        assert_ne!(other_at_mark.signed(), held.signed());
        assert!(taken_over(
            &opened,
            &[8; 16],
            Some(&other_at_mark),
            other,
            None
        ));
        assert!(taken_over(&opened, &[8; 16], None, None, None));
        // Built on what this signer's newest version built on, and not that version: a
        // losing delivery's, at its version or past it.
        assert!(!taken_over(
            &opened,
            &[8; 16],
            Some(&other_at_mark),
            Some(first_hash),
            None
        ));
        assert!(!taken_over(
            &opened,
            &[8; 16],
            Some(&doc(2, &[])),
            Some(first_hash),
            None
        ));
        // Behind it, or this signer's own.
        assert!(!taken_over(
            &opened,
            &[8; 16],
            Some(&doc(4, &[])),
            other,
            None
        ));
        assert!(!taken_over(
            &opened,
            &[1; 16],
            Some(&doc(2, &[])),
            other,
            None
        ));
        assert!(DeliveryKind::NewVersion.backup_before());
        for kind in [
            DeliveryKind::TakeOver,
            DeliveryKind::Restore,
            DeliveryKind::Abort,
        ] {
            assert!(!kind.backup_before());
        }
    }

    #[test]
    fn test_backup_of_a_losing_first_version_is_no_take_over() {
        const CREATED: u64 = 1_700_000_000_000;
        let first = |signer: [u8; 16], origin: &str| {
            IdentityBody::first(
                identity().public(),
                signer,
                Inbox::new(origin, [5; 32]),
                IdentityPolicy::default(),
            )
        };
        let sign = |body| IdentityDoc::sign(&identity(), body).unwrap();
        let mine = sign(first([1; 16], "https://inbox.example"));
        let taken = |doc: &IdentityDoc, prev, created| {
            backup_taken_over(
                doc,
                prev,
                created,
                &[1; 16],
                Some(&mine),
                None,
                Some(CREATED),
            )
        };
        // The account took this signer's first version, so it took no other one.
        let theirs = sign(first([8; 16], "https://inbox.example"));
        assert!(!taken(&theirs, None, CREATED));
        // Another account's: a later creation at the same service, or another service.
        assert!(taken(&theirs, None, CREATED + 1));
        let elsewhere = sign(first([8; 16], "https://elsewhere.example"));
        assert!(taken(&elsewhere, None, CREATED));
        // Built on this signer's first version, or after it without a `prev`, as the records
        // of a recovery in place and a provider loss at the same account keep it.
        let mut next = first([8; 16], "https://inbox.example");
        next.version = 2;
        assert!(taken(&sign(next.clone()), Some(mine.hash()), CREATED));
        assert!(taken(&sign(next.clone()), None, CREATED));
        next.generation = 2;
        next.recovery_from = Some(1);
        assert!(taken(&sign(next), None, CREATED));
        // The mark itself, restored from the backup of the install that still signs.
        assert!(backup_taken_over(
            &theirs,
            None,
            CREATED,
            &[1; 16],
            Some(&theirs),
            None,
            Some(CREATED)
        ));
        // Before this signer has a version, any other install's backup shows it.
        assert!(backup_taken_over(
            &theirs, None, CREATED, &[1; 16], None, None, None
        ));
    }

    #[test]
    fn test_backup_from_another_service_is_ordered_by_its_generation_first() {
        let doc = |signer: u8, origin: &str, generation, version| {
            let mut body = IdentityBody::first(
                identity().public(),
                [signer; 16],
                Inbox::new(origin, [5; 32]),
                IdentityPolicy::default(),
            );
            (body.generation, body.version) = (generation, version);
            body.recovery_from = (generation > 1).then(|| generation - 1);
            IdentityDoc::sign(&identity(), body).unwrap()
        };
        let taken = |doc: &IdentityDoc, mark: &IdentityDoc| {
            backup_taken_over(
                doc,
                None,
                1,
                &mark.body().signer,
                Some(mark),
                Some([7; 32]),
                Some(1),
            )
        };
        let (lost, next) = ("https://inbox.example", "https://next.example");
        // A provider loss declared elsewhere, on a copy behind the newest version here: that
        // install signs on, and this one stops.
        let (left, started) = (doc(1, lost, 1, 4), doc(8, next, 2, 3));
        assert!(taken(&started, &left));
        assert!(!taken(&left, &started));
        // One service took this version last, whatever generation a losing one names.
        let refused = doc(8, lost, 2, 3);
        assert!(!taken(&refused, &left));
        assert!(taken(&doc(8, lost, 2, 5), &left));
    }

    #[test]
    fn test_backup_from_one_service_is_ordered_by_its_account_first() {
        const HERE: &str = "https://inbox.example";
        const NEXT: &str = "https://next.example";
        /// A backup's document, the version it built on and its account's creation.
        type Backup = (IdentityDoc, Option<[u8; 32]>, u64);
        let at = |signer: u8, origin: &str, generation, version, prev, created| -> Backup {
            let mut body = IdentityBody::first(
                identity().public(),
                [signer; 16],
                Inbox::new(origin, [5; 32]),
                IdentityPolicy::default(),
            );
            (body.generation, body.version) = (generation, version);
            body.recovery_from = (generation > 1).then(|| generation - 1);
            (IdentityDoc::sign(&identity(), body).unwrap(), prev, created)
        };
        let taken = |found: &Backup, mark: &Backup, created| {
            let ((doc, prev, account), (own, own_prev, _)) = (found, mark);
            let me = &own.body().signer;
            backup_taken_over(doc, *prev, *account, me, Some(own), *own_prev, created)
        };
        let (base, other) = (Some([6; 32]), Some([7; 32]));
        // The first is left behind by the second, which signs.
        let left = |earlier: &Backup, later: &Backup| {
            assert!(taken(later, earlier, Some(earlier.2)));
            assert!(!taken(earlier, later, Some(later.2)));
        };
        // Erased and set up again: the new account's versions start at 1, those of an
        // identity that lost a generation before at its first one.
        left(
            &at(1, HERE, 1, 10, base, 100),
            &at(8, HERE, 1, 1, None, 200),
        );
        left(
            &at(1, HERE, 2, 10, base, 100),
            &at(8, HERE, 1, 3, other, 200),
        );
        // The service's store rebuilt: a provider loss declared on a copy behind.
        left(
            &at(1, HERE, 1, 10, base, 100),
            &at(8, HERE, 2, 4, None, 200),
        );
        // To another service and back, where the first account is gone: each step from a copy
        // behind the newest version of the one before.
        let (first, next) = (at(1, HERE, 1, 10, base, 100), at(8, NEXT, 2, 4, None, 50));
        let back = at(9, HERE, 3, 3, None, 200);
        left(&first, &next);
        left(&next, &back);
        left(&first, &back);
        // A recovery in place won against a version of the generation lost that was backed up
        // and never delivered. Neither of the two is past the other at one account.
        let (undelivered, recovered) = (at(1, HERE, 1, 4, base, 100), at(8, HERE, 2, 3, None, 100));
        assert!(!taken(&undelivered, &recovered, Some(100)));
        assert!(!taken(&recovered, &undelivered, Some(100)));
        left(&at(1, HERE, 1, 2, other, 100), &recovered);
        // Without the creation of its own account, the generation comes first.
        assert!(taken(&recovered, &undelivered, None));
        assert!(!taken(&undelivered, &recovered, None));
    }

    #[test]
    fn test_backup_plaintext_holds_no_identity_secret() {
        let r = records(Some([4; 32]));
        let secret = b64(&identity().secret_bytes());
        let json = r.to_backup_json().unwrap();
        let text = std::str::from_utf8(&json).unwrap();
        assert!(text.starts_with(r#"{"v":1,"kind":"pubky-dispatch.signer_backup","identity":""#));
        assert!(!text.contains("identity_secret") && !text.contains(&secret));
        assert!(text.ends_with(&format!(r#","prev":"{}"}}"#, b64(&[4; 32]))));
        // The sealed backup holds the same plaintext, and the key it opens with comes from the
        // restoring install.
        let backup = SignerBackup::seal(&identity(), &r).unwrap();
        let sealed = backup
            .0
            .open(&identity().public(), &identity().backup_secret())
            .unwrap();
        assert_eq!(*sealed, *json);
        let opened = SignerRecords::parse_backup(&json, &identity()).unwrap();
        assert_eq!(opened.key().public(), identity().public());
        assert_eq!(*opened.to_backup_json().unwrap(), *json);
        // The hand-over keeps its secret.
        let handover = r.to_json().unwrap();
        assert!(std::str::from_utf8(&handover).unwrap().contains(&secret));
    }

    #[test]
    fn test_backup_and_handover_plaintexts_are_not_taken_for_each_other() {
        let r = records(Some([4; 32]));
        let backup = r.to_backup_json().unwrap();
        let handover = r.to_json().unwrap();
        // The kind keeps the two apart: a hand-over's plaintext isn't a backup's, and a
        // backup's, which holds no secret, isn't a hand-over's.
        let error = SignerRecords::parse_backup(&handover, &identity()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("kind isn't pubky-dispatch.signer_backup")
        );
        let error = SignerRecords::parse(&backup, &identity().public()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("kind isn't pubky-dispatch.signer_handover")
        );
        // A hand-over carries the secret it hands over.
        let mut without: serde_json::Value = serde_json::from_slice(&handover).unwrap();
        without.as_object_mut().unwrap().remove("identity_secret");
        let error =
            SignerRecords::parse(&serde_json::to_vec(&without).unwrap(), &identity().public())
                .unwrap_err();
        assert!(error.to_string().contains("no identity_secret"));
        // Another identity's key doesn't read a backup.
        assert!(SignerRecords::parse_backup(&backup, &IdentityKey::from_secret([9; 32])).is_err());
    }

    #[test]
    fn test_backup_and_handover_never_open_as_each_other() {
        // The two formats share their records; the kind of each plaintext, the label of each
        // signature and each recipient keep them apart (Dispatch wire 3.12, 3.13).
        let (mine, _) = certs();
        let r = records(None);
        let id = identity().public();
        let randomness = [envelope::FixedRandomness {
            content_key: [1; 32],
            nonce: [2; 24],
            ikm_e: [3; 32],
        }];
        // A backup's plaintext, sealed and signed as a hand-over to a listed app, opens and
        // verifies, and the hand-over's reader refuses it at its kind.
        let backup_json = r.to_backup_json().unwrap();
        let as_handover = SignerHandover::seal_parts_with(
            &identity(),
            &mine.app_id(),
            &handover_key().public(),
            &[backup_json.as_slice()],
            &randomness,
        )
        .unwrap();
        let error = as_handover
            .open(&id, &mine.app_id(), &handover_key())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("kind isn't pubky-dispatch.signer_handover"),
            "{error}"
        );
        // A hand-over's plaintext, sealed and signed as a backup, opens and verifies, and the
        // backup's reader refuses it at its kind.
        let handover_json = r.to_json().unwrap();
        let as_backup =
            SignerBackup::seal_parts_with(&identity(), &[handover_json.as_slice()], &randomness)
                .unwrap();
        as_backup.verify(&id).unwrap();
        let error = as_backup.open(&identity()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("kind isn't pubky-dispatch.signer_backup"),
            "{error}"
        );
        // A sealed backup's envelopes and signature aren't a hand-over's.
        let backup = SignerBackup::seal(&identity(), &r).unwrap();
        let swapped = SignerHandover::from_parts(backup.envelopes().to_vec(), backup.sig());
        assert!(matches!(
            swapped.verify(&id, &mine.app_id()),
            Err(Error::Signature(_))
        ));
        assert!(swapped.open(&id, &mine.app_id(), &handover_key()).is_err());
    }

    #[test]
    fn test_handover_splits_large_records_into_parts() {
        let (mine, other) = certs();
        let mut body = doc(3, &[&mine, &other]).body().clone();
        let mut renewed = Vec::new();
        // Many renewed certificates make a JSON over one envelope.
        for i in 0..100u64 {
            let mut b = cert_body_for(&other_app(), &["scope-a"]);
            b.issued_at -= i + 1;
            let c = AppCert::issue(&identity(), b).unwrap();
            body.renewed.push(RenewedCert {
                app_id: c.app_id(),
                cert: c.hash(),
                until: None,
            });
            renewed.push(c);
        }
        let d = IdentityDoc::sign(&identity(), body).unwrap();
        let mut issued = vec![mine.clone(), other];
        issued.extend(renewed);
        let r = SignerRecords::new(
            identity(),
            d,
            1_767_225_600_123,
            &[],
            &issued,
            Limits::default(),
            &[],
            None,
        )
        .unwrap();
        assert!(r.to_json().unwrap().len() > MAX_FRAMED_JSON_LEN);
        let handover = SignerHandover::seal(&identity(), &handover_request(&app()), &r).unwrap();
        assert_eq!(handover.envelopes().len(), 2);
        let opened = handover
            .open(&identity().public(), &mine.app_id(), &handover_key())
            .unwrap();
        assert_eq!(opened.certs().len(), 102);
    }

    #[test]
    fn test_backup_handover_conflict_catches_competing_abort_and_takeover() {
        let (mine, other) = certs();
        let handed = doc(3, &[&mine, &other]);
        let prev = Some(handed.hash());
        let old_signer = handed.body().signer;
        let new_signer = [99u8; 16];

        let mut take_over_body = handed.body().clone();
        take_over_body.version = 4;
        take_over_body.signer = new_signer;
        let take_over = IdentityDoc::sign(&identity(), take_over_body).unwrap();

        let mut abort_body = handed.body().clone();
        abort_body.version = 5;
        let abort = IdentityDoc::sign(&identity(), abort_body).unwrap();

        // New signer (v+1) sees old signer's abort backup (v+2) on the same handed-over prev.
        assert!(backup_handover_conflict(
            &abort,
            prev,
            &new_signer,
            Some(&take_over),
            prev,
        ));
        // Old signer (v+2) sees new signer's take-over backup (v+1, lower version!) on the same prev.
        assert!(backup_handover_conflict(
            &take_over,
            prev,
            &old_signer,
            Some(&abort),
            prev,
        ));
        // Pre-handover backup (v, different prev) is not a conflict for the new signer.
        assert!(!backup_handover_conflict(
            &handed,
            Some([7u8; 32]),
            &new_signer,
            Some(&take_over),
            prev,
        ));
        // Own backup is never a conflict.
        assert!(!backup_handover_conflict(
            &take_over,
            prev,
            &new_signer,
            Some(&take_over),
            prev,
        ));
    }
}
