//! The body of the app's next own record (Dispatch spec 3.2 step 3, 4.2). The app signs its
//! own records only here: a [`NextBody`] is the record it holds, under that record's
//! certificate, and a [`CertBody`] a record under a certificate the held one doesn't
//! carry, the first at a join or the record held under a renewal with each member as its
//! protocol gives it for the renewal. So no member is signed under a certificate its
//! protocol didn't give it for.

use std::collections::BTreeMap;

use pubky_dispatch_core::json::check_json;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::{BatchRef, MAX_OP_BYTES, OpBody, OpKind, carrying_len};
use pubky_dispatch_core::records::{AppCert, AppRecord, AppRecordBody};
use pubky_dispatch_core::scopes::holds;
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::{Map, Value};

use super::own_record::{RecordExpiries, RecordExpiry};
use super::protocols::ProtocolSet;

/// The body of the app's next record under the certificate of the record it holds, and
/// the certificate its members were given for.
pub(super) struct NextBody(AppRecordBody, Box<AppCert>);

/// The result of building a [`NextBody`] over a later verified record.
pub(super) struct OverBody {
    /// The resulting record body under the later record's certificate.
    pub(super) body: NextBody,
    /// Registered protocols whose member in `body` differs from the locally held record.
    pub(super) changed: Vec<String>,
    /// Local members displaced because there was no accepted record (`accepted` was `None`),
    /// to be held aside for their owners.
    pub(super) displaced: BTreeMap<String, Option<Map<String, Value>>>,
}

impl NextBody {
    /// The body of the record the app holds.
    pub(super) fn held(
        record: &SignedDoc,
        identity: &[u8; 32],
    ) -> pubky_dispatch_core::Result<Self> {
        let record = AppRecord::verify(record, identity)?;
        Ok(Self(record.body().clone(), Box::new(record.cert().clone())))
    }

    pub(super) fn body(&self) -> &AppRecordBody {
        &self.0
    }

    /// The members of `later`, a later record of the app another device signed, with the
    /// changes made here since `accepted`, the newest record of this device the Dispatch
    /// accepted: each registered protocol's member as held when it differs from `accepted`,
    /// else as in `later`; the others as in `later`. Without an accepted record (`accepted` is
    /// `None`, as after a restore with no accepted history), the service's verified members in
    /// `later` win, and every present local member that differs from `later` is returned to be
    /// held aside for its owner (a missing local member is not turned into a synthetic removal)
    /// (Dispatch spec 4.2, 12.4). Also returns the registered protocols whose member held is
    /// now another, gone or new.
    pub(super) fn over(
        mut self,
        accepted: Option<&AppRecordBody>,
        later: &AppRecord,
        protocols: &ProtocolSet,
    ) -> OverBody {
        let later_cert = Box::new(later.cert().clone());
        let later = later.body();
        let mut members = later.protocols.clone();
        let mut changed = Vec::new();
        let mut displaced = BTreeMap::new();
        for name in protocols.names() {
            let mine = self.0.protocols.get(&name);
            let theirs = later.protocols.get(&name);
            let member = match accepted {
                Some(accepted) if accepted.protocols.get(&name) == mine => theirs,
                Some(_) => mine,
                None => {
                    if let Some(mine) = mine
                        && Some(mine) != theirs
                    {
                        displaced.insert(name.clone(), Some(mine.clone()));
                    }
                    theirs
                }
            };
            if member != mine {
                changed.push(name.clone());
            }
            match member.cloned() {
                Some(member) => members.insert(name, member),
                None => members.remove(&name),
            };
        }
        self.0.protocols = members;
        // The members not given here were given for the later record's certificate.
        self.1 = later_cert;
        OverBody {
            body: self,
            changed,
            displaced,
        }
    }

    /// Set `protocol`'s member, or remove it with `None`.
    pub(super) fn set_member(&mut self, protocol: String, member: Option<Map<String, Value>>) {
        match member {
            Some(member) => self.0.protocols.insert(protocol, member),
            None => self.0.protocols.remove(&protocol),
        };
    }

    pub(super) fn set_accepts(&mut self, accepts: Vec<String>) {
        self.0.accepts = accepts;
    }

    pub(super) fn set_expires_at(&mut self, expires_at: Option<u64>) {
        self.0.expires_at = expires_at;
    }

    /// Check the candidate's exact form and carrying size without signing it. Empty
    /// signature bytes are only size placeholders, never retained or sent.
    pub(super) fn check_writable(
        &self,
        generation: u64,
        updated_at: u64,
        expires_at: Option<u64>,
    ) -> pubky_dispatch_core::Result<()> {
        let mut body = self.0.clone();
        body.updated_at = updated_at;
        body.expires_at = expires_at;
        body.check(&body.identity)?;
        let bytes = body.to_json()?;
        check_json(&bytes)?;
        let record = SignedDoc::from_parts(&bytes, &[0; 64]);
        let operation = OpBody {
            identity: body.identity,
            app_id: Some(body.app_id),
            generation,
            batch: BatchRef {
                id: [0; 16],
                count: 1,
            },
            conditions: Vec::new(),
            kind: OpKind::AppPut { record },
        };
        let operation = SignedDoc::from_parts(&operation.to_json()?, &[0; 64]);
        if carrying_len(&operation.body, &operation.sig) > MAX_OP_BYTES {
            return Err(pubky_dispatch_core::Error::Invalid(
                "Dispatch wire 6.1: the app record exceeds the operation size".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn sign(
        self,
        keys: &AppKeys,
        updated_at: u64,
        expires_at: Option<u64>,
    ) -> pubky_dispatch_core::Result<AppRecord> {
        sign(keys, self.0, updated_at, expires_at)
    }
}

/// A body under a certificate the record held doesn't carry; nothing of it changes before
/// it is signed.
pub(super) struct CertBody(AppRecordBody);

/// [`CertBody::judged`]: the body, the expiry asks it is signed with, and the protocols
/// whose member it dropped.
pub(super) struct Judging {
    pub(super) body: CertBody,
    pub(super) asks: RecordExpiries,
    pub(super) dropped: Vec<String>,
}

impl CertBody {
    /// The first record of an app joining under `cert`: no protocol has a member yet.
    pub(super) fn first(cert: &AppCert, accepts: Vec<String>) -> Self {
        Self(AppRecordBody::new(cert, accepts, 0))
    }

    /// `held` under `cert`, a renewal of the certificate its members were given for: `accepts` and each
    /// registered protocol's member and expiry ask as it gives them for `cert`
    /// ([`super::Protocol::member_for`]). A member that breaks the JSON rules (Dispatch wire
    /// 1.1), or whose ask isn't `writable`, is dropped with its ask; `None` drops the ask.
    /// A member of a protocol not registered here is kept when `cert` holds every scope and
    /// permission of `old`, and dropped otherwise.
    pub(super) fn judged(
        held: NextBody,
        cert: &AppCert,
        protocols: &ProtocolSet,
        asks: &RecordExpiries,
        writable: impl Fn(RecordExpiry) -> bool,
    ) -> Judging {
        let NextBody(mut body, old) = held;
        body.cert = cert.signed().clone();
        body.accepts = protocols.accepts(cert);
        let carried = std::mem::take(&mut body.protocols);
        let mut judging_asks = RecordExpiries::new();
        let mut dropped = Vec::new();
        for name in protocols.names() {
            let Some(protocol) = protocols.get(&name) else {
                continue;
            };
            // An ask or a member without the other is carried as it is; a member the
            // protocol removes takes its ask with it.
            let had = asks.get(&name).copied();
            let before = carried.get(&name);
            let (member, ask) =
                protocol.member_for(before, had.unwrap_or(RecordExpiry::Never), cert);
            let keeps_ask = had.is_some() || ask != RecordExpiry::Never;
            let Some(member) = member else {
                if before.is_none() && keeps_ask {
                    if ask.valid() && writable(ask) {
                        judging_asks.insert(name, ask);
                    } else {
                        dropped.push(name);
                    }
                }
                continue;
            };
            // Checked at the depth the record holds it (Dispatch wire 1.1).
            let json = serde_json::to_vec(&serde_json::json!({ "r": { "p": &member } })).ok();
            if json.is_some_and(|json| check_json(&json).is_ok()) && ask.valid() && writable(ask) {
                body.protocols.insert(name.clone(), member);
                if keeps_ask {
                    judging_asks.insert(name, ask);
                }
            } else {
                dropped.push(name);
            }
        }
        let covers =
            old.scopes().iter().all(|s| holds(cert.scopes(), s)) && cert.covers_permissions(&old);
        for (name, member) in carried {
            if !protocols.contains(&name) {
                if covers {
                    body.protocols.insert(name, member);
                } else {
                    dropped.push(name);
                }
            }
        }
        Judging {
            body: Self(body),
            asks: judging_asks,
            dropped,
        }
    }

    pub(super) fn sign(
        self,
        keys: &AppKeys,
        updated_at: u64,
        expires_at: Option<u64>,
    ) -> pubky_dispatch_core::Result<AppRecord> {
        sign(keys, self.0, updated_at, expires_at)
    }
}

fn sign(
    keys: &AppKeys,
    mut body: AppRecordBody,
    updated_at: u64,
    expires_at: Option<u64>,
) -> pubky_dispatch_core::Result<AppRecord> {
    body.updated_at = updated_at;
    body.expires_at = expires_at;
    check_json(&body.to_json()?)?;
    AppRecord::sign(keys, body)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::labels::sig;
    use pubky_dispatch_core::records::AppCertBody;

    use super::*;
    use crate::testing::{ProtocolSpec, TestProtocol};

    /// A certificate naming `permissions`, as a later version of the signer may issue it.
    fn cert(permissions: &[&str], issued_at: u64) -> AppCert {
        let identity = IdentityKey::from_secret([1; 32]);
        let keys = AppKeys::from_secrets([2; 32], [3; 32]);
        let mut body = AppCertBody::new(
            identity.public(),
            keys.signing_public(),
            keys.bundle_public(),
            vec!["tasks".into(), "other".into()],
            &[],
            issued_at,
            10_000,
        );
        body.permissions = permissions.iter().map(|name| (*name).to_owned()).collect();
        let signed = identity.sign_doc(sig::APP_CERT, &[], body.to_json().unwrap());
        AppCert::verify(&signed, &identity.public()).unwrap()
    }

    #[test]
    fn test_judged_drops_an_unregistered_member_with_an_unknown_permission() {
        let spec = ProtocolSpec {
            name: "tasks".into(),
            ..ProtocolSpec::default()
        };
        let protocols = ProtocolSet::new(vec![Arc::new(TestProtocol::new(spec))]).unwrap();
        let old = cert(&["claims.read", "later.name"], 1_000);
        for (permissions, kept) in [
            (&["claims.read", "later.name"][..], true),
            (&["later.name", "claims.read", "reply.add"][..], true),
            (&["claims.read"][..], false),
        ] {
            let mut body = AppRecordBody::new(&old, Vec::new(), 1_000);
            body.protocols.insert("other".into(), Map::new());
            let held = NextBody(body, Box::new(old.clone()));
            let new = cert(permissions, 2_000);
            let asks = RecordExpiries::new();
            let judging = CertBody::judged(held, &new, &protocols, &asks, |_| true);
            assert_eq!(judging.body.0.protocols.contains_key("other"), kept);
            assert_eq!(judging.dropped.is_empty(), kept, "{permissions:?}");
        }
    }
}
