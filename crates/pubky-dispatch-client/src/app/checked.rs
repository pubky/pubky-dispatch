//! Which of the signed writes in the store the app has verified already, so that reading a record
//! again doesn't verify the same two signatures again: that of its writer's certificate, and that
//! of the write (Dispatch wire 6.2).
//!
//! - **What is remembered stands for the check.** Neither check reads a clock, the store or an
//!   `identity.json`: each goes by its inputs alone. For [`AppCert::verify`] they are the signed
//!   certificate and the identity, and a certificate is taken from here only for the same two.
//!   For [`SignedOp::verify_with_cert`] they are the signed operation and a verified certificate,
//!   which names the identity. A write is remembered by the hash of that certificate and its own
//!   item hash, which covers its bytes and its signature (Dispatch wire 6.6) and is made from the
//!   operation at hand at every read.
//! - **Only what passed is remembered,** never a refusal, and only this module adds to it, right
//!   after the check. A row changed since is verified, and refused, as if it were read first.
//! - **Everything else is checked at every read:** the item hash and the writer the row holds, and
//!   what the operation says of the record. So is a certificate's standing where it counts, as
//!   that can change.
//! - **In memory only,** as part of [`super::AppState`]: a load, a restore and a reload after a
//!   failed commit begin with nothing remembered.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pubky_dispatch_core::chain::{ItemType, item_hash};
use pubky_dispatch_core::ops::SignedOp;
use pubky_dispatch_core::records::{AppCert, MAX_APP_LIMIT};
use pubky_dispatch_core::sig::SignedDoc;

use super::{AppError, corrupt};

/// The most certificates remembered: one for each app an identity can have (Dispatch wire 3.7).
/// One takes about 2 KB, and 10 KB at the most a certificate may be.
const MAX_CERTS: usize = MAX_APP_LIMIT as usize;

/// The most writes remembered: one for each live record an account holds by default
/// (`max_record_keys`, Dispatch wire 9.2), so that a list of all of them finds each one the next
/// time. They take about 130 KB for 1,000 records, 1 MB for 10,000 and at most 9 MB.
const MAX_WRITES: usize = 100_000;

/// The certificates and writes whose signatures verified.
#[derive(Clone, Default)]
pub(crate) struct CheckedWrites(Arc<Mutex<Checked>>);

#[derive(Default)]
struct Checked {
    certs: HashMap<SignedDoc, AppCert>,
    /// Each write by the hash of the certificate it was verified with and its own item hash.
    writes: HashSet<([u8; 32], [u8; 32])>,
    #[cfg(test)]
    verified: (u64, u64),
}

impl CheckedWrites {
    fn lock(&self) -> MutexGuard<'_, Checked> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many certificates and writes it verified so far, those refused included.
    #[cfg(test)]
    pub(super) fn verified(&self) -> (u64, u64) {
        self.lock().verified
    }

    /// [`AppCert::verify`], or the certificate it returned for the same bytes and identity.
    pub(super) fn cert(
        &self,
        signed: &SignedDoc,
        identity: &[u8; 32],
    ) -> Result<AppCert, pubky_dispatch_core::Error> {
        let known = self.lock().certs.get(signed).cloned();
        if let Some(cert) = known.filter(|cert| cert.identity() == *identity) {
            return Ok(cert);
        }
        #[cfg(test)]
        {
            self.lock().verified.0 += 1;
        }
        let cert = AppCert::verify(signed, identity)?;
        let mut checked = self.lock();
        if checked.certs.len() >= MAX_CERTS {
            checked.certs = HashMap::new();
        }
        checked.certs.insert(signed.clone(), cert.clone());
        Ok(cert)
    }

    /// A stored write and its writer, verified with the certificate and the item hash stored with
    /// it (Dispatch wire 6.2).
    pub(super) fn stored_write(
        &self,
        op: &SignedDoc,
        cert: &SignedDoc,
        stored_hash: &[u8; 32],
        identity: &[u8; 32],
    ) -> Result<([u8; 16], SignedOp), AppError> {
        let cert = self.cert(cert, identity).map_err(|_| corrupt())?;
        let bytes = op.doc_bytes().map_err(|_| corrupt())?;
        let hash = item_hash(ItemType::Op, &bytes);
        if hash != *stored_hash {
            return Err(corrupt());
        }
        let write = (cert.hash(), hash);
        if self.lock().writes.contains(&write) {
            let op = SignedOp::peek(op).map_err(|_| corrupt())?;
            return Ok((cert.app_id(), op));
        }
        #[cfg(test)]
        {
            self.lock().verified.1 += 1;
        }
        let op = SignedOp::verify_with_cert(op, &cert, identity).map_err(|_| corrupt())?;
        let mut checked = self.lock();
        if checked.writes.len() >= MAX_WRITES {
            checked.writes = HashSet::new();
        }
        checked.writes.insert(write);
        Ok((cert.app_id(), op))
    }
}

impl std::fmt::Debug for CheckedWrites {
    // The certificates and hashes say what the app holds, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let checked = self.lock();
        let (certs, writes) = (checked.certs.len(), checked.writes.len());
        write!(f, "CheckedWrites({certs} certificates, {writes} writes)")
    }
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::admission::PeerReason;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::ops::{BatchRef, Limits, OpBody, OpKind};

    use super::*;
    use crate::testing::{AppSpec, issue_cert};

    fn identity() -> IdentityKey {
        IdentityKey::from_secret([1; 32])
    }

    fn app(n: u8) -> AppKeys {
        AppKeys::from_secrets([n; 32], [n + 1; 32])
    }

    fn cert(app: &AppKeys, issued_at: u64) -> AppCert {
        issue_cert(&identity(), app, &AppSpec::new(&["sample-a"]), issued_at).unwrap()
    }

    /// An operation signed by `app`, one for each `n`, and its item hash.
    fn write(app: &AppKeys, n: u8) -> (SignedDoc, [u8; 32]) {
        let body = OpBody {
            identity: identity().public(),
            app_id: Some(app.app_id_bytes()),
            generation: 1,
            batch: BatchRef {
                id: [n; 16],
                count: 1,
            },
            conditions: Vec::new(),
            kind: OpKind::AllowPut {
                pubky: [9; 32],
                reason: PeerReason::Reply,
            },
        };
        let op = SignedOp::sign(app, body).unwrap();
        (op.signed().clone(), op.item_hash().unwrap())
    }

    fn read(
        checked: &CheckedWrites,
        (op, hash): &(SignedDoc, [u8; 32]),
        cert: &AppCert,
    ) -> Result<([u8; 16], SignedOp), AppError> {
        checked.stored_write(op, cert.signed(), hash, &identity().public())
    }

    #[test]
    fn test_checked_writes_verify_each_once() {
        let checked = CheckedWrites::default();
        let writers = [app(2), app(4)].map(|app| (cert(&app, 1_000), app));
        for _ in 0..3 {
            for (cert, app) in &writers {
                for n in 0..4 {
                    let write = write(app, n);
                    let (writer, op) = read(&checked, &write, cert).unwrap();
                    assert_eq!(writer, cert.app_id());
                    assert_eq!(op.signed(), &write.0);
                }
            }
            assert_eq!(checked.verified(), (2, 8));
        }
        assert_eq!(
            format!("{checked:?}"),
            "CheckedWrites(2 certificates, 8 writes)"
        );
    }

    /// A renewed certificate holds the same keys, and still it is another input to the check.
    #[test]
    fn test_checked_writes_verify_the_same_write_under_another_certificate() {
        let checked = CheckedWrites::default();
        let (first, renewed) = (cert(&app(2), 1_000), cert(&app(2), 2_000));
        let write = write(&app(2), 0);
        read(&checked, &write, &first).unwrap();
        for _ in 0..2 {
            read(&checked, &write, &renewed).unwrap();
            assert_eq!(checked.verified(), (2, 2));
        }
        // Another app's certificate verifies, but doesn't make the write that app's.
        let other = cert(&app(4), 1_000);
        checked.cert(other.signed(), &identity().public()).unwrap();
        for verified in 3..5 {
            assert_eq!(read(&checked, &write, &other), Err(corrupt()));
            assert_eq!(checked.verified(), (3, verified));
        }
    }

    #[test]
    fn test_checked_writes_verify_what_was_refused_again() {
        let checked = CheckedWrites::default();
        let own = cert(&app(2), 1_000);
        // One for another identity, known for its own.
        checked.cert(own.signed(), &identity().public()).unwrap();
        for verified in 2..4 {
            assert!(checked.cert(own.signed(), &[7; 32]).is_err());
            assert_eq!(checked.verified(), (verified, 0));
        }
        // One whose signature isn't the identity's.
        let mut forged = own.signed().clone();
        forged.sig = cert(&app(4), 1_000).signed().sig.clone();
        for verified in 4..6 {
            assert!(checked.cert(&forged, &identity().public()).is_err());
            assert_eq!(checked.verified(), (verified, 0));
        }
        // A write that carries the signature of another.
        let (mut op, _) = write(&app(2), 0);
        op.sig = write(&app(2), 1).0.sig;
        let hash = item_hash(ItemType::Op, &op.doc_bytes().unwrap());
        for verified in 1..3 {
            assert_eq!(read(&checked, &(op.clone(), hash), &own), Err(corrupt()));
            assert_eq!(checked.verified(), (5, verified));
        }
        assert_eq!(
            format!("{checked:?}"),
            "CheckedWrites(1 certificates, 0 writes)"
        );
        // One stored with the item hash of another, before it passed and after.
        let (good, other) = (write(&app(2), 2), write(&app(2), 3));
        for _ in 0..2 {
            let swapped = (good.0.clone(), other.1);
            assert_eq!(read(&checked, &swapped, &own), Err(corrupt()));
            read(&checked, &good, &own).unwrap();
            read(&checked, &other, &own).unwrap();
        }
        assert_eq!(checked.verified(), (5, 4));
    }

    #[test]
    fn test_checked_writes_start_over_when_full() {
        assert_eq!(MAX_WRITES as u64, Limits::default().max_record_keys);
        let checked = CheckedWrites::default();
        let own = cert(&app(2), 1_000);
        let others = (1..MAX_WRITES as u64).map(|n| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&n.to_be_bytes());
            (hash, hash)
        });
        checked.lock().writes.extend(others);
        // The last one that has room finds itself and leaves the others.
        for _ in 0..2 {
            read(&checked, &write(&app(2), 0), &own).unwrap();
            assert_eq!(checked.verified(), (1, 1));
            assert_eq!(checked.lock().writes.len(), MAX_WRITES);
        }
        read(&checked, &write(&app(2), 1), &own).unwrap();
        assert_eq!(checked.lock().writes.len(), 1);
        read(&checked, &write(&app(2), 0), &own).unwrap();
        assert_eq!(checked.verified(), (1, 3));

        // `own` is the first of the certificates that have room.
        let renewals = (1..=MAX_CERTS as u64).map(|n| cert(&app(2), 1_000 + n));
        for (at, renewed) in renewals.enumerate() {
            checked
                .cert(renewed.signed(), &identity().public())
                .unwrap();
            assert_eq!(checked.lock().certs.len(), (at + 1) % MAX_CERTS + 1);
        }
        assert_eq!(checked.verified(), (1 + MAX_CERTS as u64, 3));
        read(&checked, &write(&app(2), 0), &own).unwrap();
        assert_eq!(checked.verified(), (2 + MAX_CERTS as u64, 3));
    }
}
