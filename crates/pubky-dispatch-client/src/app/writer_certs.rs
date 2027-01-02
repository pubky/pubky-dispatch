//! The certificates of the writers of the claim entries the app keeps (Dispatch wire 7.4.8,
//! 7.4.14).
//!
//! An upload after a provider loss carries each claim entry with its writer's certificate,
//! and the lost service's directory can't be read by then: the app gets each writer's
//! certificate while it can, as it does for a record write's writer (Dispatch wire 6.2
//! "Accepting a write" step 1).
//!
//! - **Marks** (`clcert/<app_id>`): a claim entry the app keeps, from the feed or a claim
//!   read, by another app it holds no certificate of in standing marks that writer, in the
//!   commit that keeps the entry. Only a writer the own `identity.json` lists in `apps` is
//!   marked, so the marks are bounded by the app limit (Dispatch wire 3.7), and a Dispatch that
//!   names App IDs the document doesn't list marks nothing.
//! - **The directory read**: at the end of a read, when a mark is due, the app reads its own
//!   directory once (`GET /directory`, Dispatch wire 7.4.10) and keeps each certificate that
//!   verifies with the identity's key and has a standing in the own `identity.json` (listed,
//!   or an earlier certificate its `renewed` names). A Dispatch can't make a certificate the
//!   document doesn't name count, and the identity's key signs every certificate, so it
//!   can't plant one either.
//! - **When a mark goes**: once the writer's certificate is kept, or once the own
//!   `identity.json` no longer lists the writer. A writer the directory didn't show is
//!   stamped with the document's version and not read for again until the app holds a newer
//!   own `identity.json`: one directory read per newly seen writer, and per document
//!   version, never one at every read. A read that fails for now keeps the marks due.
//! - **What stays a limit**: an entry whose writer's certificate the app never got, such as
//!   one by an app removed before the app first saw the entry, can't be uploaded; the
//!   upload counts it ([`super::SharedEvidence::claim_entries_left_out`]).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::enc::{b64, unb64_array};
use pubky_dispatch_core::ops::{SignedOp, Writer, check_permission};
use pubky_dispatch_core::records::{AppCert, IdentityDoc, Standing};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::AppError;
use super::checked::CheckedWrites;
use super::records::in_force;
use super::records::store::{self, RecordStore};
use super::state::{Reader, Tx};
use crate::client::answers::Directory;

/// A writer of kept claim entries whose certificate the app doesn't hold
/// (`clcert/<app_id>`), with the version of the own `identity.json` it was last looked for
/// at, 0 before the first look.
const WRITER_PREFIX: &str = "clcert/";
pub(crate) const REPLACED_CERT: &str = "cert/evidence";

/// Certificate reads and identity-signature checks reused by one evidence build.
#[derive(Default)]
pub(crate) struct WriterCertCache {
    by_hash: BTreeMap<[u8; 32], Option<AppCert>>,
    /// The certificates held for each writer.
    held: BTreeMap<[u8; 16], Vec<AppCert>>,
}

fn writer_key(app_id: &[u8; 16]) -> String {
    format!("{WRITER_PREFIX}{}", b64(app_id))
}

fn cert_prefix(app_id: &[u8; 16]) -> String {
    format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(app_id)
    )
}

/// Whether the own `identity.json` gives the certificate a standing that dates writes: the
/// listed certificate or an earlier one its `renewed` names.
fn in_standing(doc: &IdentityDoc, cert: &AppCert) -> bool {
    matches!(
        doc.standing(&cert.app_id(), &cert.hash()),
        Standing::Listed | Standing::RenewedOpen | Standing::RenewedClosed { .. }
    )
}

/// The current and pending certificates when `writer` is `own_app_id`.
pub(crate) fn current_writer_certs(
    own_app_id: &[u8; 16],
    own_cert: &AppCert,
    kept_renewal: Option<&AppCert>,
    writer: &[u8; 16],
) -> Vec<AppCert> {
    if writer != own_app_id {
        return Vec::new();
    }
    let mut certs = vec![own_cert.clone()];
    certs.extend(kept_renewal.cloned());
    certs
}

/// Verify a certificate once per signed document hash in `cache`.
pub(crate) fn verify_writer_cert(
    identity: &[u8; 32],
    checked: &CheckedWrites,
    signed: &SignedDoc,
    cache: &mut WriterCertCache,
) -> Option<AppCert> {
    let hash = signed.doc_hash().ok()?;
    if let Some(cert) = cache.by_hash.get(&hash) {
        return cert.clone();
    }
    let cert = checked.cert(signed, identity).ok();
    cache.by_hash.insert(hash, cert.clone());
    cert
}

/// Load and verify certificates held for `writer`, reusing reads and signature checks in `cache`.
pub(crate) async fn writer_certs_held_cached(
    reader: &Reader,
    meta: &super::state::Meta,
    own_cert: &AppCert,
    kept_renewal: Option<&AppCert>,
    checked: &CheckedWrites,
    writer: &[u8; 16],
    cache: &mut WriterCertCache,
) -> Result<Vec<AppCert>, AppError> {
    if let Some(certs) = cache.held.get(writer) {
        return Ok(certs.clone());
    }
    let identity = &meta.identity;
    let own_app_id = &meta.app_id;
    let mut certs = current_writer_certs(own_app_id, own_cert, kept_renewal, writer);
    let mut stored = Vec::new();
    if writer == own_app_id {
        stored.extend(reader.get::<SignedDoc>(REPLACED_CERT).await?);
    }
    let prefix = cert_prefix(writer);
    for (_, signed) in reader.scan::<SignedDoc>(&prefix).await? {
        stored.push(signed);
    }
    for signed in &stored {
        if let Some(cert) = verify_writer_cert(identity, checked, signed, cache)
            && !certs.contains(&cert)
        {
            certs.push(cert);
        }
    }
    cache.held.insert(*writer, certs.clone());
    Ok(certs)
}

/// After keeping claim entry `op`: mark its writer when `records.own_doc` lists it and no
/// certificate of it in standing is held, in `tx`.
pub(crate) async fn note_entry_writer(
    records: &RecordStore<'_>,
    kept_renewal: Option<&AppCert>,
    op: &SignedDoc,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let Some(writer) = SignedOp::peek(op).ok().and_then(|op| op.body().app_id) else {
        return Ok(());
    };
    let doc = records.own_doc;
    if writer == records.meta.app_id || doc.listed_cert(&writer).is_none() {
        return Ok(());
    }
    let mark = writer_key(&writer);
    if records.reader.exists(&mark).await? {
        return Ok(());
    }
    let held = writer_certs_held_cached(
        records.reader,
        records.meta,
        records.cert,
        kept_renewal,
        records.checked,
        &writer,
        &mut WriterCertCache::default(),
    )
    .await?;
    if !held.iter().any(|cert| in_standing(doc, cert)) {
        tx.put(&mark, &0u64)?;
    }
    Ok(())
}

/// A certificate of `writer` that verifies claim entry `op` for this identity and writer.
pub(crate) async fn entry_writer_cert(
    records: &RecordStore<'_>,
    kept_renewal: Option<&AppCert>,
    op: &SignedDoc,
    proof: &SignedDoc,
    writer: &[u8; 16],
    cache: &mut WriterCertCache,
) -> Result<Option<AppCert>, AppError> {
    let identity = records.meta.identity;
    let certs = writer_certs_held_cached(
        records.reader,
        records.meta,
        records.cert,
        kept_renewal,
        records.checked,
        writer,
        cache,
    )
    .await?;
    let verifies = |cert: &&AppCert| SignedOp::verify_with_cert(op, cert, &identity).is_ok();
    let taken = SignedOp::peek(op)
        .ok()
        .zip(TransitionProof::peek(proof).ok());
    let permitted = |cert: &&AppCert| {
        taken.as_ref().is_some_and(|(entry, _)| {
            check_permission(&entry.body().kind, Writer::App(cert)).is_ok()
        })
    };
    let counted = |cert: &&AppCert| {
        taken.as_ref().is_some_and(|(_, proof)| {
            let at = proof.envelope().server_time;
            cert.issued_at() <= at && in_force(records.own_doc, cert, Some(at))
        })
    };
    Ok(certs
        .iter()
        .find(|cert| counted(cert) && permitted(cert) && verifies(cert))
        .or_else(|| certs.iter().find(|cert| permitted(cert) && verifies(cert)))
        .or_else(|| certs.iter().find(verifies))
        .cloned())
}

/// Keep the latest replaced certificate with `claims.write` in one bounded slot. A reducing
/// adoption leaves the previous qualifying certificate available to historical evidence.
pub(crate) async fn retain_replaced_own_cert(
    reader: &Reader,
    identity: &[u8; 32],
    own_cert: &AppCert,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let retained = if own_cert.has_permission(Permission::ClaimsWrite) {
        Some(own_cert.clone())
    } else {
        reader
            .get::<SignedDoc>(REPLACED_CERT)
            .await?
            .and_then(|signed| AppCert::verify(&signed, identity).ok())
            .filter(|cert| cert.has_permission(Permission::ClaimsWrite))
    };
    if let Some(cert) = retained {
        tx.put(REPLACED_CERT, cert.signed())?;
    } else {
        tx.delete(REPLACED_CERT)?;
    }
    Ok(())
}

/// Scan marked claim-entry writers, drop marks for writers now held or no longer listed in
/// `records.own_doc`, and return `(app_id, mark_key)` pairs still owed a directory lookup.
pub(in crate::app) async fn collect_owed_entry_writers(
    records: &RecordStore<'_>,
    kept_renewal: Option<&AppCert>,
    tx: &mut Tx,
) -> Result<Vec<([u8; 16], String)>, AppError> {
    let marks = records.reader.scan::<u64>(WRITER_PREFIX).await?;
    if marks.is_empty() {
        return Ok(Vec::new());
    }
    let doc = records.own_doc;
    let version = doc.version();
    let mut owed = Vec::new();
    let mut cache = WriterCertCache::default();
    for (rest, looked_at) in marks {
        let key = format!("{WRITER_PREFIX}{rest}");
        let listed = unb64_array::<16>(&rest)
            .ok()
            .filter(|app_id| doc.listed_cert(app_id).is_some());
        let Some(app_id) = listed else {
            tx.delete(&key)?;
            continue;
        };
        let held = writer_certs_held_cached(
            records.reader,
            records.meta,
            records.cert,
            kept_renewal,
            records.checked,
            &app_id,
            &mut cache,
        )
        .await?;
        if held.iter().any(|cert| in_standing(doc, cert)) {
            tx.delete(&key)?;
        } else if looked_at < version {
            owed.push((app_id, key));
        }
    }
    Ok(owed)
}

/// Apply a fetched own-directory listing to `owed` entry-writer marks: persist certificates in
/// standing, clear resolved marks, and stamp remaining marks with `doc.version()`.
pub(in crate::app) fn apply_fetched_entry_writers(
    identity: [u8; 32],
    doc: &IdentityDoc,
    owed: Vec<([u8; 16], String)>,
    directory: &Directory,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let version = doc.version();
    let mut found = BTreeSet::new();
    for app in &directory.apps {
        let Ok(cert) = AppCert::verify(app.record.cert().signed(), &identity) else {
            continue;
        };
        if cert.app_id() == app.app_id && in_standing(doc, &cert) {
            store::keep_cert(&cert, tx)?;
            found.insert(cert.app_id());
        }
    }
    for (app_id, key) in owed {
        if found.contains(&app_id) {
            tx.delete(&key)?;
        } else {
            tx.put(&key, &version)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::records::{
        AppCertBody, AppRecord, AppRecordBody, IdentityBody, IdentityPolicy, Inbox, ListedApp,
    };

    use super::*;
    use crate::app::ProtocolSet;
    use crate::app::state::Meta;
    use crate::app::tests::SampleProtocol;
    use crate::client::answers::DirectoryApp;
    use crate::store::{MemoryStore, StoreHandle};

    #[tokio::test]
    async fn test_writer_certs_fetch_entry_writers_stores_standing_and_stamps_missing() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let id_key = IdentityKey::from_secret([91; 32]);
        let own_keys = AppKeys::from_secrets([92; 32], [93; 32]);
        let found_keys = AppKeys::from_secrets([94; 32], [95; 32]);
        let missing_keys = AppKeys::from_secrets([96; 32], [97; 32]);
        let own_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let found_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                found_keys.signing_public(),
                found_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let missing_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                missing_keys.signing_public(),
                missing_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let mut body = IdentityBody::first(
            id_key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", [9; 32]),
            IdentityPolicy::default(),
        );
        body.version = 3;
        body.apps.push(ListedApp {
            app_id: own_cert.app_id(),
            cert: own_cert.hash(),
        });
        body.apps.push(ListedApp {
            app_id: found_cert.app_id(),
            cert: found_cert.hash(),
        });
        body.apps.push(ListedApp {
            app_id: missing_cert.app_id(),
            cert: missing_cert.hash(),
        });
        let doc = IdentityDoc::sign(&id_key, body).unwrap();
        let found_rec = AppRecord::sign(
            &found_keys,
            AppRecordBody::new(&found_cert, Vec::new(), 500),
        )
        .unwrap();

        let unlisted = [77; 16];
        let mut tx = Tx::new("client/wc");
        tx.put(&writer_key(&found_cert.app_id()), &0u64).unwrap();
        tx.put(&writer_key(&missing_cert.app_id()), &0u64).unwrap();
        tx.put(&writer_key(&unlisted), &0u64).unwrap();
        tx.commit(&store).await.unwrap();

        let meta = Meta {
            identity: id_key.public(),
            app_id: own_cert.app_id(),
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
            generation: 1,
        };
        let naming = id_key.naming_key();
        let checked = CheckedWrites::default();
        let protocols = ProtocolSet::new(vec![Arc::new(SampleProtocol::default())]).unwrap();
        let reader = Reader::new("client/wc", store.clone());
        let records = RecordStore::new(
            &reader, &meta, &doc, &naming, &own_cert, &checked, &protocols,
        );
        let directory = Directory {
            identity: doc.clone(),
            apps: vec![DirectoryApp {
                app_id: found_cert.app_id(),
                record: found_rec,
                receive_key: None,
            }],
            directory_version: 1,
            apps_version: 1,
            known_version: None,
            skipped: Vec::new(),
        };

        let mut tx = Tx::new("client/wc");
        let owed = collect_owed_entry_writers(&records, None, &mut tx)
            .await
            .unwrap();
        assert_eq!(owed.len(), 2);
        apply_fetched_entry_writers(meta.identity, &doc, owed, &directory, &mut tx).unwrap();
        tx.commit(&store).await.unwrap();

        let reader = Reader::new("client/wc", store);
        assert!(!reader.exists(&writer_key(&unlisted)).await.unwrap());
        assert!(
            !reader
                .exists(&writer_key(&found_cert.app_id()))
                .await
                .unwrap()
        );
        assert!(
            !store::kept_certs(&reader, id_key.public(), &checked, &found_cert.app_id())
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            reader
                .get::<u64>(&writer_key(&missing_cert.app_id()))
                .await
                .unwrap(),
            Some(3)
        );
    }
}
