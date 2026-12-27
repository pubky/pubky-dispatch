//! Reading the existing installation's verified records before an in-place restore.

use pubky_dispatch_core::enc::unb64_array;
use pubky_dispatch_core::keys::{ScopeKey, ScopeKeys};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::sealed::RecordValue;

use super::{
    Collection, HeldRecord, HeldRow, RecordContent, SharedRecord, collection_prefix, record_key_of,
    store_corrupt,
};
use crate::app::checked::CheckedWrites;
use crate::app::state::{SCAN_PAGE, decode, key};
use crate::app::{AppError, ProtocolSet, uploaded};
use crate::store::StateStore;

/// Each stored record may be several MiB: hold one at a time, of the collection `members`
/// are the policies of, found by the index the installation keeps (`recc/`).
pub(in crate::app) fn records<'a>(
    store: &'a dyn StateStore,
    ns: &'a str,
    selected: &'a AppCert,
    naming: &'a pubky_dispatch_core::ident::NamingKey,
    (owner, protocols): (&'a str, &'a ProtocolSet),
    members: Vec<Collection>,
) -> impl Iterator<Item = Result<SharedRecord, AppError>> + 'a {
    let index = members
        .first()
        .map(|c| collection_prefix(&c.id(&selected.identity(), naming)));
    let mut rows = Vec::new().into_iter();
    let mut after = None;
    let mut last_page = false;
    let mut installed = None;
    let checked = CheckedWrites::default();
    let mut done = false;
    std::iter::from_fn(move || {
        while let (false, Some(index)) = (done, &index) {
            let installed = match &installed {
                Some(cert) => cert,
                None => match previous_cert(store, ns, selected, owner) {
                    Ok(Some(cert)) => installed.insert(cert),
                    Ok(None) => {
                        done = true;
                        break;
                    }
                    Err(error) => {
                        done = true;
                        return Some(Err(error));
                    }
                },
            };
            let Some((row, value)) = rows.next() else {
                if last_page {
                    break;
                }
                match store.scan(ns, index.as_bytes(), after.as_deref(), SCAN_PAGE) {
                    Ok(page) => {
                        last_page = page.len() < usize::try_from(SCAN_PAGE).unwrap_or(usize::MAX);
                        after = page.last().map(|(row, _)| row.clone());
                        rows = page.into_iter();
                    }
                    Err(error) => {
                        done = true;
                        return Some(Err(error.into()));
                    }
                }
                continue;
            };
            let record = record_key(&row, index).and_then(|key| {
                read(
                    store,
                    ns,
                    &key,
                    &decode(&value)?,
                    (installed, selected),
                    (naming, protocols, &checked),
                    &members,
                )
            });
            match record {
                Ok(None) => continue,
                Ok(Some(record)) => return Some(Ok(record)),
                Err(error) => {
                    done = true;
                    return Some(Err(error));
                }
            }
        }
        None
    })
}

fn previous_cert(
    store: &dyn StateStore,
    ns: &str,
    selected: &AppCert,
    owner: &str,
) -> Result<Option<AppCert>, AppError> {
    let owners = store
        .get(ns, key::PROTOCOLS.as_bytes())?
        .ok_or_else(store_corrupt)?;
    let owners: Vec<String> = decode(&owners)?;
    if !owners.iter().any(|name| name == owner) {
        return Ok(None);
    }
    let bytes = store
        .get(ns, key::CERT.as_bytes())?
        .ok_or_else(store_corrupt)?;
    let cert =
        AppCert::verify(&decode(&bytes)?, &selected.identity()).map_err(|_| store_corrupt())?;
    if cert.app_id() != selected.app_id() || cert.signing_key() != selected.signing_key() {
        return Err(store_corrupt());
    }
    Ok(Some(cert))
}

/// The record key an index row under `index` names.
fn record_key(row: &[u8], index: &str) -> Result<[u8; 32], AppError> {
    row.strip_prefix(index.as_bytes())
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .and_then(|rest| unb64_array(rest).ok())
        .ok_or_else(store_corrupt)
}

fn read(
    store: &dyn StateStore,
    ns: &str,
    key: &[u8; 32],
    row: &HeldRow,
    (installed, selected): (&AppCert, &AppCert),
    (naming, protocols, checked): (
        &pubky_dispatch_core::ident::NamingKey,
        &ProtocolSet,
        &CheckedWrites,
    ),
    members: &[Collection],
) -> Result<Option<SharedRecord>, AppError> {
    let bytes = store
        .get(ns, record_key_of(key).as_bytes())?
        .ok_or_else(store_corrupt)?;
    let held: HeldRecord = decode(&bytes)?;
    for member in members {
        held.check_index(&member.name, row)?;
    }
    let scope = &held.policy.read_scope;
    if !installed.holds_scope(scope) || !selected.holds_scope(scope) {
        return Ok(None);
    }
    let Some(collection) = members.iter().find(|c| c.admits(&held.policy)) else {
        return Ok(None);
    };
    if matches!(held.content, RecordContent::Unreadable(_)) {
        return Ok(None);
    }
    let identity = installed.identity();
    let signed = held.signed_write(&identity, checked)?;
    let OpKind::RecordPut(put) = &signed.body().kind else {
        return Err(store_corrupt());
    };
    held.check_put(put, key, collection, &identity, naming, None)?;
    held.check_delete(key, collection, &identity, naming, None, checked)?;
    let epoch = put.value_sealed.data_epoch;
    let mut keys = ScopeKeys::default();
    for name in std::iter::once(scope.as_str()).chain(pubky_dispatch_core::scopes::parent(scope)) {
        if let Some(bytes) = store.get(ns, key::scope(epoch, name).as_bytes())? {
            let held_key: ScopeKey = decode(&bytes)?;
            if held_key.data_epoch != epoch || held_key.scope != name {
                return Err(store_corrupt());
            }
            keys.keys.push(held_key);
            break;
        }
    }
    if keys.keys.is_empty() {
        return Ok(None);
    }
    let opened = put
        .value_sealed
        .open_with(&keys, &identity, key)
        .map_err(|_| store_corrupt())?;
    let matches = match (opened, &held.content) {
        (RecordValue::Json(bytes), RecordContent::Value(cached)) => bytes == *cached,
        (RecordValue::Delete, RecordContent::Deleted) => true,
        _ => false,
    };
    if !matches {
        return Err(store_corrupt());
    }
    let divergent = store
        .get(ns, uploaded::divergent_key(key).as_bytes())?
        .is_some();
    Ok(Some(held.shared(key, divergent, protocols)))
}
