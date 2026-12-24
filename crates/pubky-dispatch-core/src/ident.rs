//! Derived keys and identifiers (Dispatch wire 1.5, 1.7): the Dispatch root, scope and sub-scope
//! keys, the backup key, the naming key and blinded inputs, policy hashes, collection IDs,
//! record keys and invite code hashes.
//!
//! The Dispatch root and everything derived from it are sensitive: whoever holds the root
//! reads all of the identity's sealed data, past and future (Dispatch spec 3.1, 3.5).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::enc::{derive, hash, lp, serde_b64, u64be, unb64};
use crate::error::{Result, invalid};
use crate::labels;

/// `dispatch_root = derive("pubky-dispatch/v1/scope-root", identity secret)` (Dispatch wire 1.5).
///
/// Only the signer computes it; it is never granted or delivered. It yields every scope key
/// of every data epoch and the naming key.
pub fn dispatch_root(identity_secret: &[u8; 32]) -> [u8; 32] {
    derive(labels::derive::SCOPE_ROOT, &[identity_secret])
}

/// `scope_key(e, s) = derive("pubky-dispatch/v1/scope-key", dispatch_root, u64(e), s)`, for a
/// scope name `s` without a sub-scope (Dispatch wire 1.5).
///
/// It comes from the Dispatch's own derivation, so no Pubky grant on any path reveals it
/// (Dispatch spec 3.5).
pub fn scope_key(dispatch_root: &[u8; 32], data_epoch: u64, scope: &str) -> [u8; 32] {
    derive(
        labels::derive::SCOPE_KEY,
        &[dispatch_root, &u64be(data_epoch), scope.as_bytes()],
    )
}

/// `sub_scope_key(e, name:<sub>) = derive("pubky-dispatch/v1/sub-scope-key", scope_key(e,
/// name), sub)` (Dispatch wire 1.5).
///
/// An app holding `name` derives every sub-scope's key from its `name` key; an app holding
/// only the sub-scope gets the key in its key bundles and can't work back to the parent's.
pub fn sub_scope_key(parent_key: &[u8; 32], sub: &str) -> [u8; 32] {
    derive(labels::derive::SUB_SCOPE_KEY, &[parent_key, sub.as_bytes()])
}

/// The key of any scope at a data epoch, a sub-scope `name:<sub>` included, from the
/// Dispatch root (Dispatch wire 1.5).
pub fn key_of_scope(dispatch_root: &[u8; 32], data_epoch: u64, scope: &str) -> [u8; 32] {
    match scope.split_once(':') {
        Some((name, sub)) => {
            let parent = Zeroizing::new(scope_key(dispatch_root, data_epoch, name));
            sub_scope_key(&parent, sub)
        }
        None => scope_key(dispatch_root, data_epoch, scope),
    }
}

/// The backup key's X25519 secret: `derive("pubky-dispatch/v1/backup-key", identity secret)`,
/// clamped (Dispatch wire 1.5, 3.13).
///
/// Only a holder of the identity key derives it, and it opens every signer backup of the
/// identity.
pub fn backup_secret(identity_secret: &[u8; 32]) -> [u8; 32] {
    crate::keys::clamp(derive(labels::derive::BACKUP_KEY, &[identity_secret]))
}

/// An identity's naming key: `derive("pubky-dispatch/v1/naming", dispatch_root)` (Dispatch wire
/// 1.5).
///
/// It blinds natural keys and a protocol's claim inputs, so the keys of records and claims
/// don't name their counterparty. It hides inputs from the service, not data from apps, so
/// it never rotates. Its `Debug` output never shows the key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NamingKey(#[serde(with = "serde_b64")] [u8; 32]);

impl std::fmt::Debug for NamingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NamingKey(..)")
    }
}

impl NamingKey {
    /// The naming key of the identity with this Dispatch root.
    pub fn from_root(dispatch_root: &[u8; 32]) -> Self {
        Self(derive(labels::derive::NAMING, &[dispatch_root]))
    }

    /// A naming key from its 32 bytes, as a key bundle delivers it.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The key's bytes. Sensitive.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// `blind(x) = derive("pubky-dispatch/v1/name", naming_key, x)` (Dispatch wire 1.5).
    pub fn blind(&self, input: &[u8]) -> [u8; 32] {
        derive(labels::derive::NAME, &[&self.0, input])
    }

    /// Blind a record's natural key within its collection (Dispatch wire 1.5).
    pub fn record_blind(&self, collection: &[u8; 32], natural_key: &[u8]) -> [u8; 32] {
        derive(
            labels::derive::RECORD_BLIND,
            &[&self.0, collection, natural_key],
        )
    }

    /// The address of a natural key under the signed policy (Dispatch wire 1.5).
    ///
    /// # Errors
    ///
    /// Returns the error from [`Policy::hash`] for an invalid policy.
    pub fn record_key(
        &self,
        collection: &[u8; 32],
        natural_key: &[u8],
        policy: &Policy,
    ) -> Result<[u8; 32]> {
        Ok(record_key_from_blinded(
            collection,
            &self.record_blind(collection, natural_key),
            &policy.hash()?,
        ))
    }
}

/// A shared record's fixed read, create, update and delete authority and permanence (Dispatch spec 10.3).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    /// The scope needed to read and to write; values are sealed under its key.
    pub read_scope: String,
    /// The scopes that allow updates, and creation when no create scope is set.
    /// Sorted ascending by bytes, without duplicates.
    pub write_scopes: Vec<String>,
    /// When present, the scope required for a write with a zero expected version.
    #[serde(
        default,
        deserialize_with = "present_scope",
        skip_serializing_if = "Option::is_none"
    )]
    pub create_scope: Option<Box<str>>,
    /// When present, an additional scope required to delete (Dispatch wire 6.2).
    #[serde(
        default,
        deserialize_with = "present_scope",
        skip_serializing_if = "Option::is_none"
    )]
    pub delete_scope: Option<Box<str>>,
    /// `Some` for a permanent policy (Dispatch wire 6.2 `permanent`), `None` for an ordinary
    /// one.
    pub permanent: Option<Permanent>,
}

/// A missing role defaults to none; a present role must be a string (Dispatch wire 6.2).
fn present_scope<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<str>>, D::Error> {
    Box::<str>::deserialize(d).map(Some)
}

/// A permanent policy's member (Dispatch wire 6.2, Dispatch spec 10.3.1): its records are never
/// deleted while the account is in `generation` or before, and, with `generation` named, are
/// created only in it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Permanent {
    /// The generation the policy names, at least 1, or `None` for none: then its records are
    /// never deleted.
    pub generation: Option<u64>,
}

impl Policy {
    /// An ordinary policy, with its write scopes sorted and without duplicates.
    pub fn new(read_scope: &str, write_scopes: &[&str]) -> Self {
        let mut write_scopes: Vec<String> = write_scopes.iter().map(|s| (*s).to_owned()).collect();
        write_scopes.sort();
        write_scopes.dedup();
        Self {
            read_scope: read_scope.to_owned(),
            write_scopes,
            create_scope: None,
            delete_scope: None,
            permanent: None,
        }
    }

    /// Require this scope for the original create (Dispatch wire 6.2).
    #[must_use]
    pub fn with_create_scope(mut self, scope: &str) -> Self {
        self.create_scope = Some(scope.into());
        self
    }

    /// Require this scope in addition to a write scope for deletion (Dispatch wire 6.2).
    #[must_use]
    pub fn with_delete_scope(mut self, scope: &str) -> Self {
        self.delete_scope = Some(scope.into());
        self
    }

    /// Whether a reader needs dated authority even for an own write (Dispatch wire 6.2).
    pub fn has_operation_scopes(&self) -> bool {
        self.create_scope.is_some() || self.delete_scope.is_some()
    }

    /// Whether one certificate grants every scope this signed write needs, the read scope
    /// among them (Dispatch wire 6.2): only a holder of the read scope's key can have sealed
    /// the value it signs.
    pub fn allows_write(
        &self,
        base: crate::ops::RecordVersion,
        delete: bool,
        cert: &crate::records::AppCert,
    ) -> bool {
        if !cert.holds_scope(&self.read_scope) {
            return false;
        }
        if base.is_none() {
            if delete {
                return false;
            }
            if let Some(create) = &self.create_scope {
                return cert.holds_scope(create);
            }
        }
        self.write_scopes
            .iter()
            .any(|scope| cert.holds_scope(scope))
            && (!delete
                || self
                    .delete_scope
                    .as_ref()
                    .is_none_or(|scope| cert.holds_scope(scope)))
    }

    /// This policy made permanent, naming `generation` or none (Dispatch spec 10.3.1).
    #[must_use]
    pub fn permanent(mut self, generation: Option<u64>) -> Self {
        self.permanent = Some(Permanent { generation });
        self
    }

    /// The policy hash, with the optional create, delete and permanent pairs in order
    /// after the counted write scopes (Dispatch wire 1.5).
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] unless there is at least one write scope and they are
    /// sorted ascending by bytes without duplicates. A named create or delete scope must
    /// follow the scope grammar, and a named permanent generation must be at least 1.
    pub fn hash(&self) -> Result<[u8; 32]> {
        if self.write_scopes.is_empty() {
            return invalid("Dispatch wire 1.5: a policy needs at least one write scope");
        }
        if self.write_scopes.windows(2).any(|w| w[0] >= w[1]) {
            return invalid(
                "Dispatch wire 1.5: write scopes must be sorted ascending without duplicates",
            );
        }
        if self.permanent.is_some_and(|p| p.generation == Some(0)) {
            return invalid("Dispatch wire 6.2: a permanent policy's generation is at least 1");
        }
        if [&self.create_scope, &self.delete_scope]
            .into_iter()
            .flatten()
            .any(|scope| !crate::scopes::is_scope(scope))
        {
            return invalid("Dispatch wire 6.2: invalid record scope");
        }
        let count = u64be(self.write_scopes.len() as u64);
        let mut parts: Vec<&[u8]> = vec![
            labels::derive::POLICY.as_bytes(),
            self.read_scope.as_bytes(),
            &count,
        ];
        parts.extend(self.write_scopes.iter().map(String::as_bytes));
        if let Some(scope) = &self.create_scope {
            parts.push(labels::policy_tag::CREATE_SCOPE.as_bytes());
            parts.push(scope.as_bytes());
        }
        if let Some(scope) = &self.delete_scope {
            parts.push(labels::policy_tag::DELETE_SCOPE.as_bytes());
            parts.push(scope.as_bytes());
        }
        let generation = self.permanent.map(|p| u64be(p.generation.unwrap_or(0)));
        if let Some(generation) = &generation {
            parts.push(labels::policy_tag::PERMANENT.as_bytes());
            parts.push(generation);
        }
        Ok(hash(&lp(&parts)))
    }
}

/// The opaque ID of an identity's canonical collection name (Dispatch wire 1.5).
///
/// Pass the protocol's canonical name prefixed with its protocol root, as for kinds
/// (Dispatch spec 1, Dispatch wire 1.5), since the ID depends on the exact UTF-8 bytes.
pub fn collection_id(identity: &[u8; 32], naming: &NamingKey, name: &str) -> [u8; 32] {
    derive(
        labels::derive::COLLECTION_ID,
        &[identity, &naming.0, name.as_bytes()],
    )
}

/// The address derived from the three signed record inputs (Dispatch wire 1.5).
pub fn record_key_from_blinded(
    collection: &[u8; 32],
    blinded: &[u8; 32],
    policy_hash: &[u8; 32],
) -> [u8; 32] {
    derive(labels::derive::RECORD, &[collection, blinded, policy_hash])
}

/// The smallest number of random bytes in an invite code (Dispatch wire 1.7).
pub const INVITE_CODE_MIN_BYTES: usize = 16;

/// An invite code's hash: `hash(code bytes)`, the code decoded from base64url (Dispatch wire
/// 1.5, 1.7).
///
/// # Errors
///
/// [`crate::Error::Invalid`] if the code isn't base64url of at least 16 bytes.
pub fn invite_code_hash(code: &str) -> Result<[u8; 32]> {
    let bytes = unb64(code)?;
    if bytes.len() < INVITE_CODE_MIN_BYTES {
        return invalid("Dispatch wire 1.7: an invite code holds at least 16 random bytes");
    }
    Ok(hash(&bytes))
}

/// The link that shows an invite code: `pubky://<id>?dispatch=invite&code=<code>` (Dispatch wire
/// 1.7).
pub fn invite_code_uri(identity: &[u8; 32], code: &str) -> String {
    format!(
        "pubky://{}?dispatch=invite&code={code}",
        crate::enc::pubky_id(identity)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collection_id_binds_owner_and_exact_name() {
        let naming = NamingKey::from_bytes([9; 32]);
        let id = collection_id(&[1; 32], &naming, "tasks");
        let restored = NamingKey::from_bytes(naming.to_bytes());
        assert_eq!(id, collection_id(&[1; 32], &restored, "tasks"));
        assert_ne!(id, collection_id(&[2; 32], &naming, "tasks"));
        assert_ne!(
            id,
            collection_id(&[1; 32], &NamingKey::from_bytes([8; 32]), "tasks")
        );
        let other = collection_id(&[1; 32], &naming, "tasks.items");
        assert_ne!(
            naming.record_blind(&id, b"item"),
            naming.record_blind(&other, b"item")
        );
        assert_eq!(
            naming.blind(b"item"),
            derive("pubky-dispatch/v1/name", &[&[9; 32], b"item"])
        );
    }

    #[test]
    fn test_policy_hash_requires_sorted_unique_write_scopes() {
        let sorted = Policy {
            read_scope: "a".into(),
            write_scopes: vec!["a".into(), "b".into()],
            create_scope: None,
            delete_scope: None,
            permanent: None,
        };
        assert!(sorted.hash().is_ok());
        let unsorted = Policy {
            read_scope: "a".into(),
            write_scopes: vec!["b".into(), "a".into()],
            create_scope: None,
            delete_scope: None,
            permanent: None,
        };
        assert!(unsorted.hash().is_err());
        let empty = Policy {
            read_scope: "a".into(),
            write_scopes: Vec::new(),
            create_scope: None,
            delete_scope: None,
            permanent: None,
        };
        assert!(empty.hash().is_err());
        assert_eq!(Policy::new("a", &["b", "a", "b"]).hash(), sorted.hash());
    }

    #[test]
    fn test_create_scope_is_bound_to_the_role_and_permanence() {
        let uniform = Policy::new("tasks", &["tasks_edit"]);
        let split = uniform.clone().with_create_scope("tasks_edit");
        assert_ne!(uniform.hash().unwrap(), split.hash().unwrap());
        assert_ne!(
            split.hash().unwrap(),
            split.clone().permanent(None).hash().unwrap()
        );
        assert_ne!(
            split.hash().unwrap(),
            split
                .clone()
                .with_create_scope("tasks_open")
                .hash()
                .unwrap()
        );
        assert!(uniform.with_create_scope("invalid scope").hash().is_err());
    }

    #[test]
    fn test_policy_hash_optional_pairs_are_distinct() {
        let base = Policy::new("read", &["edit"]);
        assert_eq!(
            base.hash().unwrap(),
            hash(&lp(&[
                b"pubky-dispatch/v1/policy",
                b"read",
                &u64be(1),
                b"edit"
            ]))
        );
        let mut hashes = std::collections::HashSet::new();
        for policy in [
            base.clone(),
            base.clone().with_create_scope("edit"),
            base.clone().with_delete_scope("edit"),
            base.with_create_scope("edit").with_delete_scope("edit"),
        ] {
            for p in [
                policy.clone(),
                policy.clone().permanent(None),
                policy.permanent(Some(1)),
            ] {
                assert!(hashes.insert(p.hash().unwrap()));
            }
        }
    }

    #[test]
    fn test_policy_hash_permanent_tag_and_generation() {
        let ordinary = Policy::new("a", &["a"]);
        let none = ordinary.clone().permanent(None);
        let named = ordinary.clone().permanent(Some(3));
        let hashes = [
            ordinary.hash().unwrap(),
            none.hash().unwrap(),
            named.hash().unwrap(),
        ];
        assert_ne!(hashes[0], hashes[1]);
        assert_ne!(hashes[1], hashes[2]);
        let count = u64be(1);
        let zero = u64be(0);
        let parts: [&[u8]; 6] = [
            b"pubky-dispatch/v1/policy",
            b"a",
            &count,
            b"a",
            b"permanent",
            &zero,
        ];
        assert_eq!(hashes[1], hash(&lp(&parts)));
        assert!(ordinary.permanent(Some(0)).hash().is_err());
    }

    #[test]
    fn test_key_of_scope_derives_sub_scopes_from_their_parent() {
        let root = [3u8; 32];
        let parent = scope_key(&root, 2, "name");
        assert_eq!(key_of_scope(&root, 2, "name"), parent);
        assert_eq!(
            key_of_scope(&root, 2, "name:sub"),
            sub_scope_key(&parent, "sub")
        );
        assert_ne!(key_of_scope(&root, 1, "name"), parent);
    }

    #[test]
    fn test_invite_code_hash_requires_sixteen_bytes() {
        assert!(invite_code_hash("IRrC78oNIjZ4hcet2fYnJQ").is_ok());
        assert!(invite_code_hash("IRrC78oNIjZ4hcet2fYn").is_err());
        assert!(invite_code_hash("not base64url!").is_err());
    }

    #[test]
    fn test_naming_key_debug_hides_the_key() {
        let key = NamingKey::from_bytes([0xAB; 32]);
        assert_eq!(format!("{key:?}"), "NamingKey(..)");
    }
}
