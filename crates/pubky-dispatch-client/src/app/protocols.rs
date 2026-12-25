//! The protocols an app runs: a [`ProtocolSet`], and how the app routes each callback to
//! one of them.
//!
//! One certificate may hold the scopes of several protocols, so one app takes part in each
//! of them under one App ID (Dispatch spec 3.2, wire 3.1 "Several protocols"). Each protocol
//! has a name, and each scope root and kind prefix belongs to the protocol whose name owns
//! it (Dispatch spec 3.3 "Scope roots", wire 3.1). The app routes by that rule:
//!
//! - **By kind:** a message's checks 6, 8 and 10, its receive step, its opaque members, and
//!   a sender's checks of a recipient go to the protocol owning the kind's prefix. A kind no
//!   registered protocol owns fails check 8 and is dropped, so one protocol's scopes never
//!   authorize another's kinds, and only the owner ever judges its kinds.
//! - **By scope root:** whether a scope has keys ([`super::Protocol::has_keys`]). A scope
//!   no registered protocol owns has none, and an app whose certificate holds one doesn't
//!   start ([`ProtocolSet::unowned_root`]).
//! - **By collection:** record marks and regressions, and a sent message's record write.
//! - **To every protocol:** what carries no kind, such as an entry the app can't read, a
//!   `missed` item, a deny list change or gap, and a provider loss. Each protocol's answer
//!   is its own: one that fails is owed to that protocol alone.
//!
//! Each protocol's local state lives under its own prefix (`p/<name>/`, `STATE.md`): the
//! app qualifies every write where it enters, so one protocol's writes, a
//! `DeletePrefix` of everything included, never reach another's state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::json::OpaqueMember;
use pubky_dispatch_core::message::{Message, MessagePlaintext};
use pubky_dispatch_core::receive::KindRules;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::scopes::{is_protocol_name, owns_root};

use super::error::{AppError, Refusal};
use super::events::CertificateRefusal;
use super::protocol::{LocalWrite, OpaqueRule, Protocol, ReceivedMessage, WriteBase};
use super::records::{Collection, CollectionPolicies, PolicyFamily};

/// The protocols an app runs, in the order the host registers them, each under its
/// [`Protocol::name`]. [`super::App::join`], [`super::App::load`] and
/// [`super::App::restore`] take one; cloning it shares the protocols.
#[derive(Clone)]
pub struct ProtocolSet {
    protocols: Vec<Registered>,
}

/// One protocol of a set, with the name it gave when registered.
#[derive(Clone)]
pub(crate) struct Registered {
    pub(crate) name: String,
    pub(crate) protocol: Arc<dyn Protocol>,
}

/// The set of one protocol, checked when an app is built with it: [`super::App::join`],
/// [`super::App::load`] and [`super::App::restore`] refuse it as [`ProtocolSet::new`] would.
impl From<Arc<dyn Protocol>> for ProtocolSet {
    fn from(protocol: Arc<dyn Protocol>) -> Self {
        Self {
            protocols: vec![Registered {
                name: protocol.name(),
                protocol,
            }],
        }
    }
}

/// As the set of an `Arc<dyn Protocol>`.
impl<P: Protocol + 'static> From<Arc<P>> for ProtocolSet {
    fn from(protocol: Arc<P>) -> Self {
        Self::from(protocol as Arc<dyn Protocol>)
    }
}

impl std::fmt::Debug for ProtocolSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.names()).finish()
    }
}

/// The root of a message kind: its prefix, before the first `.` (Dispatch wire 5.1).
fn kind_root(kind: &str) -> &str {
    kind.split_once('.').map_or(kind, |(root, _)| root)
}

/// The root of a scope: its name, before any `:` (Dispatch wire 3.1).
fn scope_root(scope: &str) -> &str {
    scope.split_once(':').map_or(scope, |(root, _)| root)
}

impl ProtocolSet {
    /// The set of `protocols`, in this order. A protocol may give several policy members
    /// of one collection; that collection name still belongs to only that protocol.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an empty list, a name that isn't a protocol name (1 to 32
    /// characters of `a-z` and `0-9`, starting with a letter: Dispatch wire 3.1 "Scope roots"),
    /// a name given twice, or a collection name two protocols give.
    pub fn new(protocols: Vec<Arc<dyn Protocol>>) -> Result<Self, AppError> {
        let set = Self {
            protocols: protocols
                .into_iter()
                .map(|protocol| Registered {
                    name: protocol.name(),
                    protocol,
                })
                .collect(),
        };
        set.validate()?;
        Ok(set)
    }

    /// The rules [`ProtocolSet::new`] checks, checked again by the app's constructors for a
    /// set made from one protocol ([`From`]).
    pub(crate) fn validate(&self) -> Result<(), AppError> {
        if self.protocols.is_empty() {
            return Err(Refusal::Usage("a protocol set needs a protocol".into()).into());
        }
        let mut collections = std::collections::BTreeMap::new();
        for (at, registered) in self.protocols.iter().enumerate() {
            let name = &registered.name;
            if !is_protocol_name(name) {
                return Err(Refusal::Usage(format!("`{name}` isn't a protocol name")).into());
            }
            if self.protocols.iter().take(at).any(|r| &r.name == name) {
                return Err(Refusal::Usage(format!("the protocol `{name}` is given twice")).into());
            }
            for collection in registered.protocol.collections() {
                if let Some(owner) = collections.insert(collection.name.clone(), name)
                    && owner != name
                {
                    return Err(Refusal::Usage(format!(
                        "the collection `{}` is given by two protocols",
                        collection.name
                    ))
                    .into());
                }
            }
        }
        Ok(())
    }

    /// The set of one protocol.
    ///
    /// # Errors
    ///
    /// As [`ProtocolSet::new`].
    pub fn single(protocol: Arc<dyn Protocol>) -> Result<Self, AppError> {
        Self::new(vec![protocol])
    }

    /// The names of the protocols, in registration order.
    pub fn names(&self) -> Vec<String> {
        self.protocols.iter().map(|r| r.name.clone()).collect()
    }

    /// The protocol registered under `name`.
    pub fn get(&self, name: &str) -> Option<&Arc<dyn Protocol>> {
        self.protocols
            .iter()
            .find(|r| r.name == name)
            .map(|r| &r.protocol)
    }

    /// Whether a protocol is registered under `name`.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Registered> {
        self.protocols.iter()
    }

    pub(super) fn without(&self, name: &str) -> Result<Self, AppError> {
        let mut remaining = self.clone();
        remaining.protocols.retain(|r| r.name != name);
        remaining.validate()?;
        Ok(remaining)
    }

    /// The protocol owning `kind`'s prefix.
    pub(crate) fn of_kind(&self, kind: &str) -> Option<&Registered> {
        let root = kind_root(kind);
        self.protocols.iter().find(|r| owns_root(&r.name, root))
    }

    /// The protocol owning `scope`'s root.
    pub(crate) fn of_scope(&self, scope: &str) -> Option<&Registered> {
        let root = scope_root(scope);
        self.protocols.iter().find(|r| owns_root(&r.name, root))
    }

    /// The protocol giving the collection `name`.
    pub(crate) fn of_collection(&self, name: &str) -> Option<&Registered> {
        self.protocols
            .iter()
            .find(|r| r.protocol.collections().iter().any(|c| c.name == name))
    }

    /// The registered protocol other than `name` that a record belongs to, if one does: the
    /// one giving a collection named `collection`, or owning the root of `read_scope`,
    /// under whose key the record's value is sealed (Dispatch spec 3.3). A protocol writes
    /// only its own records, so its step never changes what another protocol sees or uses
    /// another's key.
    pub(crate) fn foreign_owner(
        &self,
        name: &str,
        collection: Option<&str>,
        read_scope: &str,
    ) -> Option<&str> {
        collection
            .and_then(|collection| self.of_collection(collection))
            .into_iter()
            .chain(self.of_scope(read_scope))
            .map(|registered| registered.name.as_str())
            .find(|owner| *owner != name)
    }

    /// The root of a scope of `cert` that no registered protocol owns, if one is. Key bundle
    /// parts hold exactly the keys of the certificate's scopes that have keys, and only a
    /// scope's own protocol knows whether it has any (Dispatch spec 3.5, wire 3.5): with such a
    /// scope the app can't tell an exact part from a wrong one, so it doesn't start.
    pub(crate) fn unowned_root(&self, cert: &AppCert) -> Option<String> {
        cert.scopes()
            .iter()
            .find(|scope| self.of_scope(scope).is_none())
            .map(|scope| scope_root(scope).to_owned())
    }

    /// [`Refusal::Usage`] when [`ProtocolSet::unowned_root`] finds a root.
    pub(crate) fn check_cert(&self, cert: &AppCert) -> Result<(), AppError> {
        match self.unowned_root(cert) {
            None => Ok(()),
            Some(root) => Err(Refusal::Usage(format!(
                "the certificate holds the scope root `{root}`, which no registered protocol \
                 owns: register every protocol whose scopes the certificate holds"
            ))
            .into()),
        }
    }

    /// Each protocol's check of the app's own certificate
    /// ([`Protocol::check_own_certificate`]), in registration order.
    pub(crate) fn check_own_certificate(&self, cert: &AppCert) -> Result<(), AppError> {
        for r in &self.protocols {
            r.protocol
                .check_own_certificate(cert)
                .map_err(|reason| Refusal::Certificate {
                    protocol: r.name.clone(),
                    reason,
                })?;
        }
        Ok(())
    }

    /// Why the app can't take `cert` as its own, if it can't: a scope root no registered
    /// protocol owns ([`ProtocolSet::check_cert`]), or a protocol's refusal
    /// ([`ProtocolSet::check_own_certificate`]), in that order, as at a join or a load.
    pub(crate) fn certificate_refusal(&self, cert: &AppCert) -> Option<CertificateRefusal> {
        if let Some(root) = self.unowned_root(cert) {
            return Some(CertificateRefusal::UnownedRoot(root));
        }
        self.protocols.iter().find_map(|r| {
            r.protocol.check_own_certificate(cert).err().map(|reason| {
                CertificateRefusal::Protocol {
                    protocol: r.name.clone(),
                    reason,
                }
            })
        })
    }

    /// Whether `scope` has keys, by its root's protocol; `false` for a root none owns.
    pub(crate) fn has_keys(&self, scope: &str) -> bool {
        self.of_scope(scope)
            .is_some_and(|r| r.protocol.has_keys(scope))
    }

    /// The kinds the app's record accepts for `cert`: each protocol's, in registration
    /// order, each kept only when that protocol owns it.
    pub(crate) fn accepts(&self, cert: &AppCert) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.protocols {
            for kind in r.protocol.accepts(cert) {
                if owns_root(&r.name, kind_root(&kind)) && !out.contains(&kind) {
                    out.push(kind);
                }
            }
        }
        out
    }

    /// Whether `cert`'s app may receive `kind`, by the kind's protocol.
    pub(crate) fn receives(&self, kind: &str, cert: &AppCert) -> bool {
        self.of_kind(kind)
            .is_some_and(|r| r.protocol.receives(kind, cert))
    }

    /// Every protocol's collections, in registration order.
    pub(crate) fn collections(&self) -> Vec<Collection> {
        self.protocols
            .iter()
            .flat_map(|r| r.protocol.collections())
            .collect()
    }

    /// The opaque members of `kind`'s protocol: only its rules apply to its bodies, so a
    /// rule for every kind covers every kind of that protocol alone.
    pub(crate) fn opaque_of_kind(&self, kind: &str) -> Vec<OpaqueRule> {
        self.of_kind(kind)
            .map(|r| r.protocol.opaque_members())
            .unwrap_or_default()
    }

    /// The opaque members of the protocol of the kind a message plaintext's JSON names,
    /// read without its other members; none when no kind reads, and the checks then refuse
    /// the message on their own.
    pub(crate) fn opaque_of_json(&self, json: &[u8]) -> Vec<OpaqueRule> {
        kind_of_json(json)
            .map(|kind| self.opaque_of_kind(&kind))
            .unwrap_or_default()
    }

    /// Check 10 of a message, by its kind's protocol.
    pub(crate) fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        match self.of_kind(&message.message.kind) {
            Some(r) => r.protocol.check_body(message),
            None => Err(NO_OWNER.into()),
        }
    }

    /// Whether the owner of this signed first message admits its recipient (Dispatch spec 7).
    pub(crate) fn adds_reply(&self, message: &Message, plaintext: &MessagePlaintext) -> bool {
        self.of_kind(&message.kind).is_some_and(|owner| {
            owner.protocol.adds_reply(&message.kind)
                && owner.protocol.message_adds_reply(message, plaintext)
        })
    }

    /// A record's mark, by its collection's protocol; none for a collection none gives.
    pub(crate) fn record_seen(
        &self,
        collection: &str,
        seen: Option<&[u8]>,
        value: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        self.of_collection(collection)
            .and_then(|r| r.protocol.record_seen(collection, seen, value))
    }

    /// A record regression, by its collection's protocol.
    pub(crate) fn record_regression(
        &self,
        collection: &str,
        seen: Option<&[u8]>,
        value: Option<&[u8]>,
        base: WriteBase,
    ) -> Option<String> {
        self.of_collection(collection)
            .and_then(|r| r.protocol.record_regression(collection, seen, value, base))
    }

    /// Whether the records of `collection` under `policy` belong to a history
    /// ([`Protocol::history_of`]).
    pub(crate) fn has_history(&self, collection: &str, policy: &Policy) -> bool {
        self.history_of(collection, policy).is_some()
    }

    /// The policies registered under each collection name.
    pub(crate) fn collection_policies(&self) -> Result<BTreeSet<CollectionPolicies>, AppError> {
        self.collections()
            .iter()
            .map(Collection::policies)
            .collect()
    }

    /// The history the records of `collection` under `policy` belong to
    /// ([`Protocol::history_of`]).
    pub(crate) fn history_of(&self, collection: &str, policy: &Policy) -> Option<super::History> {
        self.of_collection(collection)
            .and_then(|r| r.protocol.history_of(collection, policy))
    }

    /// The names of the collections that can hold history records, those whose records are
    /// permanent in every generation (Dispatch spec 10.4). A protocol may name the histories of
    /// sub-scopes only, so what it answers for a collection of them says nothing here.
    pub(crate) fn history_collections(&self) -> BTreeSet<String> {
        self.collections()
            .into_iter()
            .filter(|c| is_permanent_in_every_generation(&c.policy))
            .map(|c| c.name)
            .collect()
    }

    /// Put `collections` in the order to list them: one that history records lie in after every one
    /// whose records they tell of, however they are registered (Dispatch spec 10.4). One name can
    /// have both, records that move and the history records of another collection. Only two that
    /// hold each other's history records have no such order.
    pub(crate) fn sort_for_listing(&self, collections: &mut [Collection]) {
        let histories = self.history_collections();
        let moving: BTreeSet<_> = self
            .collections()
            .into_iter()
            .filter(may_have_a_history)
            .map(|c| c.name)
            .collect();
        // Among those with both, each comes after the ones before it: a round for each step.
        let mut places: BTreeMap<String, usize> = BTreeMap::new();
        for _ in 0..collections.len() {
            for collection in collections.iter() {
                let next = places.get(&collection.name).map_or(1, |place| place + 1);
                for history in self.histories_of(collection) {
                    let place = places.entry(history).or_default();
                    *place = next.max(*place);
                }
            }
        }
        // One with history records alone comes last, whatever the protocol says of `any`.
        collections.sort_by_cached_key(|c| {
            let tells = histories.contains(&c.name);
            let only_tells = tells && !moving.contains(&c.name);
            (tells, only_tells, places.get(&c.name).copied())
        });
    }

    /// The names of the other collections that the history records of `collection`'s records lie
    /// in. A protocol may name the histories of sub-scopes only, so it is asked for one too, by a
    /// name that stands for any.
    fn histories_of(&self, collection: &Collection) -> impl Iterator<Item = String> {
        let sub_scope = collection.sub_scope_policy("any").ok();
        let policies = [Some(collection.policy.clone()), sub_scope];
        policies
            .into_iter()
            .flatten()
            .filter_map(|policy| self.history_of(&collection.name, &policy))
            .map(|history| history.record.collection.name)
            .filter(|name| *name != collection.name)
    }

    /// Refuse a local delete in a collection whose protocol forbids it, or whose records leave
    /// the Dispatch only through their history (Dispatch spec 10.3, 10.4).
    pub(crate) fn check_delete(&self, collection: &Collection) -> Result<(), Refusal> {
        if self.has_history(&collection.name, &collection.policy) {
            return Err(Refusal::Usage(
                "Dispatch spec 10.3: records of this collection leave the Dispatch through their \
                 history only"
                    .into(),
            ));
        }
        if self.delete_forbidden(&collection.name) {
            return Err(Refusal::Usage(
                "protocol forbids deleting records in this collection".into(),
            ));
        }
        Ok(())
    }

    /// Whether the owning protocol forbids deleting records in `collection`.
    pub(crate) fn delete_forbidden(&self, collection: &str) -> bool {
        self.of_collection(collection)
            .is_some_and(|r| r.protocol.delete_forbidden(collection))
    }
}

/// Whether records of `collection` can move to a history: ordinary ones (Dispatch spec 10.4).
fn may_have_a_history(collection: &Collection) -> bool {
    collection.policy.permanent.is_none() && collection.family != PolicyFamily::PermanentGenerations
}

/// Whether records under `policy` are permanent whatever the generation, as history records are
/// (Dispatch spec 10.4).
pub(crate) fn is_permanent_in_every_generation(policy: &Policy) -> bool {
    policy.permanent.is_some_and(|p| p.generation.is_none())
}

/// The `kind` a message plaintext's JSON names, read without its other members.
pub(crate) fn kind_of_json(json: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct KindOnly {
        kind: String,
    }
    serde_json::from_slice::<KindOnly>(json)
        .ok()
        .map(|read| read.kind)
}

/// Every member of a message's `body`, named opaque: how the app reads the common fields
/// of signed bytes it already authenticated and keeps, such as its outbox or an input
/// waiting in custody (Dispatch wire 1.1, 5.1). The body's number rules are its protocol's,
/// which the host may change between runs; they are judged when the message is handled,
/// never when kept bytes are read for what they are, so a changed rule never makes kept
/// bytes unreadable. `None` for JSON without an object `body`.
pub(crate) struct OpaqueBody(Vec<String>);

impl OpaqueBody {
    pub(crate) fn of(json: &[u8]) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_slice(json).ok()?;
        Some(Self(
            value.get("body")?.as_object()?.keys().cloned().collect(),
        ))
    }

    pub(crate) fn members(&self) -> Vec<OpaqueMember<'_>> {
        self.0
            .iter()
            .map(|member| OpaqueMember { kind: None, member })
            .collect()
    }
}

/// The message whose JSON the app already authenticated and keeps, read for its common
/// fields with every body member opaque ([`OpaqueBody`]); `None` when it doesn't read as
/// a message.
pub(crate) fn kept_message(json: &[u8]) -> Option<Message> {
    Message::parse(json, &OpaqueBody::of(json)?.members()).ok()
}

/// The `kind` of an encoded message plaintext, as an entry stored locally keeps it.
pub(crate) fn kind_of_plaintext(encoded: &[u8]) -> Option<String> {
    pubky_dispatch_core::message::MessagePlaintext::decode(encoded)
        .ok()
        .and_then(|plaintext| kind_of_json(plaintext.json()))
}

/// Why a message of a kind no registered protocol owns is dropped at check 8.
pub(crate) const NO_OWNER: &str = "no protocol of this app takes the kind";

/// The separator between a protocol's name and its keys in the app's local state.
const NAME_END: u8 = b'/';

/// `key`, of the key space of the protocol `name`, as the app keeps it: `<name>/<key>`,
/// under the local-state prefix (`p/`).
pub(crate) fn qualified_key(name: &str, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len().saturating_add(1).saturating_add(key.len()));
    out.extend_from_slice(name.as_bytes());
    out.push(NAME_END);
    out.extend_from_slice(key);
    out
}

/// `writes` of the protocol `name`, qualified: each key and prefix as [`qualified_key`]
/// gives it, so they land under that protocol's prefix alone.
pub(crate) fn qualify(name: &str, writes: impl IntoIterator<Item = LocalWrite>) -> Vec<LocalWrite> {
    writes
        .into_iter()
        .map(|write| match write {
            LocalWrite::Put { key, value } => LocalWrite::Put {
                key: qualified_key(name, &key),
                value,
            },
            LocalWrite::Delete { key } => LocalWrite::Delete {
                key: qualified_key(name, &key),
            },
            LocalWrite::DeletePrefix { prefix } => LocalWrite::DeletePrefix {
                prefix: qualified_key(name, &prefix),
            },
        })
        .collect()
}

/// The writes of `qualified` that are the protocol `name`'s, in its own key space.
pub(crate) fn unqualify(name: &str, qualified: &[LocalWrite]) -> Vec<LocalWrite> {
    let own = qualified_key(name, b"");
    let strip = |key: &[u8]| key.strip_prefix(own.as_slice()).map(<[u8]>::to_vec);
    qualified
        .iter()
        .filter_map(|write| match write {
            LocalWrite::Put { key, value } => strip(key).map(|key| LocalWrite::Put {
                key,
                value: value.clone(),
            }),
            LocalWrite::Delete { key } => strip(key).map(|key| LocalWrite::Delete { key }),
            LocalWrite::DeletePrefix { prefix } => {
                strip(prefix).map(|prefix| LocalWrite::DeletePrefix { prefix })
            }
        })
        .collect()
}

/// The protocols' kind rules as the core's recipient checks take them, with the own
/// certificate for check 8 and the opaque members of the message's protocol.
pub(crate) struct Rules<'a> {
    pub(crate) protocols: &'a ProtocolSet,
    pub(crate) own: &'a AppCert,
    pub(crate) opaque: Vec<OpaqueMember<'a>>,
}

impl<'a> Rules<'a> {
    /// The rules, with `rules` the opaque members of the message's protocol
    /// ([`ProtocolSet::opaque_of_json`]).
    pub(crate) fn new(
        protocols: &'a ProtocolSet,
        own: &'a AppCert,
        rules: &'a [OpaqueRule],
    ) -> Self {
        Self {
            protocols,
            own,
            opaque: rules
                .iter()
                .map(|rule| OpaqueMember {
                    kind: rule.kind.as_deref(),
                    member: rule.member.as_str(),
                })
                .collect(),
        }
    }
}

impl KindRules for Rules<'_> {
    fn opaque_members(&self) -> &[OpaqueMember<'_>] {
        &self.opaque
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.protocols
            .of_kind(kind)
            .is_some_and(|r| r.protocol.sent_between_own_apps(kind))
    }

    fn check_scopes(&self, message: &Message, sender: &AppCert) -> pubky_dispatch_core::Result<()> {
        match self.protocols.of_kind(&message.kind) {
            Some(r) => r
                .protocol
                .check_scopes(message, sender, self.own)
                .map_err(pubky_dispatch_core::Error::Invalid),
            None => Err(pubky_dispatch_core::Error::Invalid(NO_OWNER.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qualify_keeps_each_protocol_apart() {
        let writes = vec![
            LocalWrite::Put {
                key: b"a".to_vec(),
                value: b"1".to_vec(),
            },
            LocalWrite::DeletePrefix { prefix: Vec::new() },
        ];
        let chat = qualify("chat", writes.clone());
        assert_eq!(
            chat[1],
            LocalWrite::DeletePrefix {
                prefix: b"chat/".to_vec()
            }
        );
        assert_eq!(unqualify("chat", &chat), writes);
        assert!(unqualify("tasks", &chat).is_empty());
        // A name that extends another's is still apart.
        assert!(unqualify("cha", &chat).is_empty());
    }

    #[test]
    fn test_kind_and_scope_roots_route_by_name() {
        assert_eq!(kind_root("tasks.assignment"), "tasks");
        assert_eq!(kind_root("tasks_ext.note"), "tasks_ext");
        assert_eq!(scope_root("tasks_assign:team1"), "tasks_assign");
        assert_eq!(scope_root("chat"), "chat");
    }
}
