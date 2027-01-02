//! Strict JSON (Dispatch wire 1.1).
//!
//! Every Dispatch document is one UTF-8 JSON value without a byte order mark, with no
//! duplicate member names at any depth (compared after unescaping), no lone surrogates, no
//! reserved member name, and every number an integer from 0 to 2^53 - 1 written without sign,
//! fraction or exponent. The rules on reserved names and numbers run on the whole document
//! when it is parsed, before any field is read, and skip only the opaque members the document
//! names by path.

use std::collections::{BTreeMap, HashSet};

use serde::de::{self, Deserialize, DeserializeOwned, DeserializeSeed, Visitor};

use crate::error::{Error, Result, invalid};

/// The largest integer a Dispatch document may carry, 2^53 - 1, so every binding reads it
/// exactly (Dispatch wire 1.1).
pub const MAX_INT: u64 = (1 << 53) - 1;

/// How a reserved member name starts (Dispatch wire 1.1). `serde_json` keeps these names for
/// itself: depending on its features, it reads the text under one as JSON of its own, which
/// the strict check would have seen as a string.
const RESERVED_NAMES: &str = "$serde_json::private::";

/// A member of a message body that a protocol names as opaque (Dispatch wire 1.1).
///
/// An opaque member, and everything below it, may hold any JSON number and the reserved
/// member names; the Dispatch and its readers never read it as a number. The Dispatch names
/// no opaque member of message bodies itself: each protocol names its own (Dispatch spec 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpaqueMember<'a> {
    /// The message `kind` the rule applies to, or `None` for every kind.
    pub kind: Option<&'a str>,
    /// The member of the message's `body` that is opaque.
    pub member: &'a str,
}

/// The document a JSON text is read as, which names its opaque members (Dispatch wire 1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Doc<'a> {
    /// No opaque members: certificates, records, `identity.json`, key bundle plaintexts,
    /// shared record values, requests and most answers.
    Plain,
    /// A message (Dispatch wire 5.1), with the opaque members of its `body` that its protocol
    /// names.
    Message(&'a [OpaqueMember<'a>]),
}

/// Check `bytes` as a strict JSON document without opaque members, then decode it.
///
/// # Errors
///
/// [`Error::Invalid`] if the bytes break a rule of Dispatch wire 1.1 or don't decode as `T`.
pub fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_json_as(bytes, Doc::Plain)
}

/// Check `bytes` as a strict JSON document read as `doc`, then decode it.
///
/// # Errors
///
/// [`Error::Invalid`] if the bytes break a rule of Dispatch wire 1.1 or don't decode as `T`.
pub fn parse_json_as<T: DeserializeOwned>(bytes: &[u8], doc: Doc<'_>) -> Result<T> {
    check_json_as(bytes, doc)?;
    Ok(serde_json::from_slice(bytes)?)
}

/// The member names of a JSON value, at every depth, and its integers. No other value is kept,
/// so a document can be looked through before any of its text is copied: it may hold a secret.
pub(crate) enum Names {
    /// An object's members.
    Object(BTreeMap<String, Names>),
    /// An array's elements, in order.
    Array(Vec<Names>),
    /// An integer from 0 up.
    Integer(u64),
    /// Any other value.
    Other,
}

impl Names {
    /// Whether this holds a member, at any depth, that `read` lacks: `read` is the same value
    /// as this version writes it, from the type it reads it into. Both come from the same
    /// bytes, so each list holds as many entries in both, and only names can differ.
    pub(crate) fn holds_unread(&self, read: &Self) -> bool {
        match (self, read) {
            (Self::Object(signed), Self::Object(read)) => signed
                .iter()
                .any(|(name, value)| read.get(name).is_none_or(|known| value.holds_unread(known))),
            (Self::Array(signed), Self::Array(read)) => signed
                .iter()
                .zip(read)
                .any(|(value, known)| value.holds_unread(known)),
            _ => false,
        }
    }
}

impl<'de> Deserialize<'de> for Names {
    fn deserialize<D: de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(NamesVisitor)
    }
}

struct NamesVisitor;

impl<'de> Visitor<'de> for NamesVisitor {
    type Value = Names;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<Names, E> {
        Ok(Names::Other)
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<Names, E> {
        Ok(Names::Other)
    }
    fn visit_u64<E>(self, value: u64) -> std::result::Result<Names, E> {
        Ok(Names::Integer(value))
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<Names, E> {
        Ok(Names::Other)
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<Names, E> {
        Ok(Names::Other)
    }
    fn visit_unit<E>(self) -> std::result::Result<Names, E> {
        Ok(Names::Other)
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Names, A::Error> {
        let mut elements = Vec::new();
        while let Some(element) = seq.next_element()? {
            elements.push(element);
        }
        Ok(Names::Array(elements))
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Names, A::Error> {
        let mut members = BTreeMap::new();
        while let Some((name, value)) = map.next_entry()? {
            members.insert(name, value);
        }
        Ok(Names::Object(members))
    }
}

/// `serde_json`'s default container recursion limit: at most 127 nested arrays or objects
/// succeed, and the 128th fails with recursion limit exceeded.
const JSON_RECURSION_LIMIT: usize = 128;

/// Check that `bytes` are a strict JSON document without opaque members (Dispatch wire 1.1)
/// in a single pass, and report whether its container nesting depth leaves `headroom` levels
/// below `serde_json`'s recursion limit.
///
/// Returns `Ok(true)` when the document is valid strict JSON and still parses when wrapped in
/// `headroom` outer containers, `Ok(false)` when it is valid strict JSON on its own but would
/// exceed `serde_json`'s recursion limit once wrapped, and `Err` when `bytes` are not valid
/// strict JSON (including exceeding the recursion limit on their own).
pub(crate) fn check_json_with_depth_headroom(bytes: &[u8], headroom: usize) -> Result<bool> {
    let max_depth = check_json_depth(bytes, Doc::Plain)?;
    Ok(max_depth.saturating_add(headroom) < JSON_RECURSION_LIMIT)
}

/// Check that `bytes` are a strict JSON document without opaque members (Dispatch wire 1.1).
///
/// # Errors
///
/// [`Error::Invalid`] naming the rule that failed.
pub fn check_json(bytes: &[u8]) -> Result<()> {
    check_json_as(bytes, Doc::Plain)
}

/// Check that `bytes` are a strict JSON document read as `doc` (Dispatch wire 1.1).
///
/// # Errors
///
/// [`Error::Invalid`] naming the rule that failed: a byte order mark, anything after the
/// value but whitespace, a duplicate member name, a lone surrogate, or, outside the opaque
/// members, a reserved member name or a number that isn't an integer from 0 to 2^53 - 1.
pub fn check_json_as(bytes: &[u8], doc: Doc<'_>) -> Result<()> {
    check_json_depth(bytes, doc)?;
    Ok(())
}

/// Run the strict check over `bytes` and return the maximum container nesting depth observed.
fn check_json_depth(bytes: &[u8], doc: Doc<'_>) -> Result<usize> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return invalid("Dispatch wire 1.1: JSON with a byte order mark");
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let outcome = Strict {
        node: Node::Top(doc),
        capture: false,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;
    // Every condition is decided at the object that holds it; one left over can only come
    // from a malformed document.
    if let Some((_, why)) = outcome.pending.into_iter().next() {
        return Err(Error::Invalid(why));
    }
    Ok(outcome.max_depth)
}

/// Check that `text` is a lower-case UUID version 4: `8-4-4-4-12` hex, version nibble 4,
/// variant bits `10` (Dispatch wire 1.7).
///
/// # Errors
///
/// [`Error::Invalid`] for any other form, upper case and other versions included.
pub fn check_uuid_v4(text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    let hyphens = [8, 13, 18, 23];
    let shape = bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if hyphens.contains(&i) {
                *b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(b)
            }
        });
    if !shape
        || bytes.get(14) != Some(&b'4')
        || !matches!(bytes.get(19), Some(b'8' | b'9' | b'a' | b'b'))
    {
        return invalid("Dispatch wire 1.7: not a lower-case UUID v4");
    }
    Ok(())
}

/// Refuse a JSON object with a member outside `allowed`, for the documents where an
/// unknown member must never be skipped silently (Dispatch wire 1.1).
///
/// # Errors
///
/// [`Error::Invalid`] if `value` isn't an object or holds a member `allowed` doesn't list.
pub fn reject_unknown_members(
    value: &serde_json::Value,
    allowed: &[&str],
    what: &str,
) -> Result<()> {
    let Some(object) = value.as_object() else {
        return invalid(format!("Dispatch wire 1.1: {what} isn't a JSON object"));
    };
    // The member's name is the refused document's text, so the reason doesn't repeat it.
    if object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return invalid(format!("Dispatch wire 1.1: an unknown member in {what}"));
    }
    Ok(())
}

/// Where the strict check is within a document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node<'a> {
    /// Checked, with no opaque member at or below it.
    Checked,
    /// Opaque: any number.
    Opaque,
    /// A body member whose opacity depends on the message kind. The kind may come later.
    KindSpecific(&'a str),
    /// The top level of a document.
    Top(Doc<'a>),
    /// A message's `body`, with its protocol's opaque members.
    MessageBody(&'a [OpaqueMember<'a>]),
}

impl<'a> Node<'a> {
    /// The node of member `key` of an object at this node.
    fn member(self, key: &str) -> Node<'a> {
        match (self, key) {
            (Node::Opaque, _) => Node::Opaque,
            (Node::KindSpecific(member), _) => Node::KindSpecific(member),
            (Node::Top(Doc::Message(rules)), "body") => Node::MessageBody(rules),
            (Node::MessageBody(rules), _) => {
                let mut node = Node::Checked;
                for rule in rules.iter().filter(|r| r.member == key) {
                    if rule.kind.is_none() {
                        return Node::Opaque;
                    }
                    node = Node::KindSpecific(rule.member);
                }
                node
            }
            _ => Node::Checked,
        }
    }

    /// The node of an element of an array at this node.
    fn element(self) -> Node<'a> {
        match self {
            Node::Opaque => Node::Opaque,
            Node::KindSpecific(member) => Node::KindSpecific(member),
            _ => Node::Checked,
        }
    }
}

/// What checking one value found: what only an opaque member may hold, under a condition not
/// decided yet (the condition and the rule it breaks), and the value's text when its object
/// keeps it to decide a condition.
#[derive(Default)]
struct Outcome<'a> {
    pending: Vec<(&'a str, String)>,
    text: Option<String>,
    max_depth: usize,
}

/// The strict checker: no duplicate names at any depth, and outside the opaque members no
/// reserved name and every number a wire integer.
struct Strict<'a> {
    node: Node<'a>,
    capture: bool,
}

impl<'a> Strict<'a> {
    /// What only an opaque member may hold, a number that isn't a wire integer or a reserved
    /// name: refused where checked, noted under a condition, accepted where opaque.
    fn only_opaque<E: de::Error>(&self, why: &str) -> std::result::Result<Outcome<'a>, E> {
        match self.node {
            Node::Opaque => Ok(Outcome::default()),
            Node::KindSpecific(member) => Ok(Outcome {
                pending: vec![(member, why.to_owned())],
                text: None,
                max_depth: 0,
            }),
            _ => Err(E::custom(why)),
        }
    }
}

impl<'de, 'a> DeserializeSeed<'de> for Strict<'a> {
    type Value = Outcome<'a>;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Outcome<'a>, D::Error> {
        deserializer.deserialize_any(self)
    }
}

// The reasons below never repeat a value or a name: the document may be decrypted plaintext.
impl<'de, 'a> Visitor<'de> for Strict<'a> {
    type Value = Outcome<'a>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<Outcome<'a>, E> {
        Ok(Outcome::default())
    }
    // serde_json gives a negative integer as i64, a non-negative one as u64, and a number
    // with a fraction or an exponent, or one beyond u64, as f64.
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Outcome<'a>, E> {
        if value < 0 {
            return self.only_opaque("Dispatch wire 1.1: a negative integer");
        }
        Ok(Outcome::default())
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Outcome<'a>, E> {
        if value > MAX_INT {
            return self.only_opaque("Dispatch wire 1.1: an integer above 2^53 - 1");
        }
        Ok(Outcome::default())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Outcome<'a>, E> {
        self.only_opaque("Dispatch wire 1.1: a number with a fraction or an exponent")
    }
    fn visit_str<E>(self, value: &str) -> std::result::Result<Outcome<'a>, E> {
        Ok(Outcome {
            pending: Vec::new(),
            text: self.capture.then(|| value.to_owned()),
            max_depth: 0,
        })
    }
    fn visit_unit<E>(self) -> std::result::Result<Outcome<'a>, E> {
        Ok(Outcome::default())
    }
    fn visit_seq<A: de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Outcome<'a>, A::Error> {
        let mut pending = Vec::new();
        let mut child_depth = 0;
        let element = self.node.element();
        while let Some(outcome) = seq.next_element_seed(Strict {
            node: element,
            capture: false,
        })? {
            pending.extend(outcome.pending);
            child_depth = child_depth.max(outcome.max_depth);
        }
        Ok(Outcome {
            pending,
            text: None,
            max_depth: child_depth.saturating_add(1),
        })
    }
    fn visit_map<A: de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Outcome<'a>, A::Error> {
        let mut keys = HashSet::new();
        let mut kind = None;
        let mut pending = Vec::new();
        let mut child_depth = 0;
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key.clone()) {
                return Err(de::Error::custom(
                    "Dispatch wire 1.1: a duplicate member name",
                ));
            }
            if key.starts_with(RESERVED_NAMES) {
                let found = self.only_opaque("Dispatch wire 1.1: a reserved member name")?;
                pending.extend(found.pending);
            }
            let capture = matches!(self.node, Node::Top(Doc::Message(_))) && key == "kind";
            let outcome = map.next_value_seed(Strict {
                node: self.node.member(&key),
                capture,
            })?;
            pending.extend(outcome.pending);
            child_depth = child_depth.max(outcome.max_depth);
            if let Some(text) = outcome.text {
                kind = Some(text);
            }
        }
        if let Node::Top(Doc::Message(rules)) = self.node {
            for (member, why) in pending.drain(..) {
                if !rules.iter().any(|rule| {
                    rule.member == member && rule.kind.is_some() && rule.kind == kind.as_deref()
                }) {
                    return Err(de::Error::custom(why));
                }
            }
        }
        Ok(Outcome {
            pending,
            text: None,
            max_depth: child_depth.saturating_add(1),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &[OpaqueMember<'static>] = &[
        OpaqueMember {
            kind: None,
            member: "metadata",
        },
        OpaqueMember {
            kind: Some("sample.proof"),
            member: "proof",
        },
    ];

    #[test]
    fn test_strict_json_refuses_duplicates_and_trailing_values() {
        assert!(check_json(br#"{"a":1,"b":{"c":2}}"#).is_ok());
        assert!(check_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(check_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(check_json(br#"{"a":1} {"b":2}"#).is_err());
        assert!(check_json(b"{\"a\":1}\n").is_ok());
        assert!(check_json(&[0xEF, 0xBB, 0xBF, b'{', b'}']).is_err());
    }

    #[test]
    fn test_strict_json_refuses_numbers_outside_the_integer_range() {
        assert!(check_json(br#"{"n":9007199254740991}"#).is_ok());
        for bad in [
            r#"{"n":9007199254740992}"#,
            r#"{"n":-1}"#,
            r#"{"n":1.0}"#,
            r#"{"n":1e3}"#,
        ] {
            assert!(check_json(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_strict_json_opaque_members_take_any_number() {
        let any = br#"{"kind":"x.y","body":{"metadata":{"rate":1.5e2}}}"#;
        assert!(check_json_as(any, Doc::Message(RULES)).is_ok());
        assert!(check_json(any).is_err());
        let proof = br#"{"kind":"sample.proof","body":{"proof":{"n":1e30}}}"#;
        assert!(check_json_as(proof, Doc::Message(RULES)).is_ok());
        // The rule names `proof` for one kind only, wherever `kind` comes in the object.
        let other = br#"{"body":{"proof":{"n":1.5}},"kind":"x.y"}"#;
        assert!(check_json_as(other, Doc::Message(RULES)).is_err());
        let later = br#"{"body":{"proof":{"n":1.5}},"kind":"sample.proof"}"#;
        assert!(check_json_as(later, Doc::Message(RULES)).is_ok());
    }

    #[test]
    fn test_strict_json_refuses_reserved_member_names_outside_opaque_members() {
        for name in ["RawValue", "Number", ""] {
            let object = format!(r#"{{"b":1,"$serde_json::private::{name}":"1"}}"#);
            for bad in [object.clone(), format!(r#"{{"a":[{object}]}}"#)] {
                assert!(check_json(bad.as_bytes()).is_err(), "{bad}");
                assert!(parse_json::<serde_json::Value>(bad.as_bytes()).is_err());
            }
            let message = |kind: &str, member: &str| {
                format!(r#"{{"body":{{"{member}":{object}}},"kind":"{kind}"}}"#)
            };
            for (kind, member, ok) in [
                ("x.y", "metadata", true),
                ("sample.proof", "proof", true),
                ("x.y", "proof", false),
                ("x.y", "note", false),
            ] {
                let json = message(kind, member);
                let checked = check_json_as(json.as_bytes(), Doc::Message(RULES));
                assert_eq!(checked.is_ok(), ok, "{json}");
            }
        }
        // Compared after unescaping, and only as the start of a name.
        assert!(check_json(br#"{"\u0024serde_json::private::RawValue":"1"}"#).is_err());
        assert!(check_json(br#"{"$serde_json":"1","a":"$serde_json::private::RawValue"}"#).is_ok());
    }

    #[test]
    fn test_uuid_v4_form() {
        assert!(check_uuid_v4("1b4e28ba-2fa1-41d2-883f-0016d3cca427").is_ok());
        assert!(check_uuid_v4("1B4E28BA-2FA1-41D2-883F-0016D3CCA427").is_err());
        assert!(check_uuid_v4("1b4e28ba-2fa1-11d2-883f-0016d3cca427").is_err());
        assert!(check_uuid_v4("1b4e28ba-2fa1-41d2-c83f-0016d3cca427").is_err());
        assert!(check_uuid_v4("1b4e28ba2fa141d2883f0016d3cca427").is_err());
    }

    #[test]
    fn test_check_json_with_depth_headroom_matches_wrapped_serde_json_limit() {
        let arrays = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let objects = |depth: usize| {
            format!(
                "{}{{}}{}",
                "{\"a\":".repeat(depth - 1),
                "}".repeat(depth - 1)
            )
        };
        for depth in [124, 125, 126, 127, 128] {
            for (kind, text) in [("array", arrays(depth)), ("object", objects(depth))] {
                let bytes = text.as_bytes();
                let wrapped = [b"[[[".as_slice(), bytes, b"]]]"].concat();
                let single_ok = check_json(bytes).is_ok();
                let wrapped_ok = check_json(&wrapped).is_ok();
                match check_json_with_depth_headroom(bytes, 3) {
                    Ok(fits) => {
                        assert!(single_ok, "{kind} depth {depth}");
                        assert_eq!(fits, wrapped_ok, "{kind} depth {depth}");
                    }
                    Err(_) => {
                        assert!(!single_ok, "{kind} depth {depth}");
                        assert!(!wrapped_ok, "{kind} depth {depth}");
                    }
                }
            }
        }
        assert!(check_json_with_depth_headroom(arrays(124).as_bytes(), 3).unwrap());
        assert!(!check_json_with_depth_headroom(arrays(125).as_bytes(), 3).unwrap());
        assert!(check_json_with_depth_headroom(arrays(128).as_bytes(), 3).is_err());

        // Invalid strict JSON at a depth exceeding headroom still returns Err, not Ok(false).
        let bad_deep = format!("{}{{\"x\":1,\"x\":2}}{}", "[".repeat(125), "]".repeat(125));
        assert!(check_json_with_depth_headroom(bad_deep.as_bytes(), 3).is_err());

        // Boundary headroom values do not underflow.
        assert!(check_json_with_depth_headroom(arrays(127).as_bytes(), 0).unwrap());
        assert!(!check_json_with_depth_headroom(b"{}", 128).unwrap());
    }

    #[test]
    fn test_reject_unknown_members() {
        let value = serde_json::json!({"a": 1, "b": 2});
        assert!(reject_unknown_members(&value, &["a", "b"], "doc").is_ok());
        assert!(reject_unknown_members(&value, &["a"], "doc").is_err());
        assert!(reject_unknown_members(&serde_json::json!([1]), &["a"], "doc").is_err());
    }
}
