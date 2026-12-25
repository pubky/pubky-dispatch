//! The documents of a history taken apart as JSON text (Dispatch wire 3.14).
//!
//! A record's value stays byte for byte as its writer wrote it, and so does a member this version
//! doesn't know. So both are kept as text, never decoded into a `serde_json::Value`: that reads an
//! object with serde_json's own key for raw text as something else, as soon as any crate of a
//! build turns the `raw_value` feature on.

use serde::de::IgnoredAny;

use crate::enc::{Obj, unb64_array};
use crate::error::{Error, Result, invalid};
use crate::json::check_json;

/// The members of a document this version doesn't know, in their order, each with its value's text.
pub(super) type Others = Vec<(String, String)>;

/// Take each member of `more` whose name `others` doesn't have yet.
pub(super) fn take_others(others: &mut Others, more: &Others) {
    for (name, value) in more {
        if !others.iter().any(|(known, _)| known == name) {
            others.push((name.clone(), value.clone()));
        }
    }
}

/// Whether `others` has a member of each name that `more` has.
pub(super) fn has_names_of(others: &Others, more: &Others) -> bool {
    more.iter()
        .all(|(name, _)| others.iter().any(|(known, _)| known == name))
}

/// The members of a JSON object, each with its value's text.
pub(super) struct Members<'a>(Vec<(String, &'a str)>);

impl<'a> Members<'a> {
    /// The members of a document this version writes: strict JSON (Dispatch wire 1.1) whose `v`
    /// is 1. A later version is told apart from a broken document.
    pub(super) fn of_document(json: &'a [u8]) -> Result<Self> {
        check_json(json)?;
        let json = std::str::from_utf8(json)
            .map_err(|_| Error::Invalid("Dispatch wire 1.1: JSON that isn't UTF-8".into()))?;
        let mut members = Self::of(json)?;
        match serde_json::from_str::<u64>(members.take("v")?)? {
            0 => invalid("Dispatch wire 3.14: a history has no version 0"),
            1 => Ok(members),
            _ => Err(Error::LaterVersion(
                "Dispatch wire 3.14: a history of a later version".into(),
            )),
        }
    }

    /// The members of the object `json`, a part of a document checked as a whole. Any other value
    /// is refused, an array of what the members would hold included.
    pub(super) fn of(json: &'a str) -> Result<Self> {
        let mut rest = Rest(json);
        if !rest.skip('{') {
            return invalid("Dispatch wire 3.14: a value that isn't an object");
        }
        let mut members = Vec::new();
        while !rest.skip('}') {
            let name = string(rest.value()?)?;
            rest.skip(':');
            members.push((name, rest.value()?));
            rest.skip(',');
        }
        Ok(Self(members))
    }

    /// The value of the member `name`, which has to be there.
    pub(super) fn take(&mut self, name: &str) -> Result<&'a str> {
        self.take_if_there(name)
            .ok_or_else(|| Error::Invalid(format!("Dispatch wire 3.14: a document without {name}")))
    }

    /// The value of the member `name`.
    pub(super) fn take_if_there(&mut self, name: &str) -> Option<&'a str> {
        let at = self.0.iter().position(|(member, _)| member == name)?;
        Some(self.0.remove(at).1)
    }

    /// The members not taken.
    pub(super) fn others(self) -> Others {
        let owned = |(name, value): (String, &str)| (name, value.to_owned());
        self.0.into_iter().map(owned).collect()
    }
}

/// The elements of the array `json`, a part of a document checked as a whole, each as its text.
pub(super) fn elements(json: &str) -> Result<Vec<&str>> {
    let mut rest = Rest(json);
    if !rest.skip('[') {
        return invalid("Dispatch wire 3.14: a value that isn't an array");
    }
    let mut elements = Vec::new();
    while !rest.skip(']') {
        elements.push(rest.value()?);
        rest.skip(',');
    }
    Ok(elements)
}

/// The string `json` holds.
pub(super) fn string(json: &str) -> Result<String> {
    Ok(serde_json::from_str(json)?)
}

/// The 32 bytes the string `json` holds, a name or a key.
pub(super) fn bytes32(json: &str) -> Result<[u8; 32]> {
    unb64_array(&string(json)?)
}

/// The JSON of `known` followed by the members a reader didn't know.
pub(super) fn with_others(mut known: Obj, others: &Others) -> Vec<u8> {
    for (name, value) in others {
        known.raw(name, value.as_bytes());
    }
    known.finish()
}

/// What is left to read of a JSON text.
struct Rest<'a>(&'a str);

impl<'a> Rest<'a> {
    /// Go past `token` if it comes next.
    fn skip(&mut self, token: char) -> bool {
        self.0 = self.0.trim_ascii_start();
        let after = self.0.strip_prefix(token);
        self.0 = after.unwrap_or(self.0);
        after.is_some()
    }

    /// The text of the value that comes next.
    fn value(&mut self) -> Result<&'a str> {
        self.0 = self.0.trim_ascii_start();
        let mut values = serde_json::Deserializer::from_str(self.0).into_iter::<IgnoredAny>();
        let read = values.next().is_some_and(|value| value.is_ok());
        let split = self.0.split_at_checked(values.byte_offset());
        match split.filter(|_| read) {
            Some((value, rest)) => {
                self.0 = rest;
                Ok(value)
            }
            None => invalid("Dispatch wire 1.1: JSON that ends early"),
        }
    }
}
