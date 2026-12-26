//! History at the Homeserver (Dispatch spec 10.4, Dispatch wire 3.14): records an app has moved
//! out of the Dispatch into files at the identity's Homeserver, and the index that finds them.
//!
//! A history is one shared record at the Dispatch, the **history record**, and one folder at the
//! Homeserver. The record holds one hash, the name of the index's **root**. The root names the
//! index's **pages**, each page names **files** with the records in them, and a file holds
//! whole record values ([`Index`], [`HistoryFile`]).
//!
//! Every file, page and root is sealed as a shared record value is ([`SealedValue`]), under the
//! key of the history record's read scope, and opens only as its own kind and in its own history.
//! Its name is the hash of the sealed bytes, so it is written once and never changed, and the
//! history record's one hash covers all of them: a Homeserver that drops, changes or sets back a
//! file can only make it unreadable.

mod file;
mod index;
mod text;

pub use file::{FiledRecord, HistoryFile};
pub use index::{
    Index, IndexPage, IndexRoot, IndexUpdate, KEY_PREFIX_LEN, ListedFile, key_prefix, unite,
};

use crate::enc::{Obj, b64, derive, hash, serde_b64};
use crate::error::{Error, Result, invalid};
use crate::json::parse_json;
use crate::keys::ScopeKeys;
use crate::labels;
use crate::sealed::{MAX_CT_LEN, MAX_JSON_LEN, NONCE_LEN, RecordValue, SealedValue};
use serde::{Deserialize, Serialize};
use text::{Members, Others, bytes32, with_others};

/// The most bytes a stored file takes: a sealed value's JSON with the longest `ct` in base64url
/// and 1 KiB for its other members, whose longest is a scope of 65 characters (Dispatch wire
/// 3.1, 6.2, 3.14): 350,571. A longer one is never read.
pub const MAX_STORED_LEN: usize = (MAX_CT_LEN * 4).div_ceil(3) + 1024;

/// What a stored file holds. Its folder says so, since a name is only a hash and an app that
/// looks for the roots after a provider loss lists no other file, and so does the AAD it is sealed
/// with (Dispatch wire 3.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoredKind {
    /// Record values ([`HistoryFile`]).
    File,
    /// A part of the index ([`IndexPage`]).
    Page,
    /// The index's root ([`IndexRoot`]).
    Root,
}

impl StoredKind {
    /// The kind's name, also that of its folder below the history folder.
    pub const fn name(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Page => "page",
            Self::Root => "root",
        }
    }

    /// The folder of the files of this kind, with its closing slash, in the history folder
    /// `history`, written with its closing slash too (Dispatch wire 3.14).
    pub fn folder(self, history: &str) -> String {
        format!("{history}{}/", self.name())
    }

    /// The path of the file `name` of this kind in the history folder `history`.
    pub fn path(self, history: &str, name: &[u8; 32]) -> String {
        format!("{}{}", self.folder(history), b64(name))
    }
}

/// The name of a stored file: the hash of its bytes (Dispatch wire 1.5, 3.14).
pub fn stored_name(bytes: &[u8]) -> [u8; 32] {
    hash(bytes)
}

/// The value of a history record (Dispatch wire 3.14): `{"v":1,"index":"<root>"}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryPointer {
    /// The name of the index's root.
    pub index: [u8; 32],
    other: Others,
}

impl HistoryPointer {
    /// The value that names the root `index`.
    pub fn new(index: [u8; 32]) -> Self {
        Self {
            index,
            other: Others::new(),
        }
    }

    /// This value naming the root `index` instead, with the members this version doesn't know.
    #[must_use]
    pub fn with_index(&self, index: [u8; 32]) -> Self {
        Self {
            index,
            ..self.clone()
        }
    }

    /// The value's JSON.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for JSON over the 262,140 bytes a sealed value has.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let mut known = document();
        known.str("index", &b64(&self.index));
        let json = with_others(known, &self.other);
        if json.len() > MAX_JSON_LEN {
            return invalid("Dispatch wire 3.14: a history record longer than a sealed value");
        }
        Ok(json)
    }

    /// Read a history record's value. One that doesn't read never counts as no history
    /// (Dispatch spec 10.4).
    ///
    /// # Errors
    ///
    /// [`Error::LaterVersion`] for a later `v`, which this app must not write over;
    /// [`Error::Invalid`] for JSON that isn't a history record's.
    pub fn read(json: &[u8]) -> Result<Self> {
        let mut members = Members::of_document(json)?;
        Ok(Self {
            index: bytes32(members.take("index")?)?,
            other: members.others(),
        })
    }
}

/// What a history's files are sealed for (Dispatch wire 3.14): the history record's key and read
/// scope. So a file of another history, scope or identity doesn't open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding<'a> {
    /// The identity.
    pub identity: &'a [u8; 32],
    /// The history record's key.
    pub record_key: &'a [u8; 32],
    /// The history record's read scope.
    pub read_scope: &'a str,
}

/// A file as the Homeserver stores it, with its name.
#[derive(Clone, PartialEq, Eq)]
pub struct Stored {
    /// The hash of `bytes`.
    pub name: [u8; 32],
    /// The sealed value's JSON.
    pub bytes: Vec<u8>,
}

impl Stored {
    fn of(sealed: &SealedValue) -> Result<Self> {
        let bytes = serde_json::to_vec(sealed)?;
        Ok(Self {
            name: stored_name(&bytes),
            bytes,
        })
    }
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Stored({}, {} bytes)", b64(&self.name), self.bytes.len())
    }
}

/// What makes the bytes of a stored file of its JSON, beside the history's keys. An app keeps it
/// with what it has of the file, to write the same file again should the Homeserver lose it
/// ([`Binding::seal_again`]). It is no secret: the file shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealing {
    data_epoch: u64,
    #[serde(with = "serde_b64")]
    nonce: [u8; NONCE_LEN],
}

impl Sealing {
    /// That of the stored file with these `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for bytes that aren't a stored file's.
    pub fn of(bytes: &[u8]) -> Result<Self> {
        let sealed = read_sealed(bytes)?;
        Ok(Self {
            data_epoch: sealed.data_epoch,
            nonce: sealed.nonce,
        })
    }
}

/// What a stored file gave ([`Binding::open`]).
#[derive(Clone, PartialEq, Eq)]
pub enum Unsealed {
    /// Its JSON.
    Json(Vec<u8>),
    /// It is sealed under the key of this data epoch, which the app doesn't hold: it waits for its
    /// key bundle (Dispatch spec 3.5). It has its name and names the history's scope. Whether it is
    /// this history's shows once it opens.
    KeyNotHeld(u64),
}

impl std::fmt::Debug for Unsealed {
    // The JSON is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(json) => write!(f, "Json({} bytes)", json.len()),
            Self::KeyNotHeld(epoch) => write!(f, "KeyNotHeld({epoch})"),
        }
    }
}

impl Binding<'_> {
    /// What takes the place of the record key in the AAD of a file of `kind`.
    fn slot(&self, kind: StoredKind) -> [u8; 32] {
        derive(
            labels::derive::HISTORY_FILE,
            &[self.record_key, kind.name().as_bytes()],
        )
    }

    /// Seal the JSON of a file of `kind` with the key `keys` hold for `data_epoch` (Dispatch
    /// wire 6.2, 3.14).
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when `keys` hold no such key; [`Error::Invalid`] for JSON over the
    /// 262,140 bytes a sealed value has.
    pub fn seal(
        &self,
        kind: StoredKind,
        keys: &ScopeKeys,
        data_epoch: u64,
        json: &[u8],
    ) -> Result<Stored> {
        let key =
            zeroize::Zeroizing::new(keys.get(data_epoch, self.read_scope).ok_or_else(|| {
                Error::Crypto(
                    "Dispatch spec 3.5: no key of the read scope at this data epoch".into(),
                )
            })?);
        if json.is_empty() {
            return invalid("Dispatch wire 3.14: a file at the Homeserver holds JSON");
        }
        let sealed = SealedValue::seal(
            &key,
            self.identity,
            data_epoch,
            self.read_scope,
            &self.slot(kind),
            json,
        )?;
        Stored::of(&sealed)
    }

    /// The file `name` of `kind` again, byte for byte, from its `json` and its `sealing`: `None`
    /// where these give another file, or `keys` don't hold its key (Dispatch wire 3.14).
    ///
    /// Nothing else is ever given back. Two contents sealed under one key and nonce give away what
    /// they differ in, and let others forge a file. So bytes that aren't those the Homeserver had
    /// must never leave the device.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for JSON over the 262,140 bytes a sealed value has.
    pub fn seal_again(
        &self,
        kind: StoredKind,
        keys: &ScopeKeys,
        name: &[u8; 32],
        sealing: &Sealing,
        json: &[u8],
    ) -> Result<Option<Stored>> {
        let key = keys.get(sealing.data_epoch, self.read_scope);
        let Some(key) = key.map(zeroize::Zeroizing::new) else {
            return Ok(None);
        };
        let sealed = SealedValue::seal_nonce(
            &key,
            self.identity,
            sealing.data_epoch,
            self.read_scope,
            &self.slot(kind),
            json,
            &sealing.nonce,
        )?;
        let stored = Stored::of(&sealed)?;
        Ok((stored.name == *name).then_some(stored))
    }

    /// Open what the Homeserver gave for the file `name` of `kind` (Dispatch wire 3.14). Only a
    /// file of that name and of the history's scope waits for a key: other bytes can claim any
    /// data epoch.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for bytes too long or whose hash isn't `name`, so another file or a
    /// damaged one, and for a sealed value of another scope or without a data epoch;
    /// [`Error::Crypto`] when it doesn't open as this kind and for this history.
    pub fn open(
        &self,
        kind: StoredKind,
        keys: &ScopeKeys,
        name: &[u8; 32],
        bytes: &[u8],
    ) -> Result<Unsealed> {
        if bytes.len() > MAX_STORED_LEN {
            return invalid("Dispatch wire 3.14: a file longer than any a writer makes");
        }
        if stored_name(bytes) != *name {
            return invalid("Dispatch wire 3.14: a file's name isn't the hash of its bytes");
        }
        let sealed = read_sealed(bytes)?;
        if sealed.scope != self.read_scope {
            return invalid("Dispatch wire 3.14: a file sealed for another scope");
        }
        if keys.get(sealed.data_epoch, &sealed.scope).is_none() {
            return Ok(Unsealed::KeyNotHeld(sealed.data_epoch));
        }
        match sealed.open_with(keys, self.identity, &self.slot(kind))? {
            RecordValue::Json(json) => Ok(Unsealed::Json(json)),
            RecordValue::Delete => {
                invalid("Dispatch wire 3.14: a file at the Homeserver holds JSON")
            }
        }
    }
}

/// The sealed value a stored file is. A type's derived reader takes an array of its members'
/// values for the object, so that is refused first.
fn read_sealed(bytes: &[u8]) -> Result<SealedValue> {
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return invalid("Dispatch wire 6.2: a sealed value that isn't an object");
    }
    let sealed: SealedValue = parse_json(bytes)?;
    if sealed.data_epoch == 0 {
        return invalid("Dispatch wire 6.2: a sealed value has no data epoch 0");
    }
    Ok(sealed)
}

/// The start of a document of this version (Dispatch wire 3.14).
fn document() -> Obj {
    let mut known = Obj::new();
    known.int("v", 1);
    known
}

#[cfg(test)]
mod tests;
