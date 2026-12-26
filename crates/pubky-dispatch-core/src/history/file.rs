//! A history file: whole record values, each with its record's key (Dispatch wire 3.14).

use super::text::{Members, bytes32, elements, string};
use super::{ListedFile, document};
use crate::enc::{Obj, array, b64, quote};
use crate::error::{Error, Result, invalid};
use crate::json::check_json;
use crate::sealed::MAX_JSON_LEN;

/// The bytes of a file's JSON around its records: `{"v":1,"records":[` and `]}`, with the comma
/// the first record doesn't have taken off.
const FRAME_LEN: usize = 19;
/// The bytes around one record's collection name and value, the comma before it included:
/// `,{"collection":`, `,"key":"<43 characters>","value":` and `}`. The name comes with its quotes.
const RECORD_FRAME_LEN: usize = 77;

/// One record of a file: its collection, its key and its value, byte for byte as its writer wrote
/// it. The file proves nothing about the value: a protocol checks it as it checks any record it
/// reads, that it belongs to `key` included (Dispatch spec 8.2, 10.4).
#[derive(Clone, PartialEq, Eq)]
pub struct FiledRecord {
    /// The name of the record's collection.
    pub collection: String,
    /// The record's key at the Dispatch.
    pub key: [u8; 32],
    value: String,
}

impl FiledRecord {
    /// The value's JSON.
    pub fn value(&self) -> &[u8] {
        self.value.as_bytes()
    }

    fn read(json: &str) -> Result<Self> {
        let mut members = Members::of(json)?;
        Ok(Self {
            collection: string(members.take("collection")?)?,
            key: bytes32(members.take("key")?)?,
            value: members.take("value")?.to_owned(),
        })
    }

    fn json(&self) -> Vec<u8> {
        let mut record = Obj::new();
        record
            .str("collection", &self.collection)
            .str("key", &b64(&self.key))
            .raw("value", self.value.as_bytes());
        record.finish()
    }

    /// The bytes it takes in the file's JSON, its comma included.
    fn json_len(&self) -> Result<usize> {
        if self.collection.is_empty() {
            return invalid("Dispatch wire 3.14: a record without its collection");
        }
        if !self.value.starts_with('{') {
            return invalid("Dispatch wire 3.14: a record whose value isn't an object");
        }
        Ok(HistoryFile::record_len(&self.collection, self.value.len()))
    }
}

impl std::fmt::Debug for FiledRecord {
    // A value is record content, which stays out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FiledRecord({}, {} bytes)",
            self.collection,
            self.value.len()
        )
    }
}

/// The content of a history file (Dispatch wire 3.14):
/// `{"v":1,"records":[{"collection":"...","key":"...","value":{...}}, ...]}`, ascending by the
/// bytes of the keys, so that each record is there once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryFile {
    records: Vec<FiledRecord>,
    records_len: usize,
}

impl HistoryFile {
    /// The bytes a record of `collection` with a value of `value_len` bytes takes in a file's JSON,
    /// its comma included.
    pub fn record_len(collection: &str, value_len: usize) -> usize {
        quote(collection)
            .len()
            .saturating_add(value_len)
            .saturating_add(RECORD_FRAME_LEN)
    }

    /// Whether one file has room for records that take `records_len` bytes together
    /// ([`HistoryFile::record_len`]).
    pub fn has_room_for(records_len: usize) -> bool {
        records_len.saturating_add(FRAME_LEN) <= MAX_JSON_LEN
    }

    /// Add the record at `key` of `collection` with the value the Dispatch holds. `false`, with
    /// nothing added, when the file has no room for it: its JSON would pass the 262,140 bytes of a
    /// sealed value (Dispatch wire 6.2), or the value is nested so deep that the file couldn't be
    /// read back. A record that doesn't fit an empty file stays at the Dispatch.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty collection name, a value that isn't an object in strict
    /// JSON (Dispatch wire 1.1) or has space around it, which the file wouldn't give back, or a
    /// record the file holds already.
    pub fn add(&mut self, collection: &str, key: [u8; 32], value: &[u8]) -> Result<bool> {
        check_json(value)?;
        if value.trim_ascii().len() != value.len() {
            return invalid("Dispatch wire 3.14: a value with space around it");
        }
        // In a file, three containers lie around the value: a reader refuses what is nested too
        // deep, and with it the whole file.
        let too_deep = check_json(&[b"[[[".as_slice(), value, b"]]]"].concat()).is_err();
        let value = std::str::from_utf8(value)
            .map_err(|_| Error::Invalid("Dispatch wire 1.1: JSON that isn't UTF-8".into()))?;
        let Err(at) = self.records.binary_search_by_key(&key, |record| record.key) else {
            return invalid("Dispatch wire 3.14: a file holds a record once");
        };
        let record = FiledRecord {
            collection: collection.to_owned(),
            key,
            value: value.to_owned(),
        };
        let records_len = self.records_len.saturating_add(record.json_len()?);
        if too_deep || !Self::has_room_for(records_len) {
            return Ok(false);
        }
        self.records_len = records_len;
        self.records.insert(at, record);
        Ok(true)
    }

    /// The records, ascending by key.
    pub fn records(&self) -> &[FiledRecord] {
        &self.records
    }

    /// The record the file holds at `key`.
    pub fn record(&self, key: &[u8; 32]) -> Option<&FiledRecord> {
        let at = self.records.binary_search_by_key(key, |record| record.key);
        self.records.get(at.ok()?)
    }

    /// The entry an index page has for this file, stored under `name`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a file without a record.
    pub fn listed(&self, name: [u8; 32]) -> Result<ListedFile> {
        ListedFile::new(name, self.records.iter().map(|record| &record.key))
    }

    /// The file's JSON.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a file without a record.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        if self.records.is_empty() {
            return invalid("Dispatch wire 3.14: a file holds a record");
        }
        let records: Vec<_> = self.records.iter().map(FiledRecord::json).collect();
        let mut known = document();
        known.raw("records", &array(&records));
        Ok(known.finish())
    }

    /// Read an opened file ([`super::Binding::open`]).
    ///
    /// # Errors
    ///
    /// [`Error::LaterVersion`] for a later `v`; [`Error::Invalid`] for JSON that isn't a file's,
    /// one without a record, or keys that don't ascend.
    pub fn read(json: &[u8]) -> Result<Self> {
        let records = elements(Members::of_document(json)?.take("records")?)?
            .into_iter()
            .map(FiledRecord::read)
            .collect::<Result<Vec<_>>>()?;
        if records.is_empty() {
            return invalid("Dispatch wire 3.14: a file holds a record");
        }
        if !records.is_sorted_by(|a, b| a.key < b.key) {
            return invalid("Dispatch wire 3.14: a file's records ascend by key, each there once");
        }
        let mut records_len = 0_usize;
        for record in &records {
            records_len = records_len.saturating_add(record.json_len()?);
        }
        Ok(Self {
            records,
            records_len,
        })
    }
}
