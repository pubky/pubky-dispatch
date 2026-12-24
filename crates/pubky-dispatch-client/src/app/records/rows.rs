//! One pass over the records held of a collection, which opens only those asked for.

use pubky_dispatch_core::enc::{hash, unb64_array};

use super::{HeldRecord, SharedRecord, collection_prefix, record_key_of, store_corrupt};
use crate::app::state::decode;
use crate::app::{App, AppError};

/// The records the app holds of one collection, read from the store one at a time and not
/// opened yet ([`App::record_rows`]).
pub struct RecordRows<'a> {
    app: &'a App,
    collection: &'a str,
    /// The rows of the collection's index (`recc/`) still to go: the record key in base64
    /// and the row's stored value.
    index: std::vec::IntoIter<(String, Vec<u8>)>,
}

/// One record as the store holds it, read and not opened yet ([`RecordRows::next`]).
pub struct RecordRow<'a> {
    app: &'a App,
    collection: &'a str,
    key: [u8; 32],
    /// The stored value of the record's row in the collection's index.
    index: Vec<u8>,
    /// The stored value of the record.
    held: Vec<u8>,
}

impl App {
    /// Go through the records the app holds of `collection`, in the order of
    /// [`App::records_of`], without reading the Dispatch: each with its key and a hash of
    /// what the store holds for it, opened only where the caller asks.
    ///
    /// Opening checks the record's certificate and signature. A caller that remembers what
    /// it learned from a record, under its key and hash, goes through a large collection
    /// again without repeating those checks for the records that haven't changed.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn record_rows<'a>(
        &'a self,
        collection: &'a str,
    ) -> Result<RecordRows<'a>, AppError> {
        let index = collection_prefix(&self.collection_id(collection));
        Ok(RecordRows {
            app: self,
            collection,
            index: self.reader().scan_raw(&index).await?.into_iter(),
        })
    }
}

impl<'a> RecordRows<'a> {
    /// Read the next record's row, or `None` after the last. A call that fails or is dropped
    /// passes over no record: the next call reads the same one again.
    ///
    /// # Errors
    ///
    /// A store failure, also for a record the collection's index names and the store lacks.
    pub async fn next(&mut self) -> Result<Option<RecordRow<'a>>, AppError> {
        let Some((key, index)) = self.index.as_slice().first() else {
            return Ok(None);
        };
        let key = unb64_array(key).map_err(|_| store_corrupt())?;
        let held = self
            .app
            .reader()
            .get_raw(record_key_of(&key).as_bytes())
            .await?
            .ok_or_else(store_corrupt)?;
        let row = RecordRow {
            app: self.app,
            collection: self.collection,
            key,
            index: index.clone(),
            held,
        };
        self.index.next();
        Ok(Some(row))
    }
}

impl RecordRow<'_> {
    /// The record key.
    pub fn key(&self) -> [u8; 32] {
        self.key
    }

    /// The BLAKE3 hash of all the store holds for this record: its own value and the value
    /// of its row in the collection's index.
    ///
    /// Within one [`App`], a record whose hash is unchanged opens to the same
    /// [`SharedRecord`], but for [`SharedRecord::divergent`]: the app keeps that mark apart,
    /// and the hash doesn't cover it. The stored bytes are the client's own and can differ
    /// between its versions, so don't keep a hash beyond the life of the `App`.
    pub fn hash(&self) -> [u8; 32] {
        hash(&[hash(&self.index), hash(&self.held)].concat())
    }

    /// Open and check the record, from the same bytes as [`RecordRow::hash`]. `None` for one
    /// whose collection and policy no protocol of the app registers, which
    /// [`App::records_of`] leaves out.
    ///
    /// # Errors
    ///
    /// A store failure, also for a stored record that doesn't read, doesn't verify or
    /// disagrees with its row in the index.
    pub async fn open(self) -> Result<Option<SharedRecord>, AppError> {
        let held: HeldRecord = decode(&self.held)?;
        held.check_index(self.collection, decode(&self.index)?)?;
        let Some(held) = self.app.check_held(&self.key, Some(held), None)? else {
            return Ok(None);
        };
        let divergent = self.app.is_divergent(&self.key).await?;
        Ok(Some(held.shared(&self.key, divergent)))
    }
}
