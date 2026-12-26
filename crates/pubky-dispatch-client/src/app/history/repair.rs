//! The rows of a history that a restore in place can't leave as they are (Dispatch spec 12.4).

use super::super::AppError;
use super::super::records::store_corrupt;
use super::super::state::Reader;
use super::filed::{FILE_PREFIX, FileRow, VALUE_PREFIX, is_file_row, is_value_row};
use super::index::{INDEX_PREFIX, PAGE_PREFIX, is_index_row, is_page_row, row_names};
use super::moving::{NOTE_PREFIX, is_note_row};

/// Whether a row reads, by its key after the prefix and its value.
type Reads = fn(&str, &[u8]) -> bool;

/// The keys of those rows a restore in place leaves of every history ([`super::KEPT_IN_PLACE`])
/// that don't read as the app reads them. One of them fails every look at its history and every
/// step of moving records. The restore deletes them, and the app reads the index again from the
/// Homeserver. Some it writes anew instead, with the value given here.
///
/// What such a row alone knew is lost with it. Where it named a file that no root at the
/// Homeserver names, or was the last sign that records had moved after the Dispatch and the
/// Homeserver lost the others, the app takes those records for ones that never moved.
///
/// With a row of a record goes that the device has all of any file, so that the app reads them
/// again: the damaged row may not tell its file.
pub(in crate::app) async fn unreadable_rows(
    reader: &Reader,
) -> Result<Vec<(String, Option<FileRow>)>, AppError> {
    let kinds: [(&str, Reads); 5] = [
        (INDEX_PREFIX, is_index_row),
        (PAGE_PREFIX, is_page_row),
        (NOTE_PREFIX, is_note_row),
        (VALUE_PREFIX, is_value_row),
        (FILE_PREFIX, is_file_row),
    ];
    let mut unreadable = Vec::new();
    for (prefix, reads) in kinds {
        let has_lost_a_value = unreadable
            .iter()
            .any(|(row, _): &(String, _)| row.starts_with(VALUE_PREFIX));
        let all = prefix == FILE_PREFIX && has_lost_a_value;
        let mut are_text = true;
        let each = |rest: Vec<u8>, value: Vec<u8>| match String::from_utf8(rest) {
            Ok(rest) if all || !reads(&rest, &value) => {
                let is_of_a_file = prefix == FILE_PREFIX && row_names(&rest).is_some();
                let anew = is_of_a_file.then(FileRow::default);
                unreadable.push((format!("{prefix}{rest}"), anew));
            }
            Ok(_) => {}
            Err(_) => are_text = false,
        };
        reader.scan_bytes_each(prefix, each).await?;
        if !are_text {
            return Err(store_corrupt());
        }
    }
    Ok(unreadable)
}
