//! `history.json`: a history file, an index page and an index root as the Homeserver holds them,
//! the history record that names the root, and documents a reader refuses (Dispatch wire 3.14,
//! Dispatch spec 10.4).

use pubky_dispatch_core::history::{
    Binding, HistoryFile, HistoryPointer, Index, IndexPage, IndexRoot, StoredKind, Unsealed,
    stored_name,
};
use pubky_dispatch_core::ident::{Policy, collection_id};
use pubky_dispatch_core::keys::{IdentityKey, ScopeKeys};
use pubky_dispatch_core::sealed::{self, SealedValue};
use pubky_dispatch_core::time::parse_rfc3339;
use pubky_dispatch_core::{enc, labels};
use serde_json::{Value, json};

use crate::common::*;

const FILE: &str = "history.json";

fn kind(name: &str) -> StoredKind {
    [StoredKind::File, StoredKind::Page, StoredKind::Root]
        .into_iter()
        .find(|kind| kind.name() == name)
        .expect(name)
}

/// The key of alice's record `natural_key` of `collection`, under `policy`.
fn record_key(keys: &Keys, collection: &str, natural_key: &str, policy: &Policy) -> [u8; 32] {
    let identity = keys.identity("alice");
    let naming = keys.naming(&identity);
    let collection = collection_id(&identity, &naming, collection);
    naming
        .record_key(&collection, natural_key.as_bytes(), policy)
        .expect("record key")
}

/// Build the file, the page that names it, the root that names the page and the history record,
/// from the records alone, then seal, name and open each as an app does.
#[test]
pub(super) fn test_vectors_history() {
    let keys = keys();
    let v = load(FILE);
    let identity = keys.identity("alice");
    let scope = st(&v, "scope");
    let data_epoch = int(&v, "data_epoch");
    let folder = st(&v, "folder");
    let ordinary = Policy::new(scope, &[scope]);
    let history = &v["history_record"];
    let key = record_key(
        &keys,
        st(history, "collection"),
        st(history, "natural_key"),
        &ordinary.clone().permanent(None),
    );
    let binding = Binding {
        identity: &identity,
        record_key: &key,
        read_scope: scope,
    };
    let identity_key = IdentityKey::from_secret(keys.identity_secrets[&identity]);
    let scope_key = identity_key.scope_key(data_epoch, scope);
    let held = ScopeKeys::derive_range(&identity_key, &[scope.to_owned()], 1, data_epoch);

    let mut file = HistoryFile::default();
    for (index, record) in arr(&v, "records").iter().enumerate() {
        let collection = st(record, "collection");
        let key = record_key(&keys, collection, st(record, "natural_key"), &ordinary);
        assert!(
            file.add(collection, key, st(record, "value").as_bytes())
                .unwrap()
        );
        generated_members(
            FILE,
            &format!("/records/{index}"),
            &[("key", json!(enc::b64(&key)))],
        );
    }

    let stored = arr(&v, "stored");
    let store = |index: usize, json: Vec<u8>| {
        let case = &stored[index];
        let kind = kind(st(case, "kind"));
        let slot = enc::derive(
            labels::derive::HISTORY_FILE,
            &[&key, kind.name().as_bytes()],
        );
        let nonce: [u8; 24] = seed(st(case, "nonce_seed_label"))[..24].try_into().unwrap();
        let value = SealedValue::seal_with_nonce(
            &scope_key, &identity, data_epoch, scope, &slot, &json, &nonce,
        )
        .expect("seal");
        let bytes = serde_json::to_vec(&value).expect("sealed JSON");
        let name = stored_name(&bytes);
        generated_members(
            FILE,
            &format!("/stored/{index}"),
            &[
                ("json", json!(String::from_utf8(json.clone()).unwrap())),
                ("slot_hex", json!(hex::encode(slot))),
                (
                    "aad_hex",
                    json!(hex::encode(sealed::aad(&identity, scope, &slot))),
                ),
                ("nonce_hex", json!(hex::encode(nonce))),
                ("stored", json!(String::from_utf8(bytes.clone()).unwrap())),
                ("name", json!(enc::b64(&name))),
                ("path", json!(kind.path(folder, &name))),
            ],
        );
        let without_keys = ScopeKeys::default();
        let waits = binding.open(kind, &without_keys, &name, &bytes).unwrap();
        assert_eq!(waits, Unsealed::KeyNotHeld(data_epoch));
        let opened = binding.open(kind, &held, &name, &bytes).unwrap();
        assert_eq!(opened, Unsealed::Json(json));
        for other in [StoredKind::File, StoredKind::Page, StoredKind::Root] {
            let opened = binding.open(other, &held, &name, &bytes);
            assert_eq!(opened.is_ok(), other == kind);
        }
        name
    };

    let file_json = file.to_json().unwrap();
    assert_eq!(HistoryFile::read(&file_json).unwrap(), file);
    let file_name = store(0, file_json);
    let update = Index::with_files(None, &[file.listed(file_name).unwrap()], None)
        .unwrap()
        .expect("a first index");
    let page_json = update.pages[0].to_json().unwrap();
    assert_eq!(IndexPage::read(&page_json).unwrap(), update.pages[0]);
    let page_name = store(1, page_json);
    let root = update.root(&[page_name]).unwrap();
    let root_json = root.to_json().unwrap();
    assert_eq!(IndexRoot::read(&root_json).unwrap(), root);
    let root_name = store(2, root_json);

    let pointer = HistoryPointer::new(root_name);
    let value = pointer.to_json().unwrap();
    assert_eq!(HistoryPointer::read(&value).unwrap(), pointer);
    generated_members(
        FILE,
        "/history_record",
        &[
            ("key", json!(enc::b64(&key))),
            ("value", json!(String::from_utf8(value).unwrap())),
        ],
    );
    read_and_written_again(&v);
    look_ups(&v);
    rejections(&v);
}

/// A document read and written again keeps every member, those it doesn't know included.
fn read_and_written_again(v: &Value) {
    for case in arr(v, "accepted") {
        let name = st(case, "name");
        let json = st(case, "json");
        let read = json.as_bytes();
        let written = match st(case, "reads") {
            "record" => HistoryPointer::read(read).and_then(|value| value.to_json()),
            "file" => HistoryFile::read(read).and_then(|file| file.to_json()),
            "page" => IndexPage::read(read).and_then(|page| page.to_json()),
            "root" => IndexRoot::read(read).and_then(|root| root.to_json()),
            other => panic!("{other}"),
        }
        .expect(name);
        assert_eq!(String::from_utf8(written).unwrap(), json, "{name}");
    }
}

/// What an index says of a key: the files that list it, or whether one that is lost may have.
fn look_ups(v: &Value) {
    let look_up = &v["look_up"];
    let page = IndexPage::read(st(look_up, "page").as_bytes()).unwrap();
    let root = IndexRoot::read(st(look_up, "root").as_bytes()).unwrap();
    let index = Index::new(root, vec![page]).unwrap();
    for (at, case) in arr(look_up, "cases").iter().enumerate() {
        let key = enc::unb64_array(st(case, "key")).unwrap();
        let dated = parse_rfc3339(st(case, "dated")).unwrap();
        let files: Vec<_> = index
            .files_of(&key)
            .map(|file| enc::b64(&file.name))
            .collect();
        let answer = match files.is_empty() {
            false => "listed",
            true if index.root().may_have_listed(dated) => "can't tell",
            true => "not listed",
        };
        generated_members(
            FILE,
            &format!("/look_up/cases/{at}"),
            &[("files", json!(files)), ("answer", json!(answer))],
        );
    }
}

fn rejections(v: &Value) {
    for case in arr(v, "rejections") {
        let name = st(case, "name");
        let json = st(case, "json").as_bytes();
        let refused = match st(case, "reads") {
            "record" => HistoryPointer::read(json).map(drop),
            "file" => HistoryFile::read(json).map(drop),
            "page" => IndexPage::read(json).map(drop),
            "root" => IndexRoot::read(json).map(drop),
            other => panic!("{other}"),
        }
        .expect_err(name);
        let later = matches!(refused, pubky_dispatch_core::Error::LaterVersion(_));
        assert_eq!(
            later,
            name.ends_with("of a later version"),
            "{name}: {refused}"
        );
    }
}
