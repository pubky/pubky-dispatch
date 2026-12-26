use serde_json::Value;

use super::index::Filling;
use super::*;
use crate::keys::IdentityKey;

const SCOPE: &str = "tasks";
const RECORD: [u8; 32] = [0x31; 32];

fn keys() -> ([u8; 32], ScopeKeys) {
    let identity = IdentityKey::from_secret([5; 32]);
    let keys = ScopeKeys::derive_range(&identity, &[SCOPE.into(), "other".into()], 1, 2);
    (identity.public(), keys)
}

fn binding(identity: &[u8; 32]) -> Binding<'_> {
    Binding {
        identity,
        record_key: &RECORD,
        read_scope: SCOPE,
    }
}

fn key(n: u32) -> [u8; 32] {
    crate::enc::hash(&n.to_be_bytes())
}

/// The entry of a file `name` with `records` records of its own.
fn listed(name: u32, records: u32) -> ListedFile {
    let keys: Vec<_> = (0..records).map(|n| key(name * 100_000 + n)).collect();
    ListedFile::new(key(name), &keys).unwrap()
}

/// `index` with `files`, as a writer stores it: the pages, then the root.
fn with_files(index: Option<&Index>, files: &[ListedFile]) -> Index {
    let update = Index::with_files(index, files, None).unwrap().unwrap();
    let mut pages: Vec<IndexPage> = Vec::new();
    let names: Vec<_> = update
        .pages
        .iter()
        .map(|page| stored_name(&page.to_json().unwrap()))
        .collect();
    let root = update.root(&names).unwrap();
    for name in root.pages() {
        let page = match names.iter().position(|new| new == name) {
            Some(at) => update.pages[at].clone(),
            None => {
                let index = index.unwrap();
                let at = index.root().pages().iter().position(|kept| kept == name);
                index.pages()[at.unwrap()].clone()
            }
        };
        pages.push(page);
    }
    Index::new(root, pages).unwrap()
}

fn names_of(index: &Index) -> Vec<[u8; 32]> {
    index.files().map(|file| file.name).collect()
}

/// The JSON of a first page with `files`.
fn page_of(files: &[ListedFile]) -> Vec<u8> {
    with_files(None, files).pages()[0].to_json().unwrap()
}

/// The JSON of a root with one page.
fn root_of_one() -> Vec<u8> {
    let root = IndexRoot::new(vec![key(1)]).unwrap();
    root.to_json().unwrap()
}

/// The object `json` with a member no reader knows, `len` bytes long in all.
fn padded(json: Vec<u8>, len: usize) -> Vec<u8> {
    let json = String::from_utf8(json).unwrap();
    let known = json.strip_suffix('}').unwrap();
    let more = "a".repeat(len - json.len() - ",\"more\":\"\"".len());
    format!("{known},\"more\":\"{more}\"}}").into_bytes()
}

/// `json` with each of `parts` in turn exchanged for the text beside it.
fn with_each(json: &str, parts: &[(&str, &str)]) -> Vec<String> {
    let one = |(part, other): &(&str, &str)| {
        assert!(json.contains(part), "{json}");
        json.replace(part, other)
    };
    parts.iter().map(one).collect()
}

#[test]
fn test_history_stored_file_opens_as_its_own_kind_and_in_its_own_history_only() {
    let (identity, keys) = keys();
    let history = binding(&identity);
    let kinds = [StoredKind::File, StoredKind::Page, StoredKind::Root];
    for kind in kinds {
        let stored = history.seal(kind, &keys, 2, b"{\"v\":1}").unwrap();
        assert_eq!(stored.name, crate::enc::hash(&stored.bytes));
        for other in kinds {
            let opened = history.open(other, &keys, &stored.name, &stored.bytes);
            assert_eq!(opened.is_ok(), other == kind, "{kind:?} as {other:?}");
        }
    }
    let kind = StoredKind::Page;
    let stored = history.seal(kind, &keys, 2, b"{\"v\":1}").unwrap();
    let opened = history.open(kind, &keys, &stored.name, &stored.bytes);
    assert_eq!(opened.unwrap(), Unsealed::Json(b"{\"v\":1}".to_vec()));

    assert!(history.open(kind, &keys, &[0; 32], &stored.bytes).is_err());
    let mut damaged = stored.bytes.clone();
    *damaged.last_mut().unwrap() = b' ';
    assert!(history.open(kind, &keys, &stored.name, &damaged).is_err());
    for other in [
        Binding {
            identity: &[1; 32],
            ..history
        },
        Binding {
            record_key: &[1; 32],
            ..history
        },
        Binding {
            read_scope: "other",
            ..history
        },
    ] {
        assert!(
            other
                .open(kind, &keys, &stored.name, &stored.bytes)
                .is_err()
        );
    }
    // A data epoch whose key the app doesn't hold yet.
    assert!(history.seal(kind, &keys, 3, b"{}").is_err());
}

/// Only a file of this name and history waits for the key of its data epoch.
#[test]
fn test_history_stored_file_waits_for_the_key_of_its_own_history_only() {
    let (identity, held) = keys();
    let kind = StoredKind::Page;
    let history = binding(&identity);
    let stored = history.seal(kind, &held, 2, b"{}").unwrap();
    let none = ScopeKeys::default();
    let open = |history: Binding<'_>, name: &[u8; 32], bytes: &[u8]| {
        history.open(kind, &none, name, bytes)
    };
    let waits = open(history, &stored.name, &stored.bytes);
    assert_eq!(waits.unwrap(), Unsealed::KeyNotHeld(2));
    let other = Binding {
        read_scope: "other",
        ..history
    };
    let mut sealed: Value = serde_json::from_slice(&stored.bytes).unwrap();
    sealed["data_epoch"] = 0.into();
    let without = serde_json::to_vec(&sealed).unwrap();
    for refused in [
        open(history, &[0; 32], &stored.bytes),
        open(other, &stored.name, &stored.bytes),
        open(history, &stored_name(&without), &without),
    ] {
        assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
    }
}

/// The same content gives the same file again, and nothing comes of any other: one more seal under
/// the same key and nonce must not leave the device.
#[test]
fn test_history_stored_file_is_sealed_again_only_to_the_same_bytes() {
    let (identity, keys) = keys();
    let kind = StoredKind::File;
    let history = binding(&identity);
    let json = br#"{"v":1}"#;
    let stored = history.seal(kind, &keys, 2, json).unwrap();
    let sealing = Sealing::of(&stored.bytes).unwrap();
    let kept: Sealing = serde_json::from_slice(&serde_json::to_vec(&sealing).unwrap()).unwrap();
    let again = history.seal_again(kind, &keys, &stored.name, &kept, json);
    assert_eq!(again.unwrap().unwrap(), stored);

    let other = history.seal(kind, &keys, 2, json).unwrap();
    let elsewhere = Binding {
        record_key: &[9; 32],
        ..history
    };
    let none = ScopeKeys::default();
    let another = Sealing::of(&other.bytes).unwrap();
    for refused in [
        history.seal_again(kind, &keys, &stored.name, &sealing, br#"{"v":2}"#),
        history.seal_again(kind, &keys, &other.name, &sealing, json),
        history.seal_again(kind, &keys, &stored.name, &another, json),
        history.seal_again(StoredKind::Page, &keys, &stored.name, &sealing, json),
        elsewhere.seal_again(kind, &keys, &stored.name, &sealing, json),
        history.seal_again(kind, &none, &stored.name, &sealing, json),
    ] {
        assert_eq!(refused.unwrap(), None);
    }
    assert!(Sealing::of(b"{}").is_err());
}

#[test]
fn test_history_stored_file_is_an_object() {
    let (identity, keys) = keys();
    let kind = StoredKind::Page;
    let stored = binding(&identity).seal(kind, &keys, 1, b"{}").unwrap();
    let sealed: SealedValue = serde_json::from_slice(&stored.bytes).unwrap();
    let members = (
        sealed.data_epoch,
        &sealed.scope,
        b64(&sealed.nonce),
        b64(&sealed.ct),
    );
    let array = serde_json::to_vec(&members).unwrap();
    // The type itself takes the array for the object.
    assert_eq!(parse_json::<SealedValue>(&array).unwrap(), sealed);
    let opened = binding(&identity).open(kind, &keys, &stored_name(&array), &array);
    assert!(matches!(opened, Err(Error::Invalid(_))));
}

#[test]
fn test_history_stored_file_refuses_a_delete_and_a_long_one() {
    let (identity, keys) = keys();
    let history = binding(&identity);
    let kind = StoredKind::File;
    assert!(history.seal(kind, &keys, 1, b"").is_err());
    let scope_key = keys.get(1, SCOPE).unwrap();
    let slot = history.slot(kind);
    let delete = SealedValue::delete(&scope_key, &identity, 1, SCOPE, &slot).unwrap();
    let bytes = serde_json::to_vec(&delete).unwrap();
    assert!(
        history
            .open(kind, &keys, &stored_name(&bytes), &bytes)
            .is_err()
    );

    let longest = format!("\"{}\"", "a".repeat(MAX_JSON_LEN - 2)).into_bytes();
    let stored = history.seal(kind, &keys, 1, &longest).unwrap();
    assert!(stored.bytes.len() <= MAX_STORED_LEN);
    assert_eq!(MAX_STORED_LEN, 350_571);
    let mut padded = stored.bytes;
    padded.resize(MAX_STORED_LEN, b' ');
    let name = stored_name(&padded);
    let opened = history.open(kind, &keys, &name, &padded).unwrap();
    assert_eq!(opened, Unsealed::Json(longest));

    padded.push(b' ');
    let name = stored_name(&padded);
    assert!(history.open(kind, &keys, &name, &padded).is_err());
}

#[test]
fn test_history_pointer_reads_its_own_version_only() {
    let pointer = HistoryPointer::new([7; 32]);
    let json = pointer.to_json().unwrap();
    assert_eq!(HistoryPointer::read(&json).unwrap(), pointer);
    let name = b64(&[7; 32]);
    let later = format!("{{\"v\":2,\"index\":\"{name}\"}}");
    assert!(matches!(
        HistoryPointer::read(later.as_bytes()),
        Err(Error::LaterVersion(_))
    ));
    let none = format!("{{\"v\":0,\"index\":\"{name}\"}}");
    for broken in [&none, "{\"v\":1}", "{\"v\":1,\"index\":\"AAAA\"}", "[]", ""] {
        assert!(matches!(
            HistoryPointer::read(broken.as_bytes()),
            Err(Error::Invalid(_))
        ));
    }
    let longest = HistoryPointer::read(&padded(json.clone(), MAX_JSON_LEN)).unwrap();
    assert_eq!(longest.to_json().unwrap().len(), MAX_JSON_LEN);
    let longer = HistoryPointer::read(&padded(json, MAX_JSON_LEN + 1)).unwrap();
    assert!(longer.to_json().is_err());
}

/// An array of what the members of an object hold isn't that object, whatever its version.
#[test]
fn test_history_documents_and_their_parts_are_objects() {
    type Read = fn(&[u8]) -> Result<()>;
    let refused = |read: Read, json: &str| {
        let answer = read(json.as_bytes());
        assert!(matches!(answer, Err(Error::Invalid(_))), "{json}");
    };
    let readers: [Read; 4] = [
        |json| HistoryPointer::read(json).map(drop),
        |json| HistoryFile::read(json).map(drop),
        |json| IndexPage::read(json).map(drop),
        |json| IndexRoot::read(json).map(drop),
    ];
    let name = b64(&[1; 32]);
    let prefix = b64(&[1; KEY_PREFIX_LEN]);
    for read in readers {
        refused(read, "[1]");
        refused(read, "[2]");
        refused(read, &format!("[1,\"{name}\"]"));
    }
    let record = format!("{{\"collection\":\"tasks.open\",\"key\":\"{name}\",\"value\":{{}}}}");
    let file = format!("{{\"v\":1,\"records\":[{record}]}}");
    readers[1](file.as_bytes()).unwrap();
    let array = format!("[\"tasks.open\",\"{name}\",{{}}]");
    for json in with_each(
        &file,
        &[(&record, &array), (&format!("[{record}]"), &record)],
    ) {
        refused(readers[1], &json);
    }
    let entry = format!("{{\"name\":\"{name}\",\"keys\":\"{prefix}\"}}");
    let page = format!("{{\"v\":1,\"files\":[{entry}]}}");
    readers[2](page.as_bytes()).unwrap();
    let array = format!("[\"{name}\",\"{prefix}\"]");
    for json in with_each(&page, &[(&entry, &array), (&format!("[{entry}]"), &entry)]) {
        refused(readers[2], &json);
    }
}

#[test]
fn test_history_keeps_members_it_does_not_know() {
    let name = b64(&[7; 32]);
    let pointer = format!("{{\"v\":1,\"index\":\"{name}\",\"more\":{{\"a\":1}}}}");
    let pointer = HistoryPointer::read(pointer.as_bytes()).unwrap();
    let text = |json: Vec<u8>| String::from_utf8(json).unwrap();
    let written = text(pointer.with_index([8; 32]).to_json().unwrap());
    assert!(written.contains("\"more\":{\"a\":1}"), "{written}");
    assert!(written.contains(&b64(&[8; 32])));

    let prefix = b64(&[1; KEY_PREFIX_LEN]);
    let page = format!(
        "{{\"v\":1,\"files\":[{{\"name\":\"{name}\",\"keys\":\"{prefix}\",\"of\":2}}],\"more\":3}}"
    );
    let page = IndexPage::read(page.as_bytes()).unwrap();
    let root = format!("{{\"v\":1,\"pages\":[\"{name}\"],\"more\":4}}");
    let root = IndexRoot::read(root.as_bytes()).unwrap();
    let index = Index::new(root, vec![page]).unwrap();
    let index = with_files(Some(&index), &[listed(1, 1)]);
    let page = text(index.pages()[0].to_json().unwrap());
    assert!(page.contains("\"of\":2") && page.contains("\"more\":3"));
    let root = text(index.root().to_json().unwrap());
    assert!(root.contains("\"more\":4"), "{root}");
}

/// Joining keeps those of every root and of every entry of a file, not those of a page. Of one that
/// two give different values, the first counts. The files lie in as few pages as they fit.
#[test]
fn test_history_joined_index_keeps_members_it_does_not_know() {
    let page = |files: &[ListedFile], entry: &str, page: &str| {
        let json = String::from_utf8(page_of(files)).unwrap();
        let json = json.replacen("{\"name\"", &format!("{{{entry}\"name\""), 1);
        IndexPage::read(json.replacen('{', &format!("{{{page}"), 1).as_bytes()).unwrap()
    };
    let root = |more: &str| {
        let json = format!("{{{more}\"v\":1,\"pages\":[\"{}\"]}}", b64(&key(1)));
        IndexRoot::read(json.as_bytes()).unwrap()
    };
    let [one, two] = [1, 2].map(|n| listed(n, 2));
    let first = page(std::slice::from_ref(&one), "\"tag\":1,", "");
    let second = page(
        &[one.clone(), two.clone()],
        "\"tag\":2,\"by\":2,",
        "\"of\":2,",
    );
    let roots = [root("\"a\":1,"), root("\"a\":2,\"b\":2,"), root("")];
    let roots: Vec<_> = roots.iter().collect();
    let files: Vec<_> = [&first, &second].iter().flat_map(|p| p.files()).collect();
    let update = Index::joined(&roots, &files, Some(1)).unwrap();
    assert!(update.kept.is_empty() && update.pages.len() == 1);
    let text = String::from_utf8(update.pages[0].to_json().unwrap()).unwrap();
    assert!(text.contains("\"tag\":1,\"by\":2}"), "{text}");
    assert!(!text.contains("\"of\"") && !text.contains("\"tag\":2"));
    let new = update.root(&[key(1)]).unwrap();
    let text = String::from_utf8(new.to_json().unwrap()).unwrap();
    assert!(text.ends_with("\"a\":1,\"b\":2}"), "{text}");
    assert_eq!(new.lost_before(), Some(1));
    assert!(Index::joined(&roots, &[], Some(1)).is_err());

    // It has all of this, whatever value a member has. No index does that lacks some of it.
    let has_all = |root: &IndexRoot, page: &IndexPage, lost_before| {
        let index = Index::new(root.clone(), vec![page.clone()]).unwrap();
        index.has_all(&roots, &files, lost_before)
    };
    let whole = &update.pages[0];
    assert!(has_all(&new, whole, Some(1)));
    assert!(has_all(
        &roots[1].clone().with_lost_before(Some(1)),
        &second,
        Some(1)
    ));
    assert!(!has_all(&new, whole, Some(2)));
    assert!(!has_all(
        &roots[0].clone().with_lost_before(Some(1)),
        whole,
        Some(1)
    ));
    assert!(!has_all(&new, &first, Some(1)));
    assert!(!has_all(
        &new,
        &page(&[one, two], "\"tag\":1,", ""),
        Some(1)
    ));
    assert!(!has_all(
        &new,
        &page(&[listed(1, 1), listed(2, 2)], "\"tag\":1,\"by\":2,", ""),
        None
    ));
}

/// An object with a member name serde_json keeps for itself (Dispatch wire 1.1) is taken neither
/// into a file nor out of any document of a history, at any depth.
#[test]
fn test_history_refuses_reserved_member_names() {
    let name = b64(&[7; 32]);
    let prefix = b64(&[1; KEY_PREFIX_LEN]);
    let mut file = HistoryFile::default();
    assert!(file.add("tasks.open", key(1), b"{\"a\":0}").unwrap());
    let file = String::from_utf8(file.to_json().unwrap()).unwrap();
    let taken = |object: &str| {
        let added = HistoryFile::default().add("tasks.open", key(1), object.as_bytes());
        let file = file.replace("{\"a\":0}", object);
        let pointer = format!("{{\"v\":1,\"index\":\"{name}\",\"more\":{object}}}");
        let page = format!(
            "{{\"v\":1,\"files\":[{{\"name\":\"{name}\",\"keys\":\"{prefix}\",\"of\":{object}}}]}}"
        );
        let root = format!("{{\"v\":1,\"pages\":[\"{name}\"],\"more\":{object}}}");
        [
            added.is_ok(),
            HistoryFile::read(file.as_bytes()).is_ok(),
            HistoryPointer::read(pointer.as_bytes()).is_ok(),
            IndexPage::read(page.as_bytes()).is_ok(),
            IndexRoot::read(root.as_bytes()).is_ok(),
        ]
    };
    for value in ["1.5", "[1", "{\\\"a\\\":1}"] {
        let object = |name: &str| format!("{{\"{name}\":\"{value}\"}}");
        let reserved = object("$serde_json::private::RawValue");
        assert_eq!(taken(&reserved), [false; 5], "{reserved}");
        assert_eq!(taken(&format!("{{\"b\":{reserved}}}")), [false; 5]);
        assert_eq!(taken(&object("$serde_json")), [true; 5]);
    }
}

/// Space, escapes and the members' order make no difference to a reader, and a member it doesn't
/// know keeps its text.
#[test]
fn test_history_reads_any_strict_json() {
    let name = b64(&[7; 32]);
    let json = format!(
        " {{ \"z\" : [ 1, true ,null ] ,\"\\u0069ndex\":\"{name}\"\n,\"a}}\\\"\":\"]\\\"\",\"v\" :1 }} "
    );
    let pointer = HistoryPointer::read(json.as_bytes()).unwrap();
    assert_eq!(pointer.index, [7; 32]);
    let written = String::from_utf8(pointer.to_json().unwrap()).unwrap();
    assert_eq!(
        written,
        format!("{{\"v\":1,\"index\":\"{name}\",\"z\":[ 1, true ,null ],\"a}}\\\"\":\"]\\\"\"}}")
    );
    let twice = format!("{{\"v\":1,\"index\":\"{name}\",\"\\u0069ndex\":\"{name}\"}}");
    assert!(HistoryPointer::read(twice.as_bytes()).is_err());
}

/// A file lies three levels around a value. One that reads alone and not in there stays at the
/// Dispatch, or no record of the file could be read again.
#[test]
fn test_history_file_leaves_out_a_value_nested_too_deep_to_read_back() {
    let nested = |levels: usize| {
        let arrays = levels - 1;
        format!("{{\"a\":{}{}}}", "[".repeat(arrays), "]".repeat(arrays)).into_bytes()
    };
    let mut file = HistoryFile::default();
    assert!(file.add("tasks.open", key(1), b"{}").unwrap());
    assert!(file.add("tasks.open", key(2), &nested(124)).unwrap());
    assert_eq!(HistoryFile::read(&file.to_json().unwrap()).unwrap(), file);
    let before = file.clone();
    for levels in [125, 127] {
        crate::json::check_json(&nested(levels)).unwrap();
        assert!(!file.add("tasks.open", key(3), &nested(levels)).unwrap());
        assert_eq!(file, before);
    }
    assert!(file.add("tasks.open", key(3), &nested(128)).is_err());
}

#[test]
fn test_history_file_keeps_values_byte_for_byte() {
    let value = b"{ \"b\": 1, \"a\":\"\\u0041\" }";
    let mut file = HistoryFile::default();
    assert!(file.to_json().is_err());
    assert!(file.add("tasks.closed", [2; 32], value).unwrap());
    assert!(file.add("tasks.open", [1; 32], b"{}").unwrap());
    assert!(file.add("tasks.open", [1; 32], b"{}").is_err());
    assert!(file.add("", [3; 32], b"{}").is_err());
    assert!(
        file.add("tasks.open", [3; 32], b"{\"a\":1,\"a\":2}")
            .is_err()
    );

    let json = file.to_json().unwrap();
    let back = HistoryFile::read(&json).unwrap();
    assert_eq!(back, file);
    let record = back.record(&[2; 32]).unwrap();
    assert_eq!(record.collection, "tasks.closed");
    assert_eq!(record.value(), value);
    assert_eq!(back.record(&[3; 32]), None);
    let keys: Vec<_> = back.records().iter().map(|record| record.key).collect();
    assert_eq!(keys, [[1; 32], [2; 32]]);
    assert!(!format!("{back:?}").contains("u0041"));
}

#[test]
fn test_history_file_ignores_unknown_members_in_the_file_and_record() {
    let mut file = HistoryFile::default();
    file.add("tasks.open", key(1), b"{}").unwrap();
    let read = |json: &Value| HistoryFile::read(&serde_json::to_vec(json).unwrap()).unwrap();
    let mut json: Value = parse_json(&file.to_json().unwrap()).unwrap();
    json["more"] = 2.into();
    assert_eq!(read(&json), file);
    json["records"][0]["more"] = 3.into();
    assert_eq!(read(&json), file);
}

#[test]
fn test_history_file_refuses_a_broken_one() {
    let entry = |collection: &str, n: u8| {
        format!(
            "{{\"collection\":\"{collection}\",\"key\":\"{}\",\"value\":{{}}}}",
            b64(&[n; 32])
        )
    };
    let file = |v: u8, records: &[String]| {
        HistoryFile::read(format!("{{\"v\":{v},\"records\":[{}]}}", records.join(",")).as_bytes())
    };
    let [one, two] = [1, 2].map(|n| entry("tasks.open", n));
    assert!(file(1, &[one.clone(), two.clone()]).is_ok());
    assert!(file(1, &[]).is_err());
    assert!(file(1, &[two, one.clone()]).is_err());
    assert!(file(1, &[one.clone(), one.clone()]).is_err());
    assert!(file(1, &[entry("", 1)]).is_err());
    let other = one.replace("{}", "[]");
    assert_ne!(other, one);
    assert!(file(1, &[other]).is_err());
    let duplicate = [one.replace("{}", r#"{"a":1,"a":2}"#)];
    for v in [1, 2] {
        assert!(matches!(file(v, &duplicate), Err(Error::Invalid(_))));
    }
    assert!(
        HistoryFile::default()
            .add("tasks.open", [1; 32], b"[]")
            .is_err()
    );
    // A file would give the value back without the space.
    for spaced in [" {}", "{}\n"] {
        let added = HistoryFile::default().add("tasks.open", [1; 32], spaced.as_bytes());
        assert!(added.is_err());
    }
    assert!(matches!(file(2, &[one]), Err(Error::LaterVersion(_))));
}

#[test]
fn test_history_file_takes_what_a_sealed_value_holds() {
    let (identity, keys) = keys();
    let value = |len: usize| format!("{{\"a\":\"{}\"}}", "a".repeat(len - 8)).into_bytes();
    // A name that JSON writes in more characters than it has.
    let name = "tasks.\u{1}";
    let mut file = HistoryFile::default();
    assert!(!file.add(name, key(0), &value(MAX_JSON_LEN)).unwrap());
    assert!(file.records().is_empty());
    let mut added = 0;
    while file.add(name, key(added), &value(7_000)).unwrap() {
        added += 1;
    }
    let left = MAX_JSON_LEN - file.to_json().unwrap().len();
    // Around its value a record has 77 bytes and its name in quotes, 14 bytes here.
    assert!(left < 7_091, "{left}");
    let mut full = file.clone();
    assert!(full.add(name, [0xff; 32], &value(left - 91)).unwrap());
    assert_eq!(full.to_json().unwrap().len(), MAX_JSON_LEN);
    assert!(!file.add(name, [0xff; 32], &value(left - 90)).unwrap());
    let json = full.to_json().unwrap();
    assert!(
        binding(&identity)
            .seal(StoredKind::File, &keys, 1, &json)
            .is_ok()
    );
    assert_eq!(HistoryFile::read(&json).unwrap(), full);
}

#[test]
fn test_history_index_names_the_files_of_a_record() {
    let mut file = HistoryFile::default();
    file.add("tasks.open", key(1), b"{}").unwrap();
    file.add("tasks.open", key(2), b"{}").unwrap();
    let entry = file.listed([1; 32]).unwrap();
    let mut prefixes = [key_prefix(&key(1)), key_prefix(&key(2))];
    prefixes.sort_unstable();
    assert_eq!(entry.keys(), prefixes);
    let index = with_files(None, &[entry, listed(3, 1)]);
    assert_eq!(names_of(&index), [[1; 32], key(3)]);
}

/// A page with such an entry wouldn't read, and the whole index with it.
#[test]
fn test_history_index_lists_no_file_without_a_record() {
    assert!(ListedFile::new([1; 32], &[]).is_err());
    assert!(HistoryFile::default().listed([1; 32]).is_err());
    assert_eq!(listed(1, 1).keys().len(), 1);
}

#[test]
fn test_history_index_page_and_root_read_back() {
    let index = with_files(None, &[listed(1, 3), listed(2, 1)]);
    let page = &index.pages()[0];
    assert_eq!(IndexPage::read(&page.to_json().unwrap()).unwrap(), *page);
    let root = index.root();
    assert_eq!(IndexRoot::read(&root.to_json().unwrap()).unwrap(), *root);
    assert!(Index::new(root.clone(), Vec::new()).is_err());

    let name = b64(&[1; 32]);
    let prefix = b64(&[1; KEY_PREFIX_LEN]);
    let entry = |keys: &str| format!("{{\"name\":\"{name}\",\"keys\":\"{keys}\"}}");
    let page = |v: u8, files: &[String]| {
        IndexPage::read(format!("{{\"v\":{v},\"files\":[{}]}}", files.join(",")).as_bytes())
    };
    assert!(page(1, &[entry(&prefix)]).is_ok());
    assert!(page(1, &[]).is_err());
    assert!(page(1, &[entry(&prefix), entry(&prefix)]).is_err());
    assert!(page(1, &[entry("")]).is_err());
    assert!(page(1, &[entry(&prefix[..12])]).is_err());
    assert!(matches!(
        page(2, &[entry(&prefix)]),
        Err(Error::LaterVersion(_))
    ));
    assert!(IndexPage::default().to_json().is_err());

    let root = |v: u8, pages: &str| {
        IndexRoot::read(format!("{{\"v\":{v},\"pages\":[{pages}]}}").as_bytes())
    };
    assert!(root(1, &format!("\"{name}\"")).is_ok());
    assert!(root(1, "").is_err());
    assert!(root(1, &format!("\"{name}\",\"{name}\"")).is_err());
    assert!(root(1, "\"AAAA\"").is_err());
    assert!(matches!(
        root(2, &format!("\"{name}\"")),
        Err(Error::LaterVersion(_))
    ));
}

#[test]
fn test_history_index_page_takes_an_entry_up_to_the_exact_limit() {
    let next = [listed(2, 1)];
    let one = page_of(&[listed(1, 1)]);
    let entry_len = page_of(&[listed(1, 1), listed(2, 1)]).len() - one.len();
    let add = |len| {
        let json = padded(one.clone(), len);
        let page = IndexPage::read(&json).unwrap();
        let root = IndexRoot::new(vec![stored_name(&json)]).unwrap();
        let index = Index::new(root, vec![page]).unwrap();
        with_files(Some(&index), &next)
    };
    let full = add(MAX_JSON_LEN - entry_len);
    assert_eq!(full.pages().len(), 1);
    assert_eq!(full.pages()[0].to_json().unwrap().len(), MAX_JSON_LEN);
    assert_eq!(names_of(&full), [key(1), key(2)]);

    let split = add(MAX_JSON_LEN + 1 - entry_len);
    assert_eq!(split.pages().len(), 2);
    assert_eq!(
        split.pages()[0].to_json().unwrap().len() + entry_len,
        MAX_JSON_LEN + 1
    );
    assert_eq!(split.pages()[1].files(), next);
}

/// A page is filled by the length that its JSON has, whatever its members and its entries are.
#[test]
fn test_history_page_is_filled_by_the_length_of_its_json() {
    let noted = r#""\"of\"":"\u00e9\n\\","more":{ "a" : [1, "\/"] },"#;
    let json = String::from_utf8(page_of(&[listed(1, 1)])).unwrap();
    let json = json.replace('{', &format!("{{{noted}"));
    let page = IndexPage::read(json.as_bytes()).unwrap();
    let entry = page.files()[0].clone();
    for page in [IndexPage::default(), page] {
        let mut filling = Filling::of(page);
        for file in [&listed(1, 1), &listed(1, 3), &entry, &listed(2, 1), &entry] {
            assert!(filling.add(file));
            assert_eq!(filling.page.to_json().unwrap().len(), filling.len);
        }
        let files = filling.page.files().to_vec();
        assert_eq!((files.len(), files[0].keys().len()), (2, 3));
        // One that has no room leaves the page as it is.
        for file in [listed(1, 17_000), listed(3, 17_000)] {
            assert!(!filling.add(&file));
            assert_eq!(filling.page.files(), files);
            assert_eq!(filling.page.to_json().unwrap().len(), filling.len);
        }
    }
}

/// Adding a file stores one page and one root: the last page with the file, or a new page once
/// it has no room.
#[test]
fn test_history_index_rewrites_its_last_page_only() {
    // 5,000 records take about 80,000 bytes: three such files fill a page.
    let mut index: Option<Index> = None;
    for n in 0..7 {
        let update = Index::with_files(index.as_ref(), &[listed(n, 5_000)], None)
            .unwrap()
            .unwrap();
        let before = index.as_ref().map_or(&[][..], |index| index.root().pages());
        assert_eq!(update.pages.len(), 1);
        let kept = usize::try_from(n / 3).unwrap();
        assert_eq!(update.kept, before[..kept]);
        assert!(update.pages[0].to_json().unwrap().len() <= MAX_JSON_LEN);
        index = Some(with_files(index.as_ref(), &[listed(n, 5_000)]));
    }
    let index = index.unwrap();
    assert_eq!(index.root().pages().len(), 3);
    assert_eq!(names_of(&index), (0..7).map(key).collect::<Vec<_>>());
}

#[test]
fn test_history_index_adds_many_files_at_once() {
    let index = with_files(None, &[listed(0, 5_000)]);
    let files: Vec<_> = (1..7).map(|n| listed(n, 5_000)).collect();
    let all = with_files(Some(&index), &files);
    assert_eq!(all.root().pages().len(), 3);
    assert_eq!(names_of(&all), (0..7).map(key).collect::<Vec<_>>());
    assert!(Index::with_files(None, &[listed(9, 17_000)], None).is_err());
}

#[test]
fn test_history_index_adds_a_file_named_twice_only_once() {
    let file = listed(1, 1);
    let update = Index::with_files(None, [&file, &file], None)
        .unwrap()
        .unwrap();
    assert_eq!(update.pages.len(), 1);
    assert_eq!(update.pages[0].files(), [file]);
}

/// Entries of one file with other keys are a writer's fault. No key of any of them is lost, also
/// where one is in a page that stays as it is stored.
#[test]
fn test_history_index_lists_the_keys_of_every_entry_of_a_file() {
    let mut keys = [10, 11, 12].map(key);
    keys.sort_unstable();
    let whole = ListedFile::new(key(1), &keys).unwrap();
    let [low, middle, high] = keys.map(|key_of| ListedFile::new(key(1), [&key_of]).unwrap());
    let update = Index::with_files(None, [&high, &low, &middle, &high], None);
    assert_eq!(
        update.unwrap().unwrap().pages[0].files(),
        std::slice::from_ref(&whole)
    );

    let index = with_files(None, std::slice::from_ref(&middle));
    let index = with_files(Some(&index), &[high.clone(), low]);
    assert_eq!(index.pages().len(), 1);
    assert_eq!(index.pages()[0].files(), std::slice::from_ref(&whole));
    assert_eq!(
        Index::with_files(Some(&index), [&high], None).unwrap(),
        None
    );

    let index = with_files(None, &[middle, listed(2, 15_000), listed(3, 5_000)]);
    assert_eq!(index.pages().len(), 2);
    let more = with_files(Some(&index), std::slice::from_ref(&whole));
    assert_eq!(more.pages()[0], index.pages()[0]);
    assert_eq!(unite(more.files())[0], whole);
    for key_of in &keys {
        assert_eq!(more.files_of(key_of).count(), 1);
    }
    let again = Index::with_files(Some(&more), [&whole], None);
    assert_eq!(again.unwrap(), None);
}

/// Keys that fit no more into the entry of a full page go into the next one.
#[test]
fn test_history_index_page_without_room_for_more_keys_stays_as_it_is() {
    let many: Vec<_> = (0..16_500).map(key).collect();
    let (some, rest) = many.split_at(16_000);
    let some = ListedFile::new(key(1), some).unwrap();
    let other = ListedFile::new(key(2), &[key(1)]).unwrap();
    let index = with_files(None, &[some, other]);
    assert_eq!(index.pages().len(), 1);
    let more: Vec<_> = rest.iter().chain(&many[..1]).copied().collect();
    let more = ListedFile::new(key(1), &more).unwrap();
    let joined = with_files(Some(&index), &[more]);
    assert_eq!(joined.pages()[0], index.pages()[0]);
    assert_eq!(joined.pages()[1].files()[0].keys().len(), rest.len());
}

#[test]
fn test_history_index_joins_two_that_grew_apart() {
    let shared = with_files(None, &[listed(1, 2)]);
    let one = with_files(Some(&shared), &[listed(2, 2)]);
    let two = with_files(Some(&shared), &[listed(3, 2)]);
    let two: Vec<_> = two.files().cloned().collect();
    let joined = with_files(Some(&one), &two);
    assert_eq!(names_of(&joined), [key(1), key(2), key(3)]);
    // Nothing is stored where the index names every file already.
    assert_eq!(Index::with_files(Some(&joined), &two, None).unwrap(), None);
    assert_eq!(Index::with_files(None, &[], None).unwrap(), None);
}

#[test]
fn test_history_first_index_takes_the_time_of_a_loss() {
    let update = Index::with_files(None, &[listed(1, 1)], Some(2_000))
        .unwrap()
        .unwrap();
    let name = stored_name(&update.pages[0].to_json().unwrap());
    assert_eq!(update.root(&[name]).unwrap().lost_before(), Some(2_000));
}

/// Once a part of the index was lost, every later root says so, with the latest time of all.
#[test]
fn test_history_root_keeps_the_latest_time_of_a_loss() {
    let index = with_files(None, &[listed(1, 2)]);
    assert_eq!(index.root().lost_before(), None);
    let files: Vec<_> = index.files().cloned().collect();
    let update = |index: &Index, lost_before: Option<u64>| {
        Index::with_files(Some(index), &files, lost_before).unwrap()
    };
    // The files are all there, so only the root is stored again.
    let lost = update(&index, Some(2_000)).unwrap();
    assert!(lost.pages.is_empty());
    let root = lost.root(&[]).unwrap();
    assert_eq!(root.pages(), index.root().pages());
    assert_eq!(root.lost_before(), Some(2_000));
    let json = String::from_utf8(root.to_json().unwrap()).unwrap();
    assert!(
        json.ends_with("],\"lost_before\":\"1970-01-01T00:00:02.000Z\"}"),
        "{json}"
    );
    assert_eq!(IndexRoot::read(json.as_bytes()).unwrap(), root);

    assert_eq!(root.clone().with_lost_before(Some(1_999)), root);
    let index = Index::new(root, index.pages().to_vec()).unwrap();
    assert_eq!(update(&index, None), None);
    assert_eq!(update(&index, Some(1_999)), None);
    assert_eq!(update(&index, Some(2_000)), None);
    let later = update(&index, Some(2_001)).unwrap().root(&[]).unwrap();
    assert_eq!(later.lost_before(), Some(2_001));
    let more = with_files(Some(&index), &[listed(2, 1)]);
    assert_eq!(more.root().lost_before(), Some(2_000));

    let name = b64(&[1; 32]);
    let root = |lost_before: &str| {
        let json = format!("{{\"v\":1,\"pages\":[\"{name}\"],\"lost_before\":{lost_before}}}");
        IndexRoot::read(json.as_bytes())
    };
    assert_eq!(root("null").unwrap().lost_before(), None);
    assert!(root("2000").is_err());
    assert!(root("\"yesterday\"").is_err());
}

/// The new root names every page of the update: no fewer, or files would be lost from the index,
/// and no more.
#[test]
fn test_history_new_root_needs_a_name_for_each_new_page() {
    let index = with_files(None, &[listed(0, 5_000)]);
    let files: Vec<_> = (1..7).map(|n| listed(n, 5_000)).collect();
    let update = Index::with_files(Some(&index), &files, None)
        .unwrap()
        .unwrap();
    let names: Vec<_> = (0..4).map(key).collect();
    assert_eq!(update.pages.len(), 3);
    assert_eq!(update.root(&names[..3]).unwrap().pages(), &names[..3]);
    for wrong in [&names[..0], &names[..2], &names[..]] {
        assert!(update.root(wrong).is_err(), "{} names", wrong.len());
    }
}

#[test]
fn test_history_index_refuses_a_broken_page() {
    let index = with_files(None, &[listed(1, 1)]);
    let root = index.root();
    assert!(Index::new(root.clone(), index.pages().to_vec()).is_ok());
    assert!(Index::new(root.clone(), vec![IndexPage::default()]).is_err());
}

/// An update whose root has no room for its pages is refused before any page is stored.
#[test]
fn test_history_index_refuses_a_file_its_root_has_no_room_for() {
    let page = padded(page_of(&[listed(1, 1)]), MAX_JSON_LEN);
    let page = IndexPage::read(&page).unwrap();
    // The file needs a second page, whose name takes 46 bytes more in the root.
    let add = |root_len, lost_before| {
        let root = IndexRoot::read(&padded(root_of_one(), root_len)).unwrap();
        let index = Index::new(root, vec![page.clone()]).unwrap();
        Index::with_files(Some(&index), &[listed(2, 1)], lost_before)
    };
    let update = add(MAX_JSON_LEN - 46, None).unwrap().unwrap();
    let root = update.root(&[key(2)]).unwrap();
    assert_eq!(root.to_json().unwrap().len(), MAX_JSON_LEN);
    assert!(add(MAX_JSON_LEN - 45, None).is_err());
    // The time of a loss takes room as well.
    assert!(add(MAX_JSON_LEN - 46, Some(1)).is_err());
}

#[test]
fn test_history_root_takes_up_to_the_exact_limit() {
    let root = |len| IndexRoot::read(&padded(root_of_one(), len)).unwrap();
    assert_eq!(root(MAX_JSON_LEN).to_json().unwrap().len(), MAX_JSON_LEN);
    assert!(root(MAX_JSON_LEN + 1).to_json().is_err());
}

#[test]
fn test_history_root_has_room_for_as_many_pages_as_a_sealed_value() {
    let pages: Vec<_> = (0..5_699).map(key).collect();
    let most = (MAX_JSON_LEN - 17) / 46;
    // `{"v":1,"pages":[` and `]}` around the names, each with two quotes and a comma.
    let root = IndexRoot::new(pages[..most].to_vec()).unwrap();
    assert!(root.to_json().unwrap().len() <= MAX_JSON_LEN);
    let root = IndexRoot::new(pages[..=most].to_vec()).unwrap();
    assert!(root.to_json().is_err());
    assert!(IndexRoot::new(Vec::new()).is_err());
}

#[test]
fn test_history_paths_name_the_kind() {
    let name = [0; 32];
    let text = "A".repeat(43);
    for (kind, folder) in [
        (StoredKind::File, "file"),
        (StoredKind::Page, "page"),
        (StoredKind::Root, "root"),
    ] {
        assert_eq!(
            kind.path("/priv/tasks/v1/history/", &name),
            format!("/priv/tasks/v1/history/{folder}/{text}")
        );
    }
}
