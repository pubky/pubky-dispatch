//! Checks on the workspace's shape, read from its tracked files: the direction of the
//! dependencies between its crates, test-only features kept out of production builds, the
//! core crate kept pure, relative links in the docs that resolve, and ASCII files.

// The helpers read the repository's own files, where a failure is a test failure: the
// workspace's no-panic lints don't apply to them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const CORE: &str = "pubky-dispatch-core";
const CLIENT: &str = "pubky-dispatch-client";
const SIGNER: &str = "pubky-dispatch-signer";
const SERVICE: &str = "pubky-dispatch";
const HARNESS: &str = "pubky-dispatch-harness";

/// Each crate's test-only feature. No production build enables one.
const TEST_FEATURES: [(&str, &str); 4] = [
    (CORE, "test-vectors"),
    (CLIENT, "test-support"),
    (SERVICE, "test-util"),
    ("pubky-dispatch-signer-ffi", "test-fixtures"),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// The tracked files matching `patterns`, relative to the root.
fn tracked(patterns: &[&str]) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root())
        .args(["ls-files", "-z", "--"])
        .args(patterns)
        .output()
        .expect("these checks list the tracked files with git");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8(out.stdout)
        .expect("tracked paths are UTF-8")
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A manifest's entries, `key = value`, by section.
type Manifest = BTreeMap<String, Vec<(String, String)>>;

/// The entries of a manifest, by section: each `key = value`, with a value that spans lines
/// joined into one. Comments are dropped.
fn sections(manifest: &str) -> Manifest {
    let mut out = Manifest::new();
    let mut section = String::new();
    let mut depth = 0i32;
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if depth == 0 && line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']').to_owned();
            continue;
        }
        let entries = out.entry(section.clone()).or_default();
        match (depth, line.split_once('=')) {
            (0, Some((key, value))) => entries.push((key.trim().to_owned(), value.to_owned())),
            _ => entries
                .last_mut()
                .expect("a continued value")
                .1
                .push_str(line),
        }
        depth += line.matches('[').count() as i32 - line.matches(']').count() as i32;
    }
    out
}

/// The crate a dependency entry names: its key, without a dotted `.workspace`.
fn dep_name(key: &str) -> &str {
    key.split('.').next().unwrap_or(key).trim()
}

/// A quoted TOML string's contents, either quote.
fn unquote(value: &str) -> &str {
    value.trim().trim_matches(['"', '\''])
}

/// The `package = "<name>"` a renamed dependency gives, if any.
fn package_in(value: &str) -> Option<&str> {
    let rest = value
        .split("package")
        .nth(1)?
        .trim_start()
        .strip_prefix('=')?;
    let rest = rest.trim_start();
    let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    rest[1..].split(quote).next()
}

/// One dependency of a manifest.
struct Dep {
    /// Its section: `[dependencies.x]` counts under `dependencies`.
    section: String,
    /// The key the manifest names it by, which features use.
    key: String,
    /// The crate it names: a `package` rename counts.
    name: String,
    /// Its value: a table's entries joined, one per line.
    value: String,
}

/// Each dependency of a manifest, plain or in table form.
fn dependencies(manifest: &Manifest) -> Vec<Dep> {
    let mut out = Vec::new();
    for (section, entries) in manifest {
        if section.ends_with("dependencies") {
            for (key, value) in entries {
                let key = unquote(dep_name(key));
                out.push(Dep {
                    section: section.clone(),
                    key: key.to_owned(),
                    name: package_in(value).unwrap_or(key).to_owned(),
                    value: value.clone(),
                });
            }
        } else if let Some(at) = section.rfind("dependencies.") {
            let value: Vec<String> = entries.iter().map(|(k, v)| format!("{k} = {v}")).collect();
            let value = value.join("\n");
            let key = unquote(&section[at + "dependencies.".len()..]);
            out.push(Dep {
                section: section[..at + "dependencies".len()].to_owned(),
                key: key.to_owned(),
                name: package_in(&value).unwrap_or(key).to_owned(),
                value,
            });
        }
    }
    out
}

/// Whether a manifest value enables a test-only feature.
fn is_test_feature(value: &str) -> bool {
    TEST_FEATURES.iter().any(|(owner, feature)| {
        value.contains(&format!("\"{feature}\""))
            || value.contains(&format!("'{feature}'"))
            || value.contains(&format!("{owner}/{feature}"))
    })
}

/// Whether a feature's list forwards a test-only feature to a dependency: `dep/feature` or
/// `dep?/feature`, where `dep` is a dependency's key and the crate it names owns `feature`.
fn forwards_test_feature(value: &str, deps: &[Dep]) -> bool {
    value.split(['"', '\'']).skip(1).step_by(2).any(|item| {
        let Some((key, feature)) = item.split_once('/') else {
            return false;
        };
        let key = key.strip_suffix('?').unwrap_or(key);
        let name = deps
            .iter()
            .find(|d| d.key == key)
            .map_or(key, |d| d.name.as_str());
        TEST_FEATURES.contains(&(name, feature))
    })
}

/// Whether a section lists dependencies a production build of the crate uses.
fn is_normal_deps(section: &str) -> bool {
    section == "dependencies" || section == "build-dependencies" || {
        section.starts_with("target.")
            && (section.ends_with(".dependencies") || section.ends_with(".build-dependencies"))
    }
}

fn workspace_crates() -> Vec<(String, Manifest)> {
    let mut crates: Vec<_> = tracked(&["crates/*/Cargo.toml"])
        .into_iter()
        .map(|rel| {
            let manifest = sections(&read(&rel));
            let name = manifest["package"]
                .iter()
                .find(|(k, _)| k == "name")
                .map(|(_, v)| unquote(v).to_owned())
                .expect("a package name");
            (name, manifest)
        })
        .collect();
    crates.sort_by(|a, b| a.0.cmp(&b.0));
    crates
}

#[test]
fn test_workspace_dependency_direction() {
    let crates = workspace_crates();
    let names: Vec<&str> = crates.iter().map(|(n, _)| n.as_str()).collect();
    for expected in [CORE, CLIENT, SIGNER, SERVICE, HARNESS] {
        assert!(names.contains(&expected), "no crate named {expected}");
    }
    let problems: Vec<String> = crates
        .iter()
        .flat_map(|(name, manifest)| direction_problems(name, manifest, &names))
        .collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Where a crate's dependencies break the workspace's direction.
fn direction_problems(name: &str, manifest: &Manifest, names: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for Dep {
        section, name: dep, ..
    } in dependencies(manifest)
    {
        // Nothing depends on the harness, in any section.
        if dep == HARNESS {
            out.push(format!("{name} [{section}] names the harness"));
        }
        // The core builds on no other crate of the workspace.
        if name == CORE && dep != CORE && names.contains(&dep.as_str()) {
            out.push(format!("{CORE} [{section}] depends on {dep}"));
        }
        // The client and the signer never pull in the service.
        if (name == CLIENT || name == SIGNER) && is_normal_deps(&section) && dep == SERVICE {
            out.push(format!("{name} [{section}] depends on the service"));
        }
    }
    out
}

/// Where a crate's manifest lets a test-only feature into a production build.
fn feature_problems(name: &str, manifest: &Manifest) -> Vec<String> {
    let mut out = Vec::new();
    let is_listed = |feature: &str| TEST_FEATURES.contains(&(name, feature));
    let deps = dependencies(manifest);
    for (key, value) in manifest.get("features").into_iter().flatten() {
        // Every test-only feature is listed, so none is enabled unseen.
        if key.starts_with("test-") && !is_listed(key) {
            out.push(format!("{name} feature {key} is not in TEST_FEATURES"));
        }
        // A feature that isn't test-only, `default` included, enables none, by name or by
        // forwarding to a dependency (weak or renamed).
        if !is_listed(key) && (is_test_feature(value) || forwards_test_feature(value, &deps)) {
            out.push(format!("{name} feature {key} enables a test-only feature"));
        }
    }
    // The harness is for tests only, and turns the test-only features on.
    if name != HARNESS {
        for dep in &deps {
            if is_normal_deps(&dep.section) && is_test_feature(&dep.value) {
                out.push(format!(
                    "{name} [{}] {} enables a test-only feature",
                    dep.section, dep.name
                ));
            }
        }
    }
    out
}

/// Where the root manifest lets a test-only feature or the harness into a plain build.
fn root_problems(manifest: &Manifest) -> Vec<String> {
    let mut out = Vec::new();
    for dep in dependencies(manifest) {
        if dep.section == "workspace.dependencies" && is_test_feature(&dep.value) {
            out.push(format!(
                "[workspace.dependencies] {} enables a test-only feature",
                dep.key
            ));
        }
    }
    for (key, value) in manifest.get("workspace").into_iter().flatten() {
        if key == "default-members" && value.contains(HARNESS) {
            out.push("default-members lists the harness".to_owned());
        }
    }
    out
}

#[test]
fn test_workspace_test_features_stay_out_of_production_builds() {
    let crates = workspace_crates();
    for (owner, feature) in TEST_FEATURES {
        let (_, manifest) = crates
            .iter()
            .find(|(n, _)| n == owner)
            .unwrap_or_else(|| panic!("no crate named {owner}"));
        assert!(
            manifest["features"].iter().any(|(k, _)| k == feature),
            "{owner} has no feature {feature}"
        );
    }
    let mut problems = root_problems(&sections(&read("Cargo.toml")));
    for (name, manifest) in &crates {
        problems.extend(feature_problems(name, manifest));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn test_workspace_manifest_checks_catch_problems() {
    let sample = sections(
        "[package]\nname = 'x'\n[features]\ndefault = ['test-vectors']\ntest-new = []\n\
         [dependencies]\nsvc = { package = 'pubky-dispatch', features = [\"test-util\"] }\n\
         [target.'cfg(unix)'.dependencies.h]\npackage = \"pubky-dispatch-harness\"\n",
    );
    assert_eq!(unquote(&sample["package"][0].1), "x");
    let deps = dependencies(&sample);
    assert_eq!(
        (deps[0].section.as_str(), deps[0].key.as_str()),
        ("dependencies", "svc")
    );
    assert_eq!(deps[0].name, SERVICE);
    assert_eq!(deps[1].section, "target.'cfg(unix)'.dependencies");
    assert_eq!(
        (deps[1].key.as_str(), deps[1].name.as_str()),
        ("h", HARNESS)
    );
    assert_eq!(direction_problems(CLIENT, &sample, &[]).len(), 2);
    // `default` enables a test-only feature, `test-new` is unlisted, `svc` enables one.
    assert_eq!(feature_problems("x", &sample).len(), 3);
    let root = sections(
        "[workspace]\ndefault-members = [\n  \"crates/pubky-dispatch-harness\",\n]\n\
         [workspace.dependencies]\nc = { path = \"c\", features = ['test-support'] }\n\
         [workspace.dependencies.pubky-dispatch-core]\npath = \"core\"\n\
         features = [\"test-vectors\"]\n",
    );
    // The harness in `default-members`, `c`, and the table-form core.
    assert_eq!(root_problems(&root).len(), 3);
}

#[test]
fn test_workspace_feature_forwarding_caught() {
    let sample = sections(
        "[package]\nname = 'x'\n[features]\n\
         default = [\"dep:pubky-dispatch-client\", \"pubky-dispatch-client?/test-support\"]\n\
         aliased = [\"c/test-vectors\"]\n\
         fine = [\"pubky-dispatch-client?/some-feature\", \"c/other\"]\n\
         [dependencies]\npubky-dispatch-client = { path = \"client\", optional = true }\n\
         c = { package = \"pubky-dispatch-core\", path = \"core\" }\n",
    );
    let problems = feature_problems("x", &sample);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems[0].contains("default") && problems[1].contains("aliased"));
}

#[test]
fn test_workspace_core_stays_pure_catches_renamed_and_table_deps() {
    let sample = sections(
        "[dependencies]\nruntime = { package = \"tokio\", version = \"1\" }\n\
         [dependencies.reqwest]\nversion = \"1\"\n\
         [dev-dependencies]\ntokio = \"1\"\n",
    );
    let problems = io_dependency_problems(&sample);
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems
            .iter()
            .all(|p| p.starts_with("the core [dependencies]"))
    );
    assert!(problems[0].ends_with("tokio") && problems[1].ends_with("reqwest"));
}

/// The source with comments and `#[cfg(test)]` items removed, and the files of
/// `#[cfg(test)] mod name;` added to `skip`.
fn non_test_source(file: &Path, src: &str, skip: &mut Vec<PathBuf>) -> String {
    let module_dir = match file.file_name().and_then(|n| n.to_str()) {
        Some("lib.rs" | "mod.rs") => file.parent().expect("a folder").to_path_buf(),
        _ => file.with_extension(""),
    };
    let mut out = String::new();
    let mut lines = src.lines().map(|l| l.split("//").next().unwrap_or(""));
    while let Some(line) = lines.next() {
        if line.trim() != "#[cfg(test)]" {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        // Skip the item the attribute gates: up to its closing brace, or its `;`.
        let mut depth = 0i32;
        let mut opened = false;
        for item in lines.by_ref() {
            if let Some(name) = item
                .trim()
                .strip_prefix("mod ")
                .and_then(|r| r.strip_suffix(';'))
            {
                skip.push(module_dir.join(format!("{name}.rs")));
                skip.push(module_dir.join(name));
                break;
            }
            depth += item.matches('{').count() as i32 - item.matches('}').count() as i32;
            opened |= item.contains('{');
            if (opened && depth <= 0) || (!opened && item.trim_end().ends_with(';')) {
                break;
            }
        }
    }
    out
}

/// Whether `code` holds `word` as a whole word: `Instant` but not `Instantiate`.
fn uses(code: &str, word: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(word).any(|(at, _)| {
        let before = code[..at].chars().next_back().is_some_and(ident);
        let after = code[at + word.len()..].chars().next().is_some_and(ident);
        !after && !(before && word.starts_with(ident))
    })
}

/// Where the core's production dependencies include a runtime, HTTP client or database, by
/// the crate each names (a `package` rename and table form count).
fn io_dependency_problems(manifest: &Manifest) -> Vec<String> {
    let io_crates = [
        "tokio",
        "async-std",
        "smol",
        "futures",
        "reqwest",
        "hyper",
        "ureq",
        "sqlx",
        "postgres",
        "tokio-postgres",
        "diesel",
        "rusqlite",
    ];
    dependencies(manifest)
        .into_iter()
        .filter(|d| is_normal_deps(&d.section) && io_crates.contains(&d.name.as_str()))
        .map(|d| format!("the core [{}] depends on {}", d.section, d.name))
        .collect()
}

#[test]
fn test_workspace_core_stays_pure() {
    // The core does no I/O and reads no clock (the crate's docs): no runtime, HTTP client or
    // database among its dependencies.
    let manifest = sections(&read("crates/pubky-dispatch-core/Cargo.toml"));
    let problems = io_dependency_problems(&manifest);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // `std::net` is left out: `net.rs` classifies addresses with its types, and opens none.
    let forbidden = [
        "async fn",
        "std::fs",
        "std::env",
        "std::process",
        "std::thread",
        ".await",
        // Sockets and clocks, by type: the address types of `std::net` stay allowed.
        "TcpListener",
        "TcpStream",
        "UdpSocket",
        "UnixStream",
        "UnixListener",
        "SystemTime",
        "Instant",
    ];
    let src_dir = root().join("crates/pubky-dispatch-core/src");
    let mut files: Vec<PathBuf> = tracked(&["crates/pubky-dispatch-core/src/*.rs"])
        .into_iter()
        .map(|rel| root().join(rel))
        .collect();
    files.sort();
    let mut skip = Vec::new();
    let sources: Vec<(&PathBuf, String)> = files
        .iter()
        .map(|file| {
            let src = std::fs::read_to_string(file).expect("read a source file");
            (file, non_test_source(file, &src, &mut skip))
        })
        .collect();
    let mut scanned = 0;
    for (file, code) in sources {
        if skip.iter().any(|s| file.starts_with(s)) {
            continue;
        }
        let rel = file.strip_prefix(&src_dir).unwrap_or(file).display();
        for pattern in forbidden {
            assert!(!uses(&code, pattern), "core src/{rel} uses {pattern}");
        }
        scanned += 1;
    }
    assert!(
        scanned > 10,
        "the scan found only {scanned} core source files"
    );
}

#[test]
fn test_workspace_non_test_source_drops_test_items() {
    let mut skip = Vec::new();
    let src = "fn a() {} // std::fs\n#[cfg(test)]\nmod body;\n#[cfg(test)]\nfn t() {\n    std::fs::read(\"x\");\n}\nfn b() { std::env::var(\"x\"); }\n";
    let code = non_test_source(Path::new("src/message.rs"), src, &mut skip);
    assert!(code.contains("fn a()") && code.contains("std::env"));
    assert!(!code.contains("std::fs") && !code.contains("fn t()"));
    assert!(uses("let t = Instant::now();", "Instant") && uses("x.await;", ".await"));
    assert!(!uses("Instantiate(); x.awaiting", "Instant") && !uses("x.awaiting", ".await"));
    assert_eq!(
        skip,
        [
            Path::new("src/message/body.rs"),
            Path::new("src/message/body")
        ]
    );
}

/// The relative link targets of a markdown text outside code fences and code spans, with
/// their line numbers.
fn relative_links(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut fenced = false;
    for (n, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        // Drop code spans: the text between pairs of backticks.
        let prose: String = line.split('`').step_by(2).collect::<Vec<_>>().join(" ");
        for (at, _) in prose.match_indices("](") {
            let rest = &prose[at + 2..];
            // An angle-bracket destination is a path that may hold spaces.
            let target = match rest.strip_prefix('<') {
                Some(inner) => inner.split('>').next().unwrap_or(""),
                None => &rest[..rest.find([')', ' ']).unwrap_or(rest.len())],
            };
            let target = target.split('#').next().unwrap_or("");
            let external = ["http://", "https://", "mailto:"]
                .iter()
                .any(|s| target.starts_with(s));
            let template = target.contains(['{', '}', '<', '>', '$', '*']);
            if !external && !template && !target.is_empty() {
                out.push((n + 1, target.to_owned()));
            }
        }
    }
    out
}

#[test]
fn test_workspace_markdown_links_resolve() {
    let mut broken = Vec::new();
    for rel in tracked(&["*.md"]) {
        let dir = root().join(&rel).parent().expect("a folder").to_path_buf();
        for (line, target) in relative_links(&read(&rel)) {
            if !dir.join(&target).exists() {
                broken.push(format!("{rel}:{line}: {target}"));
            }
        }
    }
    assert!(
        broken.is_empty(),
        "broken relative links:\n{}",
        broken.join("\n")
    );
}

#[test]
fn test_workspace_markdown_links_found_and_ignored() {
    let text = "See [a](docs/a.md#part), [b](<x y.md>), [c](https://x.y) and [d](#top).\n\
                `[e](code.md)`\n```\n[f](fenced.md)\n```\n[g](../g.md \"title\") [h](${x})\n\
                [x](<https://github.com/pubky/pubky-dispatch>)\n";
    let links = relative_links(text);
    let expected = [(1, "docs/a.md"), (1, "x y.md"), (6, "../g.md")];
    assert_eq!(links, expected.map(|(n, t)| (n, t.to_owned())));
}

#[test]
fn test_workspace_files_are_ascii() {
    // Files are ASCII (CLAUDE.md).
    let files = tracked(&[
        "*.rs",
        "*.toml",
        "*.yml",
        "*.yaml",
        "*.sh",
        "CLAUDE.md",
        "README.md",
    ]);
    assert!(
        files.iter().any(|f| f == "CLAUDE.md"),
        "CLAUDE.md is not listed"
    );
    let mut found = Vec::new();
    for rel in &files {
        let bytes = std::fs::read(root().join(rel)).expect("read a tracked file");
        if let Some(n) = bytes.split(|b| *b == b'\n').position(|l| !l.is_ascii()) {
            found.push(format!("{rel}:{}", n + 1));
        }
    }
    assert!(
        found.is_empty(),
        "files that are not ASCII:\n{}",
        found.join("\n")
    );
}
