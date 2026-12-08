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
                .map(|(_, v)| v.trim().trim_matches('"').to_owned())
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
    for (name, manifest) in &crates {
        for (section, entries) in manifest {
            if !section.contains("dependencies") {
                continue;
            }
            for (key, _) in entries {
                let dep = dep_name(key);
                // Nothing depends on the harness, in any section.
                assert_ne!(dep, HARNESS, "{name} [{section}] names the harness");
                // The core builds on no other crate of the workspace.
                if name == CORE && dep != CORE {
                    assert!(!names.contains(&dep), "{CORE} [{section}] depends on {dep}");
                }
                // The client and the signer never pull in the service.
                if (name == CLIENT || name == SIGNER) && is_normal_deps(section) {
                    assert_ne!(dep, SERVICE, "{name} [{section}] depends on the service");
                }
            }
        }
    }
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
    let is_test_feature = |value: &str| {
        TEST_FEATURES.iter().any(|(owner, feature)| {
            value.contains(&format!("\"{feature}\""))
                || value.contains(&format!("{owner}/{feature}"))
        })
    };
    for (name, manifest) in &crates {
        // The harness is for tests only, and turns the test-only features on.
        if name == HARNESS {
            continue;
        }
        for (section, entries) in manifest {
            for (key, value) in entries {
                if is_normal_deps(section) {
                    assert!(
                        !is_test_feature(value),
                        "{name} [{section}] {key} enables a test-only feature"
                    );
                }
                // A feature that isn't test-only, `default` included, enables none.
                if section == "features" && !TEST_FEATURES.iter().any(|(_, f)| f == key) {
                    assert!(
                        !is_test_feature(value),
                        "{name} feature {key} enables a test-only feature"
                    );
                }
            }
        }
    }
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

#[test]
fn test_workspace_core_stays_pure() {
    // The core does no I/O and reads no clock (the crate's docs): no runtime, HTTP client or
    // database among its dependencies.
    let manifest = sections(&read("crates/pubky-dispatch-core/Cargo.toml"));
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
    for (section, entries) in &manifest {
        if is_normal_deps(section) {
            for (key, _) in entries {
                let dep = dep_name(key);
                assert!(
                    !io_crates.contains(&dep),
                    "the core [{section}] depends on {dep}"
                );
            }
        }
    }
    // `std::net` is left out: `net.rs` classifies addresses with its types, and opens none.
    let forbidden = [
        "async fn",
        "std::fs",
        "std::env",
        "std::process",
        "std::thread",
        "SystemTime::now",
        "Instant::now",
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
            assert!(!code.contains(pattern), "core src/{rel} uses {pattern}");
        }
        let awaits = code.match_indices(".await").any(|(at, m)| {
            !code[at + m.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        });
        assert!(!awaits, "core src/{rel} uses .await");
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
            let end = rest.find([')', ' ']).unwrap_or(rest.len());
            let target = rest[..end].split('#').next().unwrap_or("");
            let external = ["http://", "https://", "mailto:"]
                .iter()
                .any(|s| rest.starts_with(s));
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
    let text = "See [a](docs/a.md#part), [b](<x>), [c](https://x.y) and [d](#top).\n\
                `[e](code.md)`\n```\n[f](fenced.md)\n```\n[g](../g.md \"title\")\n";
    let links = relative_links(text);
    assert_eq!(
        links,
        [(1, "docs/a.md".to_owned()), (6, "../g.md".to_owned())]
    );
}

#[test]
fn test_workspace_files_are_ascii() {
    // Files are ASCII (CLAUDE.md). This one writes a multi-byte character literally in a test.
    let allowed = ["crates/pubky-dispatch-client/src/app/tests/shared_flows.rs"];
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
    for rel in files.iter().filter(|f| !allowed.contains(&f.as_str())) {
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
