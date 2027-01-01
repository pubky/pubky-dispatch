//! Checks on the workspace's shape, read from its tracked files: the direction of the
//! dependencies between its crates, test-only features kept out of production builds, the
//! core crate kept pure, no clock in the client or the signer that panics on wasm32, relative
//! links in the docs that resolve, and ASCII files.

// The helpers read the repository's own files, where a failure is a test failure: the
// workspace's no-panic lints don't apply to them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use toml::{Table, Value};

const CORE: &str = "pubky-dispatch-core";
const CLIENT: &str = "pubky-dispatch-client";
const SIGNER: &str = "pubky-dispatch-signer";
const SERVICE: &str = "pubky-dispatch";
const HARNESS: &str = "pubky-dispatch-harness";
const BROWSER_TESTS: &str = "pubky-dispatch-browser-tests";

/// The crates that are for tests only. Nothing depends on one, and no plain build takes one in.
const TEST_CRATES: [&str; 2] = [HARNESS, BROWSER_TESTS];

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

fn manifest(source: &str) -> Table {
    source.parse().expect("valid Cargo manifest")
}

fn entries<'a>(table: &'a Table, key: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    table
        .get(key)
        .map(|v| v.as_table().expect("a table"))
        .into_iter()
        .flatten()
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|item| item.as_str().expect("a string"))
}

/// A member dependency, with its local key and the package name it resolves to.
struct Dep<'a> {
    section: String,
    production: bool,
    key: &'a str,
    name: &'a str,
    value: &'a Value,
}

/// Cargo accepts the same dependency tables at the top level and under each target.
/// A dependency inherited from the workspace may be renamed at the root.
fn dependencies<'a>(member: &'a Table, root: &'a Table) -> Vec<Dep<'a>> {
    let mut deps = Vec::new();
    let targets = entries(member, "target").map(|(name, value)| {
        (
            format!("target.'{name}'."),
            value.as_table().expect("target settings"),
        )
    });
    for (prefix, table) in std::iter::once((String::new(), member)).chain(targets) {
        for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
            for (key, value) in entries(table, kind) {
                let source = if value.get("workspace").and_then(Value::as_bool) == Some(true) {
                    &root["workspace"]["dependencies"][key.as_str()]
                } else {
                    value
                };
                deps.push(Dep {
                    section: format!("{prefix}{kind}"),
                    production: kind != "dev-dependencies",
                    key,
                    name: source.get("package").and_then(Value::as_str).unwrap_or(key),
                    value,
                });
            }
        }
    }
    deps
}

/// Check direct and forwarded features, including weak and renamed dependencies.
fn is_test_feature(item: &str, deps: &[Dep<'_>]) -> bool {
    let Some((key, feature)) = item.split_once('/') else {
        return TEST_FEATURES.iter().any(|(_, name)| *name == item);
    };
    let key = key.strip_suffix('?').unwrap_or(key);
    TEST_FEATURES.contains(&(key, feature))
        || deps
            .iter()
            .any(|dep| dep.key == key && TEST_FEATURES.contains(&(dep.name, feature)))
}

fn enables_test_feature(dependency: &Value) -> bool {
    dependency
        .get("features")
        .is_some_and(|features| strings(features).any(|item| is_test_feature(item, &[])))
}

fn workspace_crates() -> Vec<(String, Table)> {
    let mut crates: Vec<_> = tracked(&["crates/*/Cargo.toml"])
        .into_iter()
        .map(|rel| {
            let member = manifest(&read(&rel));
            let name = member["package"]["name"].as_str().expect("a package name");
            (name.to_owned(), member)
        })
        .collect();
    crates.sort_by(|a, b| a.0.cmp(&b.0));
    crates
}

#[test]
fn test_workspace_dependency_direction() {
    let crates = workspace_crates();
    let names: Vec<&str> = crates.iter().map(|(n, _)| n.as_str()).collect();
    for expected in [CORE, CLIENT, SIGNER, SERVICE, HARNESS, BROWSER_TESTS] {
        assert!(names.contains(&expected), "no crate named {expected}");
    }
    let root_manifest = manifest(&read("Cargo.toml"));
    let problems: Vec<String> = crates
        .iter()
        .flat_map(|(name, manifest)| {
            direction_problems(name, &dependencies(manifest, &root_manifest), &names)
        })
        .collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Where a crate's dependencies break the workspace's direction.
fn direction_problems(name: &str, deps: &[Dep<'_>], names: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for dependency in deps {
        let dep = dependency.name;
        let section = &dependency.section;
        // Nothing depends on a crate for tests only, in any section.
        if TEST_CRATES.contains(&dep) {
            out.push(format!(
                "{name} [{section}] names {dep}, which is for tests only"
            ));
        }
        // The core builds on no other crate of the workspace.
        if name == CORE && dep != CORE && names.contains(&dep) {
            out.push(format!("{CORE} [{section}] depends on {dep}"));
        }
        // The client and the signer never pull in the service.
        if (name == CLIENT || name == SIGNER) && dependency.production && dep == SERVICE {
            out.push(format!("{name} [{section}] depends on the service"));
        }
    }
    out
}

/// Where a crate's manifest lets a test-only feature into a production build.
fn feature_problems(name: &str, manifest: &Table, root: &Table) -> Vec<String> {
    let mut out = Vec::new();
    let is_listed = |feature: &str| TEST_FEATURES.contains(&(name, feature));
    let deps = dependencies(manifest, root);
    for (key, value) in entries(manifest, "features") {
        // Every test-only feature is listed, so none is enabled unseen.
        if key.starts_with("test-") && !is_listed(key) {
            out.push(format!("{name} feature {key} is not in TEST_FEATURES"));
        }
        // A feature that isn't test-only, `default` included, enables none, by name or by
        // forwarding to a dependency (weak or renamed).
        if !is_listed(key) && strings(value).any(|item| is_test_feature(item, &deps)) {
            out.push(format!("{name} feature {key} enables a test-only feature"));
        }
    }
    // The harness is for tests only, and turns the test-only features on.
    if name != HARNESS {
        for dep in &deps {
            if dep.production && enables_test_feature(dep.value) {
                out.push(format!(
                    "{name} [{}] {} enables a test-only feature",
                    dep.section, dep.name
                ));
            }
        }
    }
    out
}

/// Where the root manifest lets a test-only feature or crate into a plain build.
fn root_problems(root: &Table) -> Vec<String> {
    let mut out = Vec::new();
    let workspace = root["workspace"].as_table().expect("workspace settings");
    for (key, dep) in entries(workspace, "dependencies") {
        if enables_test_feature(dep) {
            out.push(format!(
                "[workspace.dependencies] {key} enables a test-only feature"
            ));
        }
    }
    if let Some(members) = workspace.get("default-members") {
        for name in TEST_CRATES {
            if strings(members).any(|path| path.contains(name)) {
                out.push(format!("default-members lists {name}"));
            }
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
            manifest["features"].get(feature).is_some(),
            "{owner} has no feature {feature}"
        );
    }
    let root_manifest = manifest(&read("Cargo.toml"));
    let mut problems = root_problems(&root_manifest);
    for (name, manifest) in &crates {
        problems.extend(feature_problems(name, manifest, &root_manifest));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn test_workspace_manifest_checks_catch_problems() {
    let sample = manifest(
        "[package]\nname = 'x'\n[features]\ndefault = ['test-vectors']\ntest-new = []\n\
         [dependencies]\nsvc = { package = 'pubky-dispatch', features = [\"test-util\"] }\n\
         [target.'cfg(unix)'.dependencies.h]\npackage = \"pubky-dispatch-harness\"\n\
         [dev-dependencies]\npubky-dispatch-browser-tests = { path = 'b' }\n",
    );
    assert_eq!(sample["package"]["name"].as_str().unwrap(), "x");
    let empty = Table::new();
    let deps = dependencies(&sample, &empty);
    assert_eq!(
        (deps[0].section.as_str(), deps[0].key),
        ("dependencies", "svc")
    );
    assert_eq!(deps[0].name, SERVICE);
    assert_eq!(
        (deps[1].section.as_str(), deps[1].name),
        ("dev-dependencies", BROWSER_TESTS)
    );
    assert_eq!(deps[2].section, "target.'cfg(unix)'.dependencies");
    assert_eq!((deps[2].key, deps[2].name), ("h", HARNESS));
    // The service, and both crates for tests only.
    assert_eq!(direction_problems(CLIENT, &deps, &[]).len(), 3);
    // `default` enables a test-only feature, `test-new` is unlisted, `svc` enables one.
    assert_eq!(feature_problems("x", &sample, &empty).len(), 3);
    let root = manifest(
        "[workspace]\ndefault-members = [\n  \"crates/pubky-dispatch-harness\",\n\
         \"crates/pubky-dispatch-browser-tests\",\n]\n\
         [workspace.dependencies]\nc = { path = \"c\", features = ['test-support'] }\n\
         [workspace.dependencies.pubky-dispatch-core]\npath = \"core\"\n\
         features = [\"test-vectors\"]\n",
    );
    // Both crates for tests only in `default-members`, `c`, and the table-form core.
    assert_eq!(root_problems(&root).len(), 4);
}

#[test]
fn test_workspace_inherited_packages_and_quoted_values() {
    let root = manifest(
        r#"[workspace.dependencies]
        c = { package = "pubky-dispatch-core", path = "core" }
        runtime = { package = "tokio", version = "1" }"#,
    );
    let member = manifest(
        r#"[dependencies]
        c = { workspace = true, optional = true }
        [features]
        default = ["c?/test-vectors"]
        [target.'cfg(unix)'.build-dependencies]
        runtime.workspace = true
        svc = { path = "dir/#service", package = "pubky-dispatch", features = ["test-util"] }
        [target.'cfg(unix)'.dev-dependencies]
        pubky-dispatch-client = { path = "client", features = ["test-support"] }"#,
    );
    let deps = dependencies(&member, &root);
    assert_eq!(
        direction_problems(CLIENT, &deps, &[]),
        ["pubky-dispatch-client [target.'cfg(unix)'.build-dependencies] depends on the service"]
    );
    assert_eq!(
        io_dependency_problems(&deps),
        ["the core [target.'cfg(unix)'.build-dependencies] depends on tokio"]
    );
    assert_eq!(
        feature_problems("x", &member, &root),
        [
            "x feature default enables a test-only feature",
            "x [target.'cfg(unix)'.build-dependencies] pubky-dispatch enables a test-only feature",
        ]
    );
}

#[test]
fn test_workspace_feature_forwarding_caught() {
    let sample = manifest(
        "[package]\nname = 'x'\n[features]\n\
         default = [\"dep:pubky-dispatch-client\", \"pubky-dispatch-client?/test-support\"]\n\
         aliased = [\"c/test-vectors\"]\n\
         fine = [\"pubky-dispatch-client?/some-feature\", \"c/other\"]\n\
         [dependencies]\npubky-dispatch-client = { path = \"client\", optional = true }\n\
         c = { package = \"pubky-dispatch-core\", path = \"core\" }\n",
    );
    let problems = feature_problems("x", &sample, &Table::new());
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems.iter().any(|p| p.contains("default")));
    assert!(problems.iter().any(|p| p.contains("aliased")));
}

#[test]
fn test_workspace_core_stays_pure_catches_renamed_and_table_deps() {
    let sample = manifest(
        "[dependencies]\nruntime = { package = \"tokio\", version = \"1\" }\n\
         [dependencies.reqwest]\nversion = \"1\"\n\
         [dev-dependencies]\ntokio = \"1\"\n",
    );
    let problems = io_dependency_problems(&dependencies(&sample, &Table::new()));
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(
        problems
            .iter()
            .all(|p| p.starts_with("the core [dependencies]"))
    );
    assert!(problems.iter().any(|p| p.ends_with("tokio")));
    assert!(problems.iter().any(|p| p.ends_with("reqwest")));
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

/// The source files of the crate `name` without their tests: each one's path under `src/`, and
/// its code ([`non_test_source`]).
fn production_sources(name: &str) -> Vec<(String, String)> {
    let src_dir = format!("crates/{name}/src/");
    let mut skip = Vec::new();
    let mut sources: Vec<(String, String)> = tracked(&[&format!("{src_dir}*.rs")])
        .into_iter()
        .map(|path| {
            let rel = path[src_dir.len()..].to_owned();
            let code = non_test_source(Path::new(&rel), &read(&path), &mut skip);
            (rel, code)
        })
        .collect();
    sources.retain(|(rel, _)| !skip.iter().any(|s| Path::new(rel).starts_with(s)));
    assert!(
        sources.len() > 10,
        "the scan found only {} source files of {name}",
        sources.len()
    );
    sources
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
fn io_dependency_problems(deps: &[Dep<'_>]) -> Vec<String> {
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
    deps.iter()
        .filter(|d| d.production && io_crates.contains(&d.name))
        .map(|d| format!("the core [{}] depends on {}", d.section, d.name))
        .collect()
}

#[test]
fn test_workspace_core_stays_pure() {
    // The core does no I/O and reads no clock (the crate's docs): no runtime, HTTP client or
    // database among its dependencies.
    let root_manifest = manifest(&read("Cargo.toml"));
    let core = manifest(&read("crates/pubky-dispatch-core/Cargo.toml"));
    let problems = io_dependency_problems(&dependencies(&core, &root_manifest));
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
    for (rel, code) in production_sources(CORE) {
        for pattern in forbidden {
            assert!(!uses(&code, pattern), "core src/{rel} uses {pattern}");
        }
    }
}

/// The client's source files that are native only: the HTTPS transport (`http`), and the
/// approval inbox's own HTTP and the signer's delivery (`approval-inbox`). The rest of the
/// approval inbox builds for wasm32.
const CLIENT_NATIVE: [&str; 3] = ["transport/http", "approval/http", "approval/send"];

/// The clock types `code` takes from elsewhere than `web_time`. Only the full path counts,
/// `web_time::Instant`, so that an import of the type from `std::time` can't pass for it.
fn std_clocks(code: &str) -> Vec<&'static str> {
    ["Instant", "SystemTime"]
        .into_iter()
        .filter(|clock| uses(&code.replace(&format!("web_time::{clock}"), ""), clock))
        .collect()
}

#[test]
fn test_workspace_no_std_clock_on_wasm() {
    // `now` of both clocks of `std::time` panics on wasm32, which ends the whole instance.
    for name in [CLIENT, SIGNER] {
        for (rel, code) in production_sources(name) {
            if name == CLIENT && CLIENT_NATIVE.iter().any(|native| rel.starts_with(native)) {
                continue;
            }
            let found = std_clocks(&code);
            assert!(
                found.is_empty(),
                "{name} src/{rel} uses {found:?}: name them as `web_time::..`"
            );
        }
    }
}

#[test]
fn test_workspace_std_clocks_caught() {
    assert!(std_clocks("let t = web_time::Instant::now(); web_time::SystemTime::now()").is_empty());
    assert!(std_clocks("use std::time::Duration; SystemClock.now_ms()").is_empty());
    assert_eq!(std_clocks("std::time::Instant::now()"), ["Instant"]);
    assert_eq!(
        std_clocks("use std::time::{Duration, Instant, SystemTime};"),
        ["Instant", "SystemTime"]
    );
    // One of each: the one of `web_time` doesn't hide the other.
    assert_eq!(
        std_clocks("web_time::SystemTime::now(); std::time::SystemTime::now()"),
        ["SystemTime"]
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
    let files = tracked(&[
        "*.rs",
        "*.toml",
        "*.yml",
        "*.yaml",
        "*.sh",
        "AGENTS.md",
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
