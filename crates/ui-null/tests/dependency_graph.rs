//! V8: a `ui-*` crate depends on nothing in the workspace but `aegis-ui-api`.
//!
//! Where this lives: an integration test of `ui-null`, the one `ui-*` crate that always exists
//! and has no framework, so `cargo test --workspace` runs it with no extra crate and no
//! feature. It does not look only at `ui-null`: it reads the root manifest, finds every
//! workspace member and checks every `ui-*` one, so `crates/ui-slint` is covered the day it is
//! added to `members`, with no edit here.
//!
//! How: no new dependency, so manifests are read by a small line-based TOML reader (below,
//! unit-tested) instead of `cargo metadata`. The checking function works on manifest text, so
//! the tests at the bottom feed it wrong manifests and show it fails.
//!
//! Rules (all dependency kinds: normal, dev, build, `[target.*]`, `[workspace.dependencies]`
//! inheritance, renames with `package =`, `path =` pointing at a member):
//! - a `ui-*` crate other than `aegis-ui-api` has no workspace dependency but `aegis-ui-api`;
//! - `aegis-ui-api` has no workspace dependency at all;
//! - no workspace crate other than `aegis-ui-api` is reachable from a `ui-*` crate through the
//!   workspace dependency graph (the transitive version of the two rules above);
//! - a `ui-*` crate has no `path` dependency outside the workspace;
//! - a `ui-*` directory under `crates/` is a workspace member (or it would escape the checks);
//! - `aegis-ui-null` has no external dependency and `aegis-ui-api` only the allowed ones.
//!
//! Not caught: what a framework crate (Slint, say) itself depends on, since external crates are
//! not read; a `ui-*` crate that names a workspace crate in code without a dependency (it would
//! not compile); a dependency pulled in by `[patch]`/`[replace]` or by a feature of another
//! crate; a multi-line string in a manifest (the reader does not track triple quotes) and a
//! `ui-*` crate whose directory and package are both not named `ui-*`/`aegis-ui-*`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

const UI_API: &str = "aegis-ui-api";
const UI_NULL: &str = "aegis-ui-null";
/// External crates `aegis-ui-api` may depend on (wiping secrets).
const UI_API_EXTERNAL: &[&str] = &["zeroize"];

// ---- the manifest reader ---------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Normal,
    Dev,
    Build,
}

impl Kind {
    fn from_section(name: &str) -> Option<Self> {
        match name {
            "dependencies" => Some(Self::Normal),
            "dev-dependencies" => Some(Self::Dev),
            "build-dependencies" => Some(Self::Build),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Dep {
    /// The key in the table (the local name; the real package when `package` is absent).
    key: String,
    kind: Kind,
    /// `cfg(...)` or target triple of a `[target.X.dependencies]` table.
    target: Option<String>,
    package: Option<String>,
    path: Option<String>,
    /// `workspace = true`: details come from `[workspace.dependencies]`.
    inherited: bool,
}

impl Dep {
    fn new(key: &str, kind: Kind, target: Option<String>) -> Self {
        Self {
            key: key.to_owned(),
            kind,
            target,
            package: None,
            path: None,
            inherited: false,
        }
    }

    fn package_name(&self) -> &str {
        self.package.as_deref().unwrap_or(&self.key)
    }

    fn describe(&self) -> String {
        let kind = match self.kind {
            Kind::Normal => "dependencies",
            Kind::Dev => "dev-dependencies",
            Kind::Build => "build-dependencies",
        };
        match &self.target {
            Some(target) => format!("{} in [target.{target}.{kind}]", self.key),
            None => format!("{} in [{kind}]", self.key),
        }
    }

    fn set_field(&mut self, field: &str, value: &str) {
        match field {
            "package" => self.package = Some(unquote(value)),
            "path" => self.path = Some(unquote(value)),
            "workspace" => self.inherited = value.trim() == "true",
            _ => {}
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Manifest {
    package_name: Option<String>,
    deps: Vec<Dep>,
    /// `[workspace.dependencies]` of the root manifest.
    workspace_deps: Vec<Dep>,
    /// `[workspace] members`.
    members: Vec<String>,
}

enum Section {
    Other,
    Package,
    Workspace,
    Deps {
        workspace: bool,
        kind: Kind,
        target: Option<String>,
    },
    /// `[dependencies.foo]`: the keys that follow are fields of dependency `index`.
    DepTable {
        workspace: bool,
        index: usize,
    },
}

/// `#` comment removed, ignoring a `#` inside quotes.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '#' => return &line[..i],
                _ => {}
            },
        }
    }
    line
}

/// Net `[`/`{` nesting of `text`, ignoring quoted text.
fn depth(text: &str) -> i32 {
    let mut quote: Option<char> = None;
    let mut depth = 0;
    for c in text.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                _ => {}
            },
        }
    }
    depth
}

/// Lines with comments removed, a value that spans lines (an array of members, say) joined.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() && pending.is_empty() {
            continue;
        }
        pending.push_str(line);
        pending.push(' ');
        if depth(&pending) <= 0 {
            out.push(pending.trim().to_owned());
            pending.clear();
        }
    }
    if !pending.trim().is_empty() {
        out.push(pending.trim().to_owned());
    }
    out
}

/// Splits `text` at `separator` where it is outside quotes and brackets.
fn split_top(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut quote: Option<char> = None;
    let mut nesting = 0;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' | '{' => nesting += 1,
                ']' | '}' => nesting -= 1,
                c if c == separator && nesting == 0 => {
                    parts.push(&text[start..i]);
                    start = i + c.len_utf8();
                }
                _ => {}
            },
        }
    }
    parts.push(&text[start..]);
    parts
}

fn unquote(text: &str) -> String {
    let text = text.trim();
    for q in ['"', '\''] {
        if let Some(inner) = text.strip_prefix(q).and_then(|t| t.strip_suffix(q)) {
            return inner.to_owned();
        }
    }
    text.to_owned()
}

/// The quoted strings of an array value (`["a", 'b']`).
fn string_array(value: &str) -> Vec<String> {
    let inner = value.trim().trim_start_matches('[').trim_end_matches(']');
    split_top(inner, ',')
        .into_iter()
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(unquote)
        .collect()
}

fn classify_header(inner: &str) -> Section {
    let parts: Vec<String> = split_top(inner, '.').into_iter().map(unquote).collect();
    let mut rest: &[String] = &parts;
    let mut workspace = false;
    let mut target = None;
    match rest {
        [first] if first == "package" => return Section::Package,
        [first] if first == "workspace" => return Section::Workspace,
        [first, tail @ ..] if first == "workspace" => {
            workspace = true;
            rest = tail;
        }
        [first, cfg, tail @ ..] if first == "target" => {
            target = Some(cfg.clone());
            rest = tail;
        }
        _ => {}
    }
    match rest {
        [kind] => match Kind::from_section(kind) {
            Some(kind) => Section::Deps {
                workspace,
                kind,
                target,
            },
            None => Section::Other,
        },
        // `[dependencies.foo]` is resolved by the caller, which owns the dependency list.
        _ => Section::Other,
    }
}

/// Parses the parts of a manifest that matter here. Deliberately small; see the module docs
/// for what it does not read.
fn parse_manifest(text: &str) -> Manifest {
    let mut manifest = Manifest::default();
    let mut section = Section::Other;
    for line in logical_lines(text) {
        if let Some(header) = line.strip_prefix('[') {
            if header.starts_with('[') {
                section = Section::Other; // `[[array.of.tables]]`
                continue;
            }
            let inner = header.trim_end().trim_end_matches(']');
            section = classify_header(inner);
            if matches!(section, Section::Other) {
                section = dep_table_section(inner, &mut manifest);
            }
            continue;
        }
        let parts = split_top(&line, '=');
        let (key, value) = match parts.split_first() {
            Some((key, rest)) if !rest.is_empty() => (key.trim(), rest.join("=")),
            _ => continue,
        };
        let value = value.trim();
        match &section {
            Section::Other => {}
            Section::Package => {
                if key == "name" {
                    manifest.package_name = Some(unquote(value));
                }
            }
            Section::Workspace => {
                if key == "members" {
                    manifest.members = string_array(value);
                }
            }
            Section::DepTable { workspace, index } => {
                let list = if *workspace {
                    &mut manifest.workspace_deps
                } else {
                    &mut manifest.deps
                };
                list[*index].set_field(key, value);
            }
            Section::Deps {
                workspace,
                kind,
                target,
            } => {
                let list = if *workspace {
                    &mut manifest.workspace_deps
                } else {
                    &mut manifest.deps
                };
                let key_parts: Vec<String> = split_top(key, '.').into_iter().map(unquote).collect();
                let name = &key_parts[0];
                let index = find_or_add(list, name, *kind, target);
                match key_parts.len() {
                    // `foo = "1"` or `foo = { path = "..", package = ".." }`.
                    1 => {
                        if let Some(table) = value.strip_prefix('{') {
                            let table = table.trim_end().trim_end_matches('}');
                            for field in split_top(table, ',') {
                                if let [field, val, ..] = split_top(field, '=')[..] {
                                    list[index].set_field(field.trim(), val);
                                }
                            }
                        }
                    }
                    // `foo.path = ".."`.
                    _ => list[index].set_field(&key_parts[1], value),
                }
            }
        }
    }
    manifest
}

/// `[dependencies.foo]` and `[target.X.dependencies.foo]`: registers the dependency and returns
/// the section whose keys are its fields.
fn dep_table_section(inner: &str, manifest: &mut Manifest) -> Section {
    let parts: Vec<String> = split_top(inner, '.').into_iter().map(unquote).collect();
    let mut rest: &[String] = &parts;
    let mut workspace = false;
    let mut target = None;
    match rest {
        [first, tail @ ..] if first == "workspace" => {
            workspace = true;
            rest = tail;
        }
        [first, cfg, tail @ ..] if first == "target" => {
            target = Some(cfg.clone());
            rest = tail;
        }
        _ => {}
    }
    let [kind, name] = rest else {
        return Section::Other;
    };
    let Some(kind) = Kind::from_section(kind) else {
        return Section::Other;
    };
    let list = if workspace {
        &mut manifest.workspace_deps
    } else {
        &mut manifest.deps
    };
    let index = find_or_add(list, name, kind, &target);
    Section::DepTable { workspace, index }
}

fn find_or_add(list: &mut Vec<Dep>, key: &str, kind: Kind, target: &Option<String>) -> usize {
    if let Some(i) = list
        .iter()
        .position(|d| d.key == key && d.kind == kind && d.target == *target)
    {
        return i;
    }
    list.push(Dep::new(key, kind, target.clone()));
    list.len() - 1
}

// ---- the checks ------------------------------------------------------------------------

/// A member manifest and where it is, relative to the workspace root, with `/` separators.
struct Source {
    dir: String,
    text: String,
}

/// Where a dependency points, once resolved against the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// A workspace member (package name).
    Workspace(String),
    /// A crate from a registry or git (package name).
    External(String),
    /// A `path` that is not a workspace member.
    OutsidePath(String),
}

struct Crate {
    name: String,
    dir: String,
    deps: Vec<(Dep, Target)>,
}

impl Crate {
    fn is_ui(&self) -> bool {
        self.name.starts_with("aegis-ui-")
            || self
                .dir
                .rsplit('/')
                .next()
                .is_some_and(|d| d.starts_with("ui-"))
    }
}

/// `base/relative` without `.` and `..`.
fn join_path(base: &str, relative: &str) -> String {
    let mut parts: Vec<&str> = base.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    for part in relative.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn load(root_text: &str, sources: &[Source]) -> Vec<Crate> {
    let root = parse_manifest(root_text);
    let parsed: Vec<(&Source, Manifest)> = sources
        .iter()
        .map(|s| (s, parse_manifest(&s.text)))
        .collect();
    let by_dir: BTreeMap<String, String> = parsed
        .iter()
        .filter_map(|(s, m)| Some((join_path("", &s.dir), m.package_name.clone()?)))
        .collect();
    let names: BTreeSet<&String> = by_dir.values().collect();

    let resolve = |base: &str, dep: &Dep| -> Target {
        // `foo = { workspace = true }` takes path and package from the root table.
        let (path_base, path, package) = if dep.inherited {
            match root.workspace_deps.iter().find(|w| w.key == dep.key) {
                Some(w) => ("", w.path.clone(), w.package.clone()),
                None => (base, None, None),
            }
        } else {
            (base, dep.path.clone(), None)
        };
        let package = dep
            .package
            .clone()
            .or(package)
            .unwrap_or_else(|| dep.key.clone());
        if let Some(path) = path {
            return match by_dir.get(&join_path(path_base, &path)) {
                Some(name) => Target::Workspace(name.clone()),
                None => Target::OutsidePath(path),
            };
        }
        if names.contains(&package) {
            Target::Workspace(package)
        } else {
            Target::External(package)
        }
    };

    parsed
        .iter()
        .filter_map(|(source, manifest)| {
            let dir = join_path("", &source.dir);
            let deps = manifest
                .deps
                .iter()
                .map(|dep| (dep.clone(), resolve(&dir, dep)))
                .collect();
            Some(Crate {
                name: manifest.package_name.clone()?,
                dir,
                deps,
            })
        })
        .collect()
}

/// Every V8 violation found in the workspace described by `root_text` and the member manifests.
fn check_workspace(root_text: &str, sources: &[Source]) -> Vec<String> {
    let crates = load(root_text, sources);
    let mut problems = Vec::new();

    for ui in crates.iter().filter(|c| c.is_ui()) {
        let is_api = ui.name == UI_API;
        for (dep, target) in &ui.deps {
            match target {
                Target::Workspace(name) if is_api => problems.push(format!(
                    "{} depends on workspace crate {name} ({}): the contract depends on no \
                     workspace crate",
                    ui.name,
                    dep.describe()
                )),
                Target::Workspace(name) if name != UI_API => problems.push(format!(
                    "{} depends on workspace crate {name} ({}): a ui-* crate may depend only \
                     on {UI_API}",
                    ui.name,
                    dep.describe()
                )),
                Target::OutsidePath(path) => problems.push(format!(
                    "{} has a path dependency outside the workspace: {} = {path}",
                    ui.name,
                    dep.describe()
                )),
                _ => {}
            }
        }
        problems.extend(transitive(&crates, ui));
    }
    problems
}

/// Workspace crates reachable from `ui` (other than `aegis-ui-api` itself, or any at all for
/// `aegis-ui-api`), beyond what the direct rule already reported.
fn transitive(crates: &[Crate], ui: &Crate) -> Vec<String> {
    let by_name: BTreeMap<&str, &Crate> = crates.iter().map(|c| (c.name.as_str(), c)).collect();
    let direct: BTreeSet<&str> = workspace_deps(ui).collect();
    let mut seen: BTreeSet<&str> = BTreeSet::from([ui.name.as_str()]);
    let mut queue: VecDeque<(&str, String)> = VecDeque::new();
    for dep in workspace_deps(ui) {
        if seen.insert(dep) {
            queue.push_back((dep, format!("{} -> {dep}", ui.name)));
        }
    }
    let mut problems = Vec::new();
    while let Some((name, route)) = queue.pop_front() {
        let allowed = ui.name != UI_API && name == UI_API;
        if !allowed && !direct.contains(name) {
            problems.push(format!(
                "{} reaches workspace crate {name} through the dependency graph: {route}",
                ui.name
            ));
        }
        if let Some(next) = by_name.get(name) {
            for dep in workspace_deps(next) {
                if seen.insert(dep) {
                    queue.push_back((dep, format!("{route} -> {dep}")));
                }
            }
        }
    }
    problems
}

fn workspace_deps(krate: &Crate) -> impl Iterator<Item = &str> {
    krate.deps.iter().filter_map(|(_, target)| match target {
        Target::Workspace(name) => Some(name.as_str()),
        _ => None,
    })
}

/// `aegis-ui-null` has no external dependency; `aegis-ui-api` only [`UI_API_EXTERNAL`].
fn check_external(root_text: &str, sources: &[Source]) -> Vec<String> {
    let mut problems = Vec::new();
    for krate in load(root_text, sources) {
        let allowed: &[&str] = match krate.name.as_str() {
            UI_NULL => &[],
            UI_API => UI_API_EXTERNAL,
            _ => continue,
        };
        for (dep, target) in &krate.deps {
            if let Target::External(name) = target
                && !allowed.contains(&name.as_str())
            {
                problems.push(format!(
                    "{} has external dependency {name} ({}); allowed: {allowed:?}",
                    krate.name,
                    dep.describe()
                ));
            }
        }
    }
    problems
}

// ---- reading the real workspace --------------------------------------------------------

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

/// Member directories named by `[workspace] members` (a trailing `/*` lists that directory).
fn member_dirs(root: &Path, root_text: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    for member in parse_manifest(root_text).members {
        match member.strip_suffix("/*") {
            Some(parent) => {
                let mut found: Vec<String> = fs::read_dir(root.join(parent))
                    .expect("member directory")
                    .filter_map(Result::ok)
                    .filter(|e| e.path().join("Cargo.toml").is_file())
                    .map(|e| format!("{parent}/{}", e.file_name().to_string_lossy()))
                    .collect();
                found.sort();
                dirs.extend(found);
            }
            None => dirs.push(member),
        }
    }
    dirs
}

fn read_workspace() -> (PathBuf, String, Vec<Source>) {
    let root = workspace_root();
    let root_text = fs::read_to_string(root.join("Cargo.toml")).expect("root Cargo.toml");
    let sources = member_dirs(&root, &root_text)
        .into_iter()
        .map(|dir| {
            let text = fs::read_to_string(root.join(&dir).join("Cargo.toml"))
                .unwrap_or_else(|e| panic!("{dir}/Cargo.toml: {e}"));
            Source { dir, text }
        })
        .collect();
    (root, root_text, sources)
}

#[test]
fn ui_crates_depend_only_on_the_contract() {
    let (_, root_text, sources) = read_workspace();
    let crates = load(&root_text, &sources);
    // Guard against a vacuous pass: the crates the rules are about must have been found.
    let ui: Vec<&str> = crates
        .iter()
        .filter(|c| c.is_ui())
        .map(|c| c.name.as_str())
        .collect();
    assert!(ui.contains(&UI_API), "ui-api not found among {ui:?}");
    assert!(ui.contains(&UI_NULL), "ui-null not found among {ui:?}");
    assert!(
        crates.iter().any(|c| c.name == "aegis-core"),
        "workspace crates not discovered"
    );
    let problems = check_workspace(&root_text, &sources);
    assert!(
        problems.is_empty(),
        "V8 violated:\n  {}",
        problems.join("\n  ")
    );
}

#[test]
fn ui_crates_have_no_unexpected_external_dependency() {
    let (_, root_text, sources) = read_workspace();
    let problems = check_external(&root_text, &sources);
    assert!(
        problems.is_empty(),
        "V8 violated:\n  {}",
        problems.join("\n  ")
    );
}

#[test]
fn every_ui_directory_is_a_workspace_member() {
    let (root, root_text, _) = read_workspace();
    let members = member_dirs(&root, &root_text);
    for entry in fs::read_dir(root.join("crates"))
        .expect("crates directory")
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("ui-") && entry.path().join("Cargo.toml").is_file() {
            assert!(
                members.contains(&format!("crates/{name}")),
                "crates/{name} is not in [workspace] members, so no check would see it"
            );
        }
    }
}

// ---- tests of the reader and of the checks ---------------------------------------------

#[cfg(test)]
mod reader {
    use super::*;

    fn dep<'a>(m: &'a Manifest, key: &str) -> &'a Dep {
        m.deps
            .iter()
            .find(|d| d.key == key)
            .unwrap_or_else(|| panic!("no dep {key}"))
    }

    #[test]
    fn reads_package_name_and_plain_dependencies() {
        let m = parse_manifest(
            r#"
[package]
name = "aegis-x" # trailing comment
version.workspace = true

[dependencies]
a = "1"
b = { version = "2", features = ["x", "y"] }
c = { path = "../c" }
# commented = "1"
"#,
        );
        assert_eq!(m.package_name.as_deref(), Some("aegis-x"));
        assert_eq!(m.deps.len(), 3);
        assert_eq!(dep(&m, "c").path.as_deref(), Some("../c"));
        assert_eq!(dep(&m, "a").kind, Kind::Normal);
        assert!(m.deps.iter().all(|d| d.target.is_none()));
    }

    #[test]
    fn reads_dev_build_and_target_tables() {
        let m = parse_manifest(
            r#"
[dev-dependencies]
d = "1"
[build-dependencies]
b = "1"
[target.'cfg(all(windows, target_arch = "x86_64"))'.dependencies]
w = { path = "../w" }
[target.x86_64-pc-windows-msvc.dev-dependencies]
t = "1"
"#,
        );
        assert_eq!(dep(&m, "d").kind, Kind::Dev);
        assert_eq!(dep(&m, "b").kind, Kind::Build);
        let w = dep(&m, "w");
        assert_eq!(w.kind, Kind::Normal);
        assert_eq!(
            w.target.as_deref(),
            Some(r#"cfg(all(windows, target_arch = "x86_64"))"#)
        );
        assert_eq!(w.path.as_deref(), Some("../w"));
        let t = dep(&m, "t");
        assert_eq!(t.kind, Kind::Dev);
        assert_eq!(t.target.as_deref(), Some("x86_64-pc-windows-msvc"));
    }

    #[test]
    fn reads_renames_and_dotted_forms() {
        let m = parse_manifest(
            r#"
[dependencies]
engine = { package = "aegis-core", path = "../core" }
dotted.path = "../platform"
dotted.package = "aegis-platform"
inherited = { workspace = true }

[dependencies.table]
path = "../ipc"
package = "aegis-ipc"

[target.'cfg(unix)'.dependencies.tt]
path = "../tt"
"#,
        );
        assert_eq!(dep(&m, "engine").package_name(), "aegis-core");
        assert_eq!(dep(&m, "dotted").package_name(), "aegis-platform");
        assert_eq!(dep(&m, "dotted").path.as_deref(), Some("../platform"));
        assert!(dep(&m, "inherited").inherited);
        let table = dep(&m, "table");
        assert_eq!(
            (table.package_name(), table.path.as_deref()),
            ("aegis-ipc", Some("../ipc"))
        );
        let tt = dep(&m, "tt");
        assert_eq!(tt.target.as_deref(), Some("cfg(unix)"));
        assert_eq!(tt.path.as_deref(), Some("../tt"));
    }

    #[test]
    fn reads_the_workspace_table() {
        let m = parse_manifest(
            r#"
[workspace]
resolver = "3"
exclude = ["spikes"]
members = [
    "crates/core", # the core
    "crates/ui-api",
    'vendor/keepass',
]

[workspace.dependencies]
aegis-core = { path = "crates/core" }
[workspace.dependencies.other]
path = "crates/other"
[workspace.package]
version = "0.1.0"
"#,
        );
        assert_eq!(
            m.members,
            ["crates/core", "crates/ui-api", "vendor/keepass"]
        );
        assert_eq!(m.workspace_deps.len(), 2);
        assert_eq!(m.workspace_deps[1].path.as_deref(), Some("crates/other"));
        assert!(m.deps.is_empty());
    }

    #[test]
    fn ignores_unrelated_sections_and_hash_in_strings() {
        let m = parse_manifest(
            r##"
[package]
name = "x"
description = "uses # inside"
[features]
default = ["a"]
[lints]
workspace = true
[[bin]]
name = "not-the-package"
path = "src/main.rs"
[dependencies]
a = { version = "1", registry = "r#1" }
"##,
        );
        assert_eq!(m.package_name.as_deref(), Some("x"));
        assert_eq!(m.deps.len(), 1);
    }

    #[test]
    fn paths_are_normalised() {
        assert_eq!(join_path("crates/ui-null", "../core"), "crates/core");
        assert_eq!(join_path("crates/ui-null", "./../../vendor/k"), "vendor/k");
        assert_eq!(join_path("", "crates/core"), "crates/core");
        assert_eq!(join_path("crates/a", "..\\b"), "crates/b");
    }
}

#[cfg(test)]
mod checks {
    use super::*;

    const ROOT: &str = r#"
[workspace]
members = ["crates/core", "crates/platform", "crates/app", "crates/ui-api", "crates/ui-null"]
[workspace.dependencies]
aegis-core = { path = "crates/core" }
aegis-platform = { path = "crates/platform" }
"#;

    fn src(dir: &str, text: &str) -> Source {
        Source {
            dir: dir.to_owned(),
            text: text.to_owned(),
        }
    }

    fn base_members() -> Vec<Source> {
        vec![
            src("crates/core", "[package]\nname = \"aegis-core\"\n"),
            src(
                "crates/platform",
                "[package]\nname = \"aegis-platform\"\n[dependencies]\naegis-core = { path = \"../core\" }\n",
            ),
            src(
                "crates/app",
                "[package]\nname = \"aegis-app\"\n[dependencies]\naegis-core = { path = \"../core\" }\naegis-ui-api = { path = \"../ui-api\" }\n",
            ),
            src(
                "crates/ui-api",
                "[package]\nname = \"aegis-ui-api\"\n[dependencies]\nzeroize = \"=1.9.1\"\n",
            ),
        ]
    }

    /// The workspace with a `ui-null` whose manifest is `ui_null`.
    fn with_ui_null(ui_null: &str) -> Vec<Source> {
        let mut members = base_members();
        members.push(src("crates/ui-null", ui_null));
        members
    }

    fn ui_null(deps: &str) -> String {
        format!("[package]\nname = \"aegis-ui-null\"\n{deps}")
    }

    fn problems(members: &[Source]) -> Vec<String> {
        check_workspace(ROOT, members)
    }

    fn assert_caught(deps: &str, expected: &str) {
        let found = problems(&with_ui_null(&ui_null(deps)));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "expected a violation mentioning {expected:?}, got {found:#?}"
        );
    }

    #[test]
    fn a_clean_workspace_passes() {
        let members = with_ui_null(&ui_null(
            "[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\n",
        ));
        assert_eq!(problems(&members), Vec::<String>::new());
        assert_eq!(check_external(ROOT, &members), Vec::<String>::new());
    }

    #[test]
    fn a_framework_crate_next_to_the_contract_passes() {
        let mut members = with_ui_null(&ui_null(
            "[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\n",
        ));
        members.push(src(
            "crates/ui-slint",
            "[package]\nname = \"aegis-ui-slint\"\n[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\nslint = \"1\"\n[build-dependencies]\nslint-build = \"1\"\n",
        ));
        assert_eq!(check_workspace(ROOT, &members), Vec::<String>::new());
    }

    #[test]
    fn direct_dependency_on_core_is_caught() {
        assert_caught(
            "[dependencies]\naegis-core = { path = \"../core\" }\n",
            "aegis-core",
        );
    }

    #[test]
    fn direct_dependency_on_platform_by_name_is_caught() {
        assert_caught(
            "[dependencies]\naegis-platform = \"0.1\"\n",
            "aegis-platform",
        );
    }

    #[test]
    fn renamed_dependency_is_caught() {
        assert_caught(
            "[dependencies]\nharmless = { package = \"aegis-core\", path = \"../core\" }\n",
            "aegis-core",
        );
        assert_caught(
            "[dependencies]\nharmless = { package = \"aegis-platform\", version = \"1\" }\n",
            "aegis-platform",
        );
    }

    #[test]
    fn renamed_path_dependency_without_package_is_caught_by_its_path() {
        assert_caught(
            "[dependencies]\nharmless = { path = \"../platform\" }\n",
            "aegis-platform",
        );
    }

    #[test]
    fn target_specific_dependency_is_caught() {
        assert_caught(
            "[target.'cfg(windows)'.dependencies]\naegis-platform = { path = \"../platform\" }\n",
            "aegis-platform",
        );
    }

    #[test]
    fn dev_and_build_dependencies_are_caught() {
        assert_caught(
            "[dev-dependencies]\naegis-core = { path = \"../core\" }\n",
            "dev-dependencies",
        );
        assert_caught(
            "[build-dependencies]\naegis-platform = { path = \"../platform\" }\n",
            "build-dependencies",
        );
    }

    #[test]
    fn dotted_forms_are_caught() {
        assert_caught(
            "[dependencies.aegis-core]\npath = \"../core\"\n",
            "aegis-core",
        );
        assert_caught(
            "[dependencies]\naegis-core.path = \"../core\"\n",
            "aegis-core",
        );
        assert_caught(
            "[target.'cfg(unix)'.dependencies.x]\npackage = \"aegis-platform\"\npath = \"../platform\"\n",
            "aegis-platform",
        );
    }

    #[test]
    fn workspace_inherited_dependency_is_caught() {
        assert_caught(
            "[dependencies]\naegis-core = { workspace = true }\n",
            "aegis-core",
        );
        assert_caught(
            "[dependencies]\nshort = { workspace = true, package = \"aegis-platform\" }\n",
            "aegis-platform",
        );
    }

    #[test]
    fn another_ui_crate_other_than_the_contract_is_caught() {
        let mut members = with_ui_null(&ui_null(
            "[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\n",
        ));
        members.push(src(
            "crates/ui-slint",
            "[package]\nname = \"aegis-ui-slint\"\n[dev-dependencies]\naegis-ui-null = { path = \"../ui-null\" }\n",
        ));
        let found = check_workspace(ROOT, &members);
        assert!(
            found
                .iter()
                .any(|p| p.contains("aegis-ui-slint") && p.contains("aegis-ui-null")),
            "{found:#?}"
        );
    }

    #[test]
    fn a_ui_crate_is_found_by_directory_even_if_the_package_name_differs() {
        let mut members = base_members();
        members.push(src(
            "crates/ui-odd",
            "[package]\nname = \"odd\"\n[dependencies]\naegis-core = { path = \"../core\" }\n",
        ));
        let found = check_workspace(ROOT, &members);
        assert!(
            found
                .iter()
                .any(|p| p.starts_with("odd ") && p.contains("aegis-core")),
            "{found:#?}"
        );
    }

    #[test]
    fn the_contract_depending_on_a_workspace_crate_is_caught() {
        let mut members = base_members();
        members[3] = src(
            "crates/ui-api",
            "[package]\nname = \"aegis-ui-api\"\n[dependencies]\naegis-core = { path = \"../core\" }\n",
        );
        members.push(src(
            "crates/ui-null",
            &ui_null("[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\n"),
        ));
        let found = check_workspace(ROOT, &members);
        assert!(
            found
                .iter()
                .any(|p| p.starts_with("aegis-ui-api depends on workspace crate aegis-core")),
            "{found:#?}"
        );
        // ... and ui-null, which is clean itself, is flagged for reaching it through the contract.
        assert!(
            found.iter().any(
                |p| p.contains("aegis-ui-null reaches workspace crate aegis-core")
                    && p.contains("aegis-ui-null -> aegis-ui-api -> aegis-core")
            ),
            "{found:#?}"
        );
    }

    #[test]
    fn a_path_dependency_outside_the_workspace_is_caught() {
        assert_caught(
            "[dependencies]\nelsewhere = { path = \"../../other/lib\" }\n",
            "outside the workspace",
        );
    }

    #[test]
    fn non_ui_crates_may_depend_on_anything() {
        // app depends on core and ui-api in `base_members`, and is not reported.
        assert_eq!(problems(&base_members()), Vec::<String>::new());
    }

    #[test]
    fn external_dependencies_of_ui_null_and_ui_api_are_caught() {
        let members = with_ui_null(&ui_null(
            "[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\nslint = \"1\"\n[dev-dependencies]\nserde = \"1\"\n",
        ));
        let found = check_external(ROOT, &members);
        assert_eq!(found.len(), 2, "{found:#?}");

        let mut members = with_ui_null(&ui_null(
            "[dependencies]\naegis-ui-api = { path = \"../ui-api\" }\n",
        ));
        members[3] = src(
            "crates/ui-api",
            "[package]\nname = \"aegis-ui-api\"\n[dependencies]\nzeroize = \"1\"\nserde = \"1\"\n",
        );
        let found = check_external(ROOT, &members);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert!(found[0].contains("serde"));
    }
}
