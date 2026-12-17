//! Zero-dependency deterministic `Cargo.toml` and `Cargo.lock` extractors backed by `toml_parser`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::manifest::toml_parser::{TomlTable, TomlVal, parse_toml};

/// Extracted crate metadata needed by Plimsoll's crate/dependency auditor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CargoManifestInfo {
    /// `[package] name` if declared.
    pub package_name: Option<String>,
    /// `[package] edition` if declared literally.
    pub edition: Option<String>,
    /// `[workspace.package] edition` if declared in a workspace root manifest.
    pub workspace_edition: Option<String>,
    /// Optional explicit `[lib] name = "..."`.
    pub lib_name: Option<String>,
    /// Optional explicit `[lib] path = "..."`.
    pub lib_path: Option<String>,
    /// Whether the manifest declares a `[workspace]` table.
    pub has_workspace: bool,
    /// Direct runtime dependency crate names (`[dependencies]`, `[target.*.dependencies]`),
    /// excluding `[dev-dependencies]` and `[build-dependencies]`.
    pub runtime_deps: BTreeSet<String>,
    /// Direct runtime dependency crate names not inherited via `workspace = true`.
    pub non_workspace_runtime_deps: BTreeSet<String>,
    /// Direct runtime `[dependencies]` with an explicit local `path = "..."`, keyed by Rust
    /// import alias (`-` normalized to `_`).
    pub path_deps: BTreeMap<String, String>,
    /// Direct runtime dependencies inherited via `workspace = true`, keyed by Rust import
    /// alias (`-` normalized to `_`) to package name (or alias when not renamed).
    pub workspace_runtime_deps: BTreeMap<String, String>,
    /// `[workspace.dependencies]` entries with a local `path = "..."`, keyed by dependency name.
    pub workspace_path_deps: BTreeMap<String, String>,
    /// `[workspace.dependencies]` entries with an explicit `package = "..."` rename.
    pub workspace_dep_packages: BTreeMap<String, String>,
    /// Whether `[lints.rust]` declares `unsafe_code = "forbid"`.
    pub lints_forbid_unsafe: bool,
    /// Whether `[lints]` declares `workspace = true`.
    pub lints_workspace: bool,
    /// Whether `[workspace.lints.rust]` declares `unsafe_code = "forbid"`.
    pub workspace_lints_forbid_unsafe: bool,
    /// Error message when `Cargo.toml` could not be parsed as valid TOML (fail-closed).
    pub parse_error: Option<String>,
}

/// Parses a `Cargo.toml` file into [`CargoManifestInfo`] deterministically.
pub fn parse_cargo_toml(text: &str) -> CargoManifestInfo {
    let mut info = CargoManifestInfo::default();
    let root = match parse_toml(text) {
        Ok(table) => table,
        Err(err) => {
            info.parse_error = Some(err);
            return info;
        }
    };
    if let Some(pkg) = get_table(&root, "package") {
        info.package_name = get_str(pkg, "name").map(str::to_string);
        info.edition = get_str(pkg, "edition").map(str::to_string);
    }
    if let Some(lib) = get_table(&root, "lib") {
        info.lib_name = get_str(lib, "name").map(str::to_string);
        info.lib_path = get_str(lib, "path").map(str::to_string);
    }
    if let Some(lints) = get_table(&root, "lints") {
        info.lints_workspace = get_bool(lints, "workspace") == Some(true);
        if let Some(rust) = get_table(lints, "rust") {
            info.lints_forbid_unsafe = rust.get("unsafe_code").is_some_and(is_forbid_lint);
        }
    }
    if let Some(ws) = get_table(&root, "workspace") {
        extract_workspace_info(ws, &mut info);
    }
    if let Some(deps) = get_table(&root, "dependencies") {
        collect_runtime_deps(deps, true, &mut info);
    }
    if let Some(targets) = get_table(&root, "target") {
        for cfg_val in targets.values() {
            if let TomlVal::Table(cfg_tbl) = cfg_val
                && let Some(deps) = get_table(cfg_tbl, "dependencies")
            {
                collect_runtime_deps(deps, false, &mut info);
            }
        }
    }
    info
}

fn extract_workspace_info(ws: &TomlTable, info: &mut CargoManifestInfo) {
    info.has_workspace = true;
    if let Some(wpkg) = get_table(ws, "package") {
        info.workspace_edition = get_str(wpkg, "edition").map(str::to_string);
    }
    if let Some(wlints) = get_table(ws, "lints")
        && let Some(rust) = get_table(wlints, "rust")
    {
        info.workspace_lints_forbid_unsafe = rust.get("unsafe_code").is_some_and(is_forbid_lint);
    }
    if let Some(wdeps) = get_table(ws, "dependencies") {
        for (alias, val) in wdeps {
            if let TomlVal::Table(tbl) = val {
                if let Some(p) = get_str(tbl, "path") {
                    info.workspace_path_deps
                        .insert(alias.clone(), p.to_string());
                }
                if let Some(pkg) = get_str(tbl, "package") {
                    info.workspace_dep_packages
                        .insert(alias.clone(), pkg.to_string());
                }
            }
        }
    }
}

fn collect_runtime_deps(deps: &TomlTable, is_default_target: bool, info: &mut CargoManifestInfo) {
    for (alias, val) in deps {
        if let TomlVal::Table(tbl) = val {
            let actual = get_str(tbl, "package").unwrap_or(alias.as_str());
            info.runtime_deps.insert(actual.to_string());
            let norm = alias.replace('-', "_");
            if get_bool(tbl, "workspace") == Some(true) {
                info.workspace_runtime_deps
                    .insert(norm.clone(), actual.to_string());
            } else {
                info.non_workspace_runtime_deps.insert(actual.to_string());
            }
            if is_default_target && let Some(p) = get_str(tbl, "path") {
                info.path_deps.insert(norm, p.to_string());
            }
        } else {
            info.runtime_deps.insert(alias.clone());
            info.non_workspace_runtime_deps.insert(alias.clone());
        }
    }
}

/// Parses `Cargo.lock` `[[package]]` blocks into a deterministic `crate -> direct_deps` graph.
pub fn parse_cargo_lock(text: &str) -> BTreeMap<String, BTreeSet<String>> {
    parse_cargo_lock_checked(text).unwrap_or_default()
}

/// Parses `Cargo.lock` `[[package]]` blocks, returning an error if TOML syntax is invalid.
pub(crate) fn parse_cargo_lock_checked(
    text: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let root = parse_toml(text)?;
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Some(TomlVal::Array(packages)) = root.get("package") else {
        return Ok(graph);
    };
    for item in packages {
        let TomlVal::Table(tbl) = item else {
            continue;
        };
        let Some(name) = get_str(tbl, "name") else {
            continue;
        };
        let entry = graph.entry(name.to_string()).or_default();
        if let Some(TomlVal::Array(deps)) = tbl.get("dependencies") {
            for dep in deps {
                if let TomlVal::Str(raw) = dep
                    && let Some(pkg) = raw.split_whitespace().next()
                    && !pkg.is_empty()
                {
                    entry.insert(pkg.to_string());
                }
            }
        }
    }
    Ok(graph)
}

/// Computes the deterministic transitive dependency closure starting from `direct_deps`.
pub fn transitive_closure(
    direct_deps: &BTreeSet<String>,
    lock_graph: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for dep in direct_deps {
        if visited.insert(dep.clone()) {
            queue.push_back(dep.clone());
        }
    }
    while let Some(pkg) = queue.pop_front() {
        if let Some(children) = lock_graph.get(&pkg) {
            for child in children {
                if visited.insert(child.clone()) {
                    queue.push_back(child.clone());
                }
            }
        }
    }
    visited
}

fn get_table<'a>(tbl: &'a TomlTable, key: &str) -> Option<&'a TomlTable> {
    match tbl.get(key) {
        Some(TomlVal::Table(t)) => Some(t),
        _ => None,
    }
}

fn get_str<'a>(tbl: &'a TomlTable, key: &str) -> Option<&'a str> {
    match tbl.get(key) {
        Some(TomlVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_bool(tbl: &TomlTable, key: &str) -> Option<bool> {
    match tbl.get(key) {
        Some(TomlVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn is_forbid_lint(val: &TomlVal) -> bool {
    match val {
        TomlVal::Str(s) => s == "forbid",
        TomlVal::Table(t) => get_str(t, "level") == Some("forbid"),
        _ => false,
    }
}
