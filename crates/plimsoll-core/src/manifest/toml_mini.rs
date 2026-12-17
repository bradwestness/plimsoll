//! Zero-dependency deterministic TOML subset parsers for `Cargo.toml` and `Cargo.lock`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Extracted crate metadata needed by Plimsoll's crate/dependency auditor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// Direct runtime dependency crate names (`[dependencies]`, `[target.*.dependencies]`,
    /// `[build-dependencies]`), excluding `[dev-dependencies]`.
    pub runtime_deps: BTreeSet<String>,
    /// Direct runtime `[dependencies]` with an explicit local `path = "..."`, keyed by Rust
    /// import alias (`-` normalized to `_`).
    pub path_deps: BTreeMap<String, String>,
    /// Direct runtime `[dependencies]` inherited via `workspace = true`, keyed by Rust import
    /// alias (`-` normalized to `_`) to package name (or alias when not renamed).
    pub workspace_runtime_deps: BTreeMap<String, String>,
    /// `[workspace.dependencies]` entries with a local `path = "..."`, keyed by dependency name.
    pub workspace_path_deps: BTreeMap<String, String>,
    /// Whether `[lints.rust]` declares `unsafe_code = "forbid"`.
    pub lints_forbid_unsafe: bool,
    /// Whether `[lints]` declares `workspace = true`.
    pub lints_workspace: bool,
    /// Whether `[workspace.lints.rust]` declares `unsafe_code = "forbid"`.
    pub workspace_lints_forbid_unsafe: bool,
}

/// Parses a `Cargo.toml` file into [`CargoManifestInfo`] deterministically.
pub fn parse_cargo_toml(text: &str) -> CargoManifestInfo {
    let mut info = CargoManifestInfo::default();
    let mut section = String::new();
    let mut in_multiline_array = false;

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if in_multiline_array {
            if line.contains(']') {
                in_multiline_array = false;
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_string();
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().trim_matches('"').trim_matches('\'');
        let val = raw_v.trim();
        if val.starts_with('[') && !val.contains(']') {
            in_multiline_array = true;
        }

        if section == "package" {
            parse_package_field(key, val, &mut info);
        } else if section == "workspace.package" && key == "edition" {
            if let Some(s) = parse_toml_string(val) {
                info.workspace_edition = Some(s);
            }
        } else if section == "lib" {
            if key == "path" {
                if let Some(s) = parse_toml_string(val) {
                    info.lib_path = Some(s);
                }
            } else if key == "name"
                && let Some(s) = parse_toml_string(val)
            {
                info.lib_name = Some(s);
            }
        } else if section == "lints" && key == "workspace" && val == "true" {
            info.lints_workspace = true;
        } else if section == "lints.rust" && key == "unsafe_code" && is_forbid_lint(val) {
            info.lints_forbid_unsafe = true;
        } else if section == "workspace.lints.rust" && key == "unsafe_code" && is_forbid_lint(val) {
            info.workspace_lints_forbid_unsafe = true;
        } else if section == "workspace.dependencies" {
            parse_workspace_dep_entry(raw_k.trim(), key, val, &mut info);
        } else if let Some(ws_dep) = section.strip_prefix("workspace.dependencies.") {
            let dep_key = ws_dep.trim_matches('"').trim_matches('\'');
            if key == "path"
                && let Some(p) = parse_toml_string(val)
            {
                info.workspace_path_deps.insert(dep_key.to_string(), p);
            }
        } else if is_runtime_deps_section(&section) {
            parse_runtime_dep_entry(&section, raw_k.trim(), key, val, &mut info);
        } else if let Some(dep_name) = runtime_dep_subtable_name(&section) {
            parse_runtime_dep_subtable_entry(&section, dep_name, key, val, &mut info);
        }
    }

    info
}

/// Parses `Cargo.lock` `[[package]]` blocks into a deterministic `crate -> direct_deps` graph.
pub fn parse_cargo_lock(text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut cur_deps: BTreeSet<String> = BTreeSet::new();
    let mut in_deps_array = false;

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            if let Some(name) = cur_name.take() {
                graph
                    .entry(name)
                    .or_default()
                    .extend(std::mem::take(&mut cur_deps));
            }
            in_deps_array = false;
            continue;
        }
        if in_deps_array {
            extract_lock_dep_strings(line, &mut cur_deps);
            if line.contains(']') {
                in_deps_array = false;
            }
            continue;
        }
        if let Some((raw_k, raw_v)) = line.split_once('=') {
            let key = raw_k.trim();
            let val = raw_v.trim();
            if key == "name" {
                cur_name = parse_toml_string(val);
            } else if key == "dependencies" && val.starts_with('[') {
                extract_lock_dep_strings(val, &mut cur_deps);
                if !val.contains(']') {
                    in_deps_array = true;
                }
            }
        }
    }
    if let Some(name) = cur_name {
        graph.entry(name).or_default().extend(cur_deps);
    }
    graph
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

fn is_runtime_deps_section(section: &str) -> bool {
    if section == "dependencies" || section == "build-dependencies" {
        return true;
    }
    section.starts_with("target.")
        && (section.ends_with(".dependencies") || section.ends_with(".build-dependencies"))
}

fn runtime_dep_subtable_name(section: &str) -> Option<&str> {
    if let Some(rest) = section.strip_prefix("dependencies.") {
        return Some(rest.trim_matches('"').trim_matches('\''));
    }
    if let Some(rest) = section.strip_prefix("build-dependencies.") {
        return Some(rest.trim_matches('"').trim_matches('\''));
    }
    if section.starts_with("target.") {
        if let Some((_, rest)) = section.split_once(".dependencies.") {
            return Some(rest.trim_matches('"').trim_matches('\''));
        }
        if let Some((_, rest)) = section.split_once(".build-dependencies.") {
            return Some(rest.trim_matches('"').trim_matches('\''));
        }
    }
    None
}

fn split_unquoted_dotted_key(raw: &str) -> Option<(&str, &str)> {
    if raw.starts_with('"') || raw.starts_with('\'') {
        return None;
    }
    let (lhs, rhs) = raw.split_once('.')?;
    Some((lhs.trim(), rhs.trim()))
}

fn is_forbid_lint(val: &str) -> bool {
    if parse_toml_string(val).as_deref() == Some("forbid") {
        return true;
    }
    if val.starts_with('{') && val.ends_with('}') {
        let inner = &val[1..val.len() - 1];
        for part in inner.split(',') {
            if let Some((k, v)) = part.split_once('=')
                && k.trim() == "level"
                && parse_toml_string(v.trim()).as_deref() == Some("forbid")
            {
                return true;
            }
        }
    }
    false
}

fn parse_package_field(key: &str, val: &str, info: &mut CargoManifestInfo) {
    if key == "name" {
        if let Some(s) = parse_toml_string(val) {
            info.package_name = Some(s);
        }
    } else if key == "edition"
        && let Some(s) = parse_toml_string(val)
    {
        info.edition = Some(s);
    }
}

fn parse_workspace_dep_entry(raw_k: &str, key: &str, val: &str, info: &mut CargoManifestInfo) {
    if let Some((alias, field)) = split_unquoted_dotted_key(raw_k) {
        if field == "path"
            && let Some(p) = parse_toml_string(val)
        {
            info.workspace_path_deps.insert(alias.to_string(), p);
        }
    } else if let Some(p) = extract_inline_string_field(val, "path") {
        info.workspace_path_deps.insert(key.to_string(), p);
    }
}

fn parse_runtime_dep_entry(
    section: &str,
    raw_k: &str,
    key: &str,
    val: &str,
    info: &mut CargoManifestInfo,
) {
    let is_normal_dep = section == "dependencies";
    if let Some((alias, field)) = split_unquoted_dotted_key(raw_k) {
        if field == "package" {
            if let Some(actual) = parse_toml_string(val) {
                info.runtime_deps.remove(alias);
                info.runtime_deps.insert(actual);
            }
        } else {
            info.runtime_deps.insert(alias.to_string());
            if is_normal_dep {
                let norm = alias.replace('-', "_");
                if field == "path"
                    && let Some(p) = parse_toml_string(val)
                {
                    info.path_deps.insert(norm, p);
                } else if field == "workspace" && val == "true" {
                    info.workspace_runtime_deps
                        .entry(norm)
                        .or_insert_with(|| alias.to_string());
                }
            }
        }
    } else {
        let pkg_name =
            extract_inline_string_field(val, "package").unwrap_or_else(|| key.to_string());
        info.runtime_deps.insert(pkg_name.clone());
        if is_normal_dep {
            let norm = key.replace('-', "_");
            if let Some(p) = extract_inline_string_field(val, "path") {
                info.path_deps.insert(norm, p);
            } else if extract_inline_bool_field(val, "workspace") == Some(true) {
                info.workspace_runtime_deps.insert(norm, pkg_name);
            }
        }
    }
}

fn parse_runtime_dep_subtable_entry(
    section: &str,
    dep_name: &str,
    key: &str,
    val: &str,
    info: &mut CargoManifestInfo,
) {
    let is_normal_dep = section.starts_with("dependencies.");
    if key == "package" {
        if let Some(actual) = parse_toml_string(val) {
            info.runtime_deps.remove(dep_name);
            info.runtime_deps.insert(actual.clone());
            if is_normal_dep {
                let norm = dep_name.replace('-', "_");
                if let Some(slot) = info.workspace_runtime_deps.get_mut(&norm) {
                    *slot = actual;
                }
            }
        }
    } else {
        info.runtime_deps.insert(dep_name.to_string());
        if is_normal_dep {
            let norm = dep_name.replace('-', "_");
            if key == "path"
                && let Some(p) = parse_toml_string(val)
            {
                info.path_deps.insert(norm, p);
            } else if key == "workspace" && val == "true" {
                info.workspace_runtime_deps
                    .entry(norm)
                    .or_insert_with(|| dep_name.to_string());
            }
        }
    }
}

fn extract_inline_string_field(val: &str, target: &str) -> Option<String> {
    let inner = val.strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == target
        {
            return parse_toml_string(v.trim());
        }
    }
    None
}

fn extract_inline_bool_field(val: &str, target: &str) -> Option<bool> {
    let inner = val.strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == target
        {
            return match v.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
        }
    }
    None
}

fn parse_toml_string(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(s) = trimmed.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return Some(s.to_string());
    }
    if let Some(s) = trimmed
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
    {
        return Some(s.to_string());
    }
    None
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '#' && !in_double && !in_single {
            return &line[..idx];
        }
    }
    line
}

fn extract_lock_dep_strings(line: &str, out: &mut BTreeSet<String>) {
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        let raw_entry = &after[..end];
        // Cargo.lock entries look like `"serde"` or `"serde 1.0.215"` or `"serde 1.0.215 (registry+...)"`.
        if let Some(pkg) = raw_entry.split_whitespace().next()
            && !pkg.is_empty()
        {
            out.insert(pkg.to_string());
        }
        rest = &after[end + 1..];
    }
}
