//! Zero-dependency deterministic TOML subset parsers for `Cargo.toml` and `Cargo.lock`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Extracted crate metadata needed by Plimsoll's crate/dependency auditor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CargoManifestInfo {
    /// `[package] name` if declared.
    pub package_name: Option<String>,
    /// Optional explicit `[lib] path = "..."`.
    pub lib_path: Option<String>,
    /// Direct runtime dependency crate names (`[dependencies]`, `[target.*.dependencies]`,
    /// `[build-dependencies]`), excluding `[dev-dependencies]`.
    pub runtime_deps: BTreeSet<String>,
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

        if section == "package" && key == "name" {
            if let Some(s) = parse_toml_string(val) {
                info.package_name = Some(s);
            }
        } else if section == "lib" && key == "path" {
            if let Some(s) = parse_toml_string(val) {
                info.lib_path = Some(s);
            }
        } else if section == "lints" && key == "workspace" && val == "true" {
            info.lints_workspace = true;
        } else if section == "lints.rust" && key == "unsafe_code" && is_forbid_lint(val) {
            info.lints_forbid_unsafe = true;
        } else if section == "workspace.lints.rust" && key == "unsafe_code" && is_forbid_lint(val) {
            info.workspace_lints_forbid_unsafe = true;
        } else if is_runtime_deps_section(&section) {
            if let Some((alias, field)) = split_unquoted_dotted_key(raw_k.trim()) {
                if field == "package" {
                    if let Some(actual) = parse_toml_string(val) {
                        info.runtime_deps.remove(alias);
                        info.runtime_deps.insert(actual);
                    }
                } else {
                    info.runtime_deps.insert(alias.to_string());
                }
            } else {
                let pkg_name =
                    extract_inline_package_rename(val).unwrap_or_else(|| key.to_string());
                info.runtime_deps.insert(pkg_name);
            }
        } else if let Some(dep_name) = runtime_dep_subtable_name(&section) {
            if key == "package" {
                if let Some(actual) = parse_toml_string(val) {
                    info.runtime_deps.remove(dep_name);
                    info.runtime_deps.insert(actual);
                }
            } else {
                info.runtime_deps.insert(dep_name.to_string());
            }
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

fn extract_inline_package_rename(val: &str) -> Option<String> {
    let inner = val.strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == "package"
        {
            return parse_toml_string(v.trim());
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
