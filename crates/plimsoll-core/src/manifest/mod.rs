//! Monotonic `_crate.rs.v.md` / `_mod.rs.v.md` manifest composition and crate/dependency auditing.

pub(crate) mod attestation;
pub mod bindings;
pub(crate) mod bindings_resolve;
mod blake3_mini;
pub(crate) mod ceiling;
pub mod compose;
pub mod crate_audit;
pub mod deps_audit;
pub(crate) mod digests;
pub(crate) mod evidence_check;
pub mod imports;
pub mod toml_mini;
mod toml_parser;
pub mod topology;
mod topology_parse;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use blake3_mini::blake3_hex;
pub use compose::compose_with_ancestors;
pub use crate_audit::audit_crate_manifest;
use toml_mini::parse_cargo_toml;

/// Returns `true` if `path` is a crate or module manifest (`_crate.rs.v.md` or `_mod.rs.v.md`).
pub fn is_manifest_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("_crate.rs.v.md" | "_mod.rs.v.md")
    )
}

/// Returns `true` if `path` is a crate-level manifest (`_crate.rs.v.md`).
pub fn is_crate_manifest(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "_crate.rs.v.md")
}

/// Walks upward from `start` (file or directory) to locate the nearest directory containing a
/// `Cargo.toml` with a `[package]` section.
pub fn find_crate_root(start: &Path) -> Option<PathBuf> {
    let mut dir = if start.is_file() {
        start.parent()?
    } else {
        start
    };
    loop {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file()
            && let Ok(text) = std::fs::read_to_string(&cargo)
            && parse_cargo_toml(&text).package_name.is_some()
        {
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
    }
}

/// Resolves direct local `path = "..."` runtime dependencies declared by `crate_dir/Cargo.toml`
/// (including workspace-inherited path dependencies), returning `rust_ident -> dep_crate_dir`.
pub fn resolve_local_path_deps(crate_dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut resolved = BTreeMap::new();
    let cargo = crate_dir.join("Cargo.toml");
    let Ok(text) = std::fs::read_to_string(&cargo) else {
        return resolved;
    };
    let info = parse_cargo_toml(&text);
    for (alias, rel) in &info.path_deps {
        let cand = crate_dir.join(rel);
        if cand.join("Cargo.toml").is_file() {
            let canon = std::fs::canonicalize(&cand).unwrap_or(cand);
            resolved.insert(alias.clone(), canon);
        }
    }
    if !info.workspace_runtime_deps.is_empty()
        && let Some((ws_dir, ws_info)) = find_workspace_manifest(crate_dir)
    {
        for (alias, pkg_name) in &info.workspace_runtime_deps {
            let alt_hyphen = pkg_name.replace('_', "-");
            let alt_under = pkg_name.replace('-', "_");
            let rel = ws_info
                .workspace_path_deps
                .get(pkg_name)
                .or_else(|| ws_info.workspace_path_deps.get(&alt_hyphen))
                .or_else(|| ws_info.workspace_path_deps.get(&alt_under));
            if let Some(rel_path) = rel {
                let cand = ws_dir.join(rel_path);
                if cand.join("Cargo.toml").is_file() {
                    let canon = std::fs::canonicalize(&cand).unwrap_or(cand);
                    resolved.insert(alias.clone(), canon);
                }
            }
        }
    }
    resolved
}

/// Resolves the Rust edition string for `crate_dir` (checking `[package] edition`, then ancestor
/// `[workspace.package] edition`, defaulting to `"2024"`).
pub fn resolve_crate_edition(crate_dir: &Path) -> String {
    if let Ok(text) = std::fs::read_to_string(crate_dir.join("Cargo.toml")) {
        let info = parse_cargo_toml(&text);
        if let Some(ed) = info.edition {
            return ed;
        }
    }
    if let Some((_, ws_info)) = find_workspace_manifest(crate_dir)
        && let Some(ed) = ws_info.workspace_edition
    {
        return ed;
    }
    "2024".to_string()
}

/// Locates the enclosing Cargo workspace root or `.git` root walking upward from `start_dir`.
pub fn find_workspace_root(start_dir: &Path) -> Option<PathBuf> {
    let mut cur = Some(start_dir);
    let mut git_root = None;
    while let Some(dir) = cur {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file()
            && let Ok(text) = std::fs::read_to_string(&cargo)
            && text.contains("[workspace")
        {
            return Some(dir.to_path_buf());
        }
        if git_root.is_none() && dir.join(".git").exists() {
            git_root = Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    git_root
}

fn find_workspace_manifest(crate_dir: &Path) -> Option<(PathBuf, toml_mini::CargoManifestInfo)> {
    let mut cur = crate_dir.parent();
    while let Some(dir) = cur {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file()
            && let Ok(text) = std::fs::read_to_string(&cargo)
            && text.contains("[workspace")
        {
            return Some((dir.to_path_buf(), parse_cargo_toml(&text)));
        }
        cur = dir.parent();
    }
    None
}
