//! Monotonic `_crate.rs.v.md` / `_mod.rs.v.md` manifest composition and crate/dependency auditing.

pub mod compose;
pub mod crate_audit;
pub mod deps_audit;
pub mod toml_mini;

use std::path::Path;

pub use compose::compose_with_ancestors;
pub use crate_audit::audit_crate_manifest;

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
