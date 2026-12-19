//! Deterministic specification file discovery and companion `.rs` path resolution.

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::spec::Diagnostic;

/// Discovers all `*.rs.v.md` specifications under `paths` in deterministic sorted order.
pub fn discover_specs(paths: &[PathBuf]) -> Vec<PathBuf> {
    discover_specs_checked(paths).0
}

pub(crate) fn discover_specs_checked(paths: &[PathBuf]) -> (Vec<PathBuf>, Vec<Diagnostic>) {
    let mut found = Vec::new();
    let mut diagnostics = Vec::new();
    for root in paths {
        let meta = match std::fs::metadata(root) {
            Ok(m) => m,
            Err(err) => {
                diagnostics.push(Diagnostic::error(
                    "tool",
                    format!("path '{}' could not be accessed: {err}", root.display()),
                ));
                continue;
            }
        };
        if meta.is_file() {
            if is_rust_spec(root) {
                found.push(root.clone());
            } else {
                diagnostics.push(Diagnostic::error(
                    "tool",
                    format!(
                        "path '{}' is not a '*.rs.v.md' specification file",
                        root.display()
                    ),
                ));
            }
            continue;
        }
        if !meta.is_dir() {
            diagnostics.push(Diagnostic::error(
                "tool",
                format!(
                    "path '{}' is neither a file nor a directory",
                    root.display()
                ),
            ));
            continue;
        }
        for entry in WalkDir::new(root).into_iter().filter_entry(|e| {
            e.depth() == 0 || !is_ignored_dir(e.file_name().to_str().unwrap_or(""))
        }) {
            match entry {
                Ok(e) if e.file_type().is_file() && is_rust_spec(e.path()) => {
                    found.push(e.into_path());
                }
                Ok(_) => {}
                Err(err) => {
                    diagnostics.push(Diagnostic::error(
                        "tool",
                        format!(
                            "failed to traverse '{}': {err}",
                            err.path().unwrap_or(root).display()
                        ),
                    ));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    (found, diagnostics)
}

fn is_rust_spec(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|s| s.ends_with(".rs.v.md"))
}

fn is_ignored_dir(name: &str) -> bool {
    matches!(name, "target" | ".git" | ".plimsoll-cache" | "node_modules")
}

/// Resolves the companion `<name>.rs` implementation path for a `<name>.rs.v.md` spec.
pub fn companion_impl_path(spec_path: &Path) -> Option<PathBuf> {
    let file_name = spec_path.file_name()?.to_str()?;
    let stem = file_name.strip_suffix(".rs.v.md")?;
    Some(spec_path.with_file_name(format!("{stem}.rs")))
}
