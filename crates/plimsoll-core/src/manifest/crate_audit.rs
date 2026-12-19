//! Crate-level `#![no_std]` / `#![forbid(unsafe_code)]` and `## Dependencies` audit entrypoint.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::manifest::ceiling::{CeilingContext, check_within_ceiling};
use crate::manifest::compose::{canonicalize_capability, compose_with_ancestors};
use crate::manifest::deps_audit::{audit_dependencies_section, find_dependencies_section};
use crate::manifest::resolve_local_path_deps;
use crate::manifest::toml_mini::{CargoManifestInfo, parse_cargo_toml};
use crate::spec::{Diagnostic, PermissionMode, SpecDocument, SpecPermissions, parse_document};

/// Audits a `_crate.rs.v.md` manifest against its crate root (`src/lib.rs`), `Cargo.toml`, and `Cargo.lock`.
pub fn audit_crate_manifest(
    manifest_path: &Path,
    manifest: &SpecDocument,
    display: &str,
) -> Result<Vec<Diagnostic>, PlimsollError> {
    let mut diags = Vec::new();
    let crate_dir = locate_crate_dir(manifest_path);
    let cargo_toml_path = crate_dir.join("Cargo.toml");
    let cargo_info = if cargo_toml_path.is_file() {
        let text = std::fs::read_to_string(&cargo_toml_path)?;
        Some(parse_cargo_toml(&text))
    } else {
        None
    };

    // 1. Crate-level `#![no_std]` and `#![forbid(unsafe_code)]` hardening (`profiles/rust.md` §4.2 #5).
    audit_crate_root_attributes(
        &crate_dir,
        cargo_info.as_ref(),
        &manifest.permissions,
        display,
        &mut diags,
    )?;

    // 2. `## Dependencies` audit against `Cargo.toml` and `Cargo.lock` (`stage = "dependencies"`).
    if let Some(dep_lines) = find_dependencies_section(manifest) {
        audit_dependencies_section(
            &crate_dir,
            cargo_info.as_ref(),
            &manifest.permissions,
            dep_lines,
            display,
            &mut diags,
        )?;
    }

    Ok(diags)
}

fn locate_crate_dir(manifest_path: &Path) -> PathBuf {
    let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    if dir.join("Cargo.toml").is_file() {
        return dir.to_path_buf();
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("src")
        && let Some(parent) = dir.parent()
        && parent.join("Cargo.toml").is_file()
    {
        return parent.to_path_buf();
    }
    dir.to_path_buf()
}

fn audit_crate_root_attributes(
    crate_dir: &Path,
    cargo_info: Option<&CargoManifestInfo>,
    perms: &SpecPermissions,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let requires_forbid_unsafe =
        perms.mode != PermissionMode::Unspecified && !perms.allows("unsafe");
    let requires_no_std = is_no_std_policy(perms);
    if !requires_forbid_unsafe && !requires_no_std {
        return Ok(());
    }

    let root_rs = locate_crate_root_rs(crate_dir, cargo_info);
    let Some(root_rs_path) = root_rs else {
        if cargo_info.is_some() {
            diags.push(
                Diagnostic::error(
                    "capabilities",
                    format!(
                        "crate manifest '{display}' could not locate crate root (`src/lib.rs` or `src/main.rs`) in '{}'",
                        crate_dir.display()
                    ),
                )
                .with_spec(display),
            );
        }
        return Ok(());
    };

    let rs_src = std::fs::read_to_string(&root_rs_path)?;
    let syn_file = match syn::parse_file(&rs_src) {
        Ok(f) => f,
        Err(err) => {
            diags.push(
                Diagnostic::error(
                    "check",
                    format!("Rust syntax error in '{}': {err}", root_rs_path.display()),
                )
                .with_spec(display),
            );
            return Ok(());
        }
    };

    if requires_forbid_unsafe {
        let attr_forbids = has_inner_forbid_unsafe(&syn_file);
        let toml_forbids = cargo_toml_forbids_unsafe(crate_dir, cargo_info)?;
        if !attr_forbids && !toml_forbids {
            diags.push(
                Diagnostic::error(
                    "capabilities",
                    format!(
                        "crate manifest '{display}' requires `#![forbid(unsafe_code)]` in '{}' or `[lints.rust] unsafe_code = \"forbid\"` in Cargo.toml",
                        root_rs_path.display()
                    ),
                )
                .with_spec(display),
            );
        }
    }

    if requires_no_std && !has_inner_no_std(&syn_file) {
        diags.push(
            Diagnostic::error(
                "capabilities",
                format!(
                    "pure/alloc crate manifest '{display}' requires `#![no_std]` in '{}'",
                    root_rs_path.display()
                ),
            )
            .with_spec(display),
        );
    }

    Ok(())
}

fn is_no_std_policy(perms: &SpecPermissions) -> bool {
    if perms.mode != PermissionMode::Only {
        return false;
    }
    perms.capabilities.iter().all(|cap| {
        let canon = canonicalize_capability(cap);
        !canon.is_empty() && canon.iter().all(|c| matches!(*c, "pure" | "alloc"))
    })
}

fn locate_crate_root_rs(
    crate_dir: &Path,
    cargo_info: Option<&CargoManifestInfo>,
) -> Option<PathBuf> {
    if let Some(rel) = cargo_info.and_then(|c| c.lib_path.as_deref())
        && crate::spec::syntax::is_safe_at_file_path(rel)
    {
        let custom = crate_dir.join(rel);
        if custom.is_file() {
            return Some(custom);
        }
    }
    for rel in ["src/lib.rs", "lib.rs", "src/main.rs"] {
        let p = crate_dir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn has_inner_no_std(file: &syn::File) -> bool {
    file.attrs.iter().any(|attr| {
        matches!(attr.style, syn::AttrStyle::Inner(_)) && attr.path().is_ident("no_std")
    })
}

fn has_inner_forbid_unsafe(file: &syn::File) -> bool {
    file.attrs.iter().any(|attr| {
        if !matches!(attr.style, syn::AttrStyle::Inner(_)) || !attr.path().is_ident("forbid") {
            return false;
        }
        matches!(
            &attr.meta,
            syn::Meta::List(ml) if ml.tokens.to_string().split(',').any(|t| t.trim() == "unsafe_code")
        )
    })
}

fn cargo_toml_forbids_unsafe(
    crate_dir: &Path,
    cargo_info: Option<&CargoManifestInfo>,
) -> Result<bool, PlimsollError> {
    let Some(info) = cargo_info else {
        return Ok(false);
    };
    if info.lints_forbid_unsafe {
        return Ok(true);
    }
    if !info.lints_workspace {
        return Ok(false);
    }
    let mut cur = crate_dir.parent();
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate)?;
            let ws = parse_cargo_toml(&text);
            if ws.workspace_lints_forbid_unsafe {
                return Ok(true);
            }
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    Ok(false)
}

/// Cross-checks per-crate `## Dependencies` capability ceilings (and the enclosing crate's
/// `## Permissions`) against local path dependencies' `_crate.rs.v.md` manifests when present.
pub(crate) fn check_local_path_dep_manifests(
    crate_dir: &Path,
    allowed_caps: &BTreeMap<String, Vec<String>>,
    enclosing_perms: &SpecPermissions,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let path_deps = resolve_local_path_deps(crate_dir);
    for (alias, dep_dir) in path_deps {
        let dep_manifest = [
            dep_dir.join("_crate.rs.v.md"),
            dep_dir.join("src").join("_crate.rs.v.md"),
        ]
        .into_iter()
        .find(|p| p.is_file());
        let Some(manifest_path) = dep_manifest else {
            continue;
        };

        let dep_pkg_norm = std::fs::read_to_string(dep_dir.join("Cargo.toml"))
            .ok()
            .and_then(|t| parse_cargo_toml(&t).package_name)
            .map(|n| n.trim().replace('-', "_").to_ascii_lowercase());
        let alias_norm = alias.trim().replace('-', "_").to_ascii_lowercase();
        let dep_label = dep_pkg_norm.as_deref().unwrap_or(&alias_norm);

        let text = std::fs::read_to_string(&manifest_path)?;
        let dep_display = manifest_path.display().to_string();
        let parsed = parse_document(&text, Some(&dep_display));
        let Some(raw_dep) = parsed.spec else {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "local path dependency '{dep_label}' manifest '{}' failed to parse",
                        manifest_path.display()
                    ),
                )
                .with_spec(display)
                .with_target(dep_label),
            );
            continue;
        };
        let (dep_spec, comp_diags) =
            compose_with_ancestors(&manifest_path, &raw_dep, &dep_display)?;
        if let Some(first) = comp_diags.first() {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "local path dependency '{dep_label}' manifest failed composition: {}",
                        first.message
                    ),
                )
                .with_spec(display)
                .with_target(dep_label),
            );
            continue;
        }

        let declared_caps = dep_pkg_norm
            .as_deref()
            .and_then(|k| allowed_caps.get(k))
            .or_else(|| allowed_caps.get(&alias_norm));
        let ctx = CeilingContext {
            stage: "dependencies",
            subject: "local path dependency crate manifest",
            display,
            target: Some(dep_label),
            line: 1,
        };
        if let Some(raw_caps) = declared_caps
            && !raw_caps.is_empty()
        {
            let mut norm_caps = Vec::new();
            for raw in raw_caps {
                for c in canonicalize_capability(raw) {
                    norm_caps.push(c.to_string());
                }
            }
            let dep_ceiling = SpecPermissions {
                mode: PermissionMode::Only,
                capabilities: norm_caps,
                denied: Vec::new(),
            };
            check_within_ceiling(
                &dep_ceiling,
                &format!("## Dependencies ceiling for '{dep_label}'"),
                &dep_spec.permissions,
                dep_label,
                &ctx,
                diags,
            );
        } else if enclosing_perms.mode != PermissionMode::Unspecified {
            check_within_ceiling(
                enclosing_perms,
                display,
                &dep_spec.permissions,
                dep_label,
                &ctx,
                diags,
            );
        }
    }
    Ok(())
}
