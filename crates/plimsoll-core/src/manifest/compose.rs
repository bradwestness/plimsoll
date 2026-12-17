//! Ancestor `_crate.rs.v.md` / `_mod.rs.v.md` discovery and monotonic policy composition.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::limits::{can_tighten_overflow_mode, can_tighten_panic_mode, can_tighten_pointer_width};
use crate::manifest::is_manifest_file;
use crate::spec::{
    Diagnostic, DocumentKind, OverflowMode, PanicMode, PermissionMode, PointerWidth, SpecDocument,
    SpecLimits, SpecPermissions, parse_document,
};

/// Discovers ancestor `_crate.rs.v.md` and `_mod.rs.v.md` manifests outermost-first.
pub fn discover_ancestor_manifests(spec_path: &Path) -> Vec<PathBuf> {
    let mut inner_to_outer = Vec::new();
    let abs_self = std::fs::canonicalize(spec_path).unwrap_or_else(|_| {
        if spec_path.is_absolute() {
            spec_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_or_else(|_| spec_path.to_path_buf(), |cwd| cwd.join(spec_path))
        }
    });
    let Some(mut cur_dir) = abs_self.parent().map(Path::to_path_buf) else {
        return Vec::new();
    };
    let self_is_crate = abs_self
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "_crate.rs.v.md");

    loop {
        // Inside a directory, `_mod.rs.v.md` is inner to `_crate.rs.v.md`.
        for candidate_name in ["_mod.rs.v.md", "_crate.rs.v.md"] {
            let candidate = cur_dir.join(candidate_name);
            if candidate.is_file() {
                let canon = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                if canon != abs_self {
                    // `_crate.rs.v.md` should not treat a sibling `_mod.rs.v.md` as an ancestor.
                    let same_dir = abs_self.parent().is_some_and(|p| p == cur_dir);
                    if !(self_is_crate && same_dir && candidate_name == "_mod.rs.v.md") {
                        inner_to_outer.push(candidate);
                    }
                }
            }
        }

        // Stop ascending after inspecting the crate root (`Cargo.toml`) or VCS root (`.git`).
        if cur_dir.join("Cargo.toml").is_file() || cur_dir.join(".git").exists() {
            break;
        }
        let Some(parent) = cur_dir.parent() else {
            break;
        };
        if parent == cur_dir {
            break;
        }
        cur_dir = parent.to_path_buf();
    }

    inner_to_outer.reverse();
    inner_to_outer
}

/// Composes `spec` with all ancestor manifests outermost-first, enforcing monotonic ceilings.
pub fn compose_with_ancestors(
    spec_path: &Path,
    spec: &SpecDocument,
    display: &str,
) -> Result<(SpecDocument, Vec<Diagnostic>), PlimsollError> {
    let mut diags = Vec::new();
    if is_manifest_file(spec_path) && spec.document_kind != DocumentKind::Manifest {
        diags.push(
            Diagnostic::error(
                "parse",
                format!(
                    "manifest file '{display}' must not declare '## Behavior', '## Interface', or '## Tests'"
                ),
            )
            .with_spec(display),
        );
        return Ok((spec.clone(), diags));
    }

    let ancestors = discover_ancestor_manifests(spec_path);
    if ancestors.is_empty() {
        return Ok((spec.clone(), diags));
    }

    let mut effective_perms: Option<(SpecPermissions, String)> = None;
    let mut effective_limits: Option<(SpecLimits, String)> = None;

    for anc_path in ancestors {
        let anc_display = anc_path.display().to_string();
        let text = std::fs::read_to_string(&anc_path)?;
        let parsed = parse_document(&text, Some(&anc_display));
        let Some(anc_doc) = parsed.spec else {
            diags.extend(parsed.diagnostics);
            return Ok((spec.clone(), diags));
        };
        if anc_doc.document_kind != DocumentKind::Manifest {
            diags.push(
                Diagnostic::error(
                    "parse",
                    format!(
                        "ancestor manifest '{anc_display}' must not declare '## Behavior', '## Interface', or '## Tests'"
                    ),
                )
                .with_spec(&anc_display),
            );
            return Ok((spec.clone(), diags));
        }

        effective_perms = Some(match effective_perms {
            None => (anc_doc.permissions, anc_display.clone()),
            Some((parent_p, parent_src)) => {
                let merged = compose_permissions(
                    &parent_p,
                    &parent_src,
                    &anc_doc.permissions,
                    &anc_display,
                    &mut diags,
                );
                (merged, anc_display.clone())
            }
        });

        effective_limits = Some(match effective_limits {
            None => (anc_doc.limits, anc_display.clone()),
            Some((parent_l, parent_src)) => {
                let merged = compose_limits(
                    &parent_l,
                    &parent_src,
                    &anc_doc.limits,
                    &anc_display,
                    &mut diags,
                );
                (merged, anc_display)
            }
        });
    }

    let mut effective = spec.clone();
    if let Some((parent_p, parent_src)) = effective_perms {
        effective.permissions = compose_permissions(
            &parent_p,
            &parent_src,
            &spec.permissions,
            display,
            &mut diags,
        );
    }
    if let Some((parent_l, parent_src)) = effective_limits {
        effective.limits =
            compose_limits(&parent_l, &parent_src, &spec.limits, display, &mut diags);
    }

    Ok((effective, diags))
}

/// Expands a capability token (handling Core §4.2 aliases and `console` -> `alloc` + `io`).
pub fn canonicalize_capability(raw: &str) -> Vec<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pure" | "none" => vec!["pure"],
        "alloc" | "memory" => vec!["alloc"],
        "io" | "i/o" => vec!["io"],
        "console" => vec!["alloc", "io"],
        "clock" | "time" => vec!["clock"],
        "rng" | "random" => vec!["rng"],
        "async" => vec!["async"],
        "fs" | "filesystem" => vec!["fs"],
        "http" => vec!["http"],
        "db" | "database" => vec!["db"],
        "net" | "network" | "sockets" => vec!["net"],
        "unsafe" => vec!["unsafe"],
        "env" => vec!["env"],
        "process" => vec!["process"],
        "threads" => vec!["threads"],
        _ => Vec::new(),
    }
}

fn expand_cap_set(caps: &[String]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for raw in caps {
        let canon = canonicalize_capability(raw);
        if canon.is_empty() {
            let low = raw.trim().to_ascii_lowercase();
            if !low.is_empty() {
                set.insert(low);
            }
        } else {
            for c in canon {
                if c != "pure" {
                    set.insert(c.to_string());
                }
            }
        }
    }
    set
}

pub(crate) fn compose_permissions(
    parent: &SpecPermissions,
    parent_src: &str,
    child: &SpecPermissions,
    child_src: &str,
    diags: &mut Vec<Diagnostic>,
) -> SpecPermissions {
    let parent_denied = expand_cap_set(&parent.denied);
    let child_denied = expand_cap_set(&child.denied);
    let mut merged_denied: BTreeSet<String> = parent_denied.union(&child_denied).cloned().collect();

    if child.mode == PermissionMode::Unspecified {
        let mut inherited = parent.clone();
        inherited.denied = merged_denied.into_iter().collect();
        return inherited;
    }

    if parent.mode == PermissionMode::Unspecified {
        let mut out = child.clone();
        out.denied = merged_denied.into_iter().collect();
        return out;
    }

    let parent_allowed = expand_cap_set(&parent.capabilities);
    let child_allowed = expand_cap_set(&child.capabilities);

    match (parent.mode, child.mode) {
        (
            PermissionMode::Only | PermissionMode::Allow,
            PermissionMode::Only | PermissionMode::Allow,
        ) => {
            for cap in &child_allowed {
                if parent_denied.contains(cap) || !parent_allowed.contains(cap) {
                    diags.push(
                        Diagnostic::error(
                            "parse",
                            format!(
                                "monotonic permission violation: '{child_src}' grants capability '{cap}' which exceeds ceiling in ancestor manifest '{parent_src}'"
                            ),
                        )
                        .with_spec(child_src),
                    );
                }
            }
            let effective_caps: Vec<String> = if child_allowed.is_empty() {
                vec!["pure".to_string()]
            } else {
                child_allowed
                    .into_iter()
                    .filter(|c| !merged_denied.contains(c))
                    .collect()
            };
            let mode = if parent.mode == PermissionMode::Only || child.mode == PermissionMode::Only
            {
                PermissionMode::Only
            } else {
                PermissionMode::Allow
            };
            SpecPermissions {
                mode,
                capabilities: effective_caps,
                denied: merged_denied.into_iter().collect(),
            }
        }
        (PermissionMode::Only | PermissionMode::Allow, PermissionMode::Deny) => {
            let narrowed: Vec<String> = parent_allowed
                .into_iter()
                .filter(|c| !merged_denied.contains(c))
                .collect();
            SpecPermissions {
                mode: parent.mode,
                capabilities: if narrowed.is_empty() {
                    vec!["pure".to_string()]
                } else {
                    narrowed
                },
                denied: merged_denied.into_iter().collect(),
            }
        }
        (PermissionMode::Deny, PermissionMode::Only | PermissionMode::Allow) => {
            for cap in &child_allowed {
                if parent_denied.contains(cap) || (cap == "unsafe" && !parent.allows("unsafe")) {
                    diags.push(
                        Diagnostic::error(
                            "parse",
                            format!(
                                "monotonic permission violation: '{child_src}' grants capability '{cap}' denied by ancestor manifest '{parent_src}'"
                            ),
                        )
                        .with_spec(child_src),
                    );
                }
            }
            let mut out = child.clone();
            out.denied = merged_denied.into_iter().collect();
            out
        }
        (PermissionMode::Deny, PermissionMode::Deny) => {
            merged_denied.extend(child_denied);
            SpecPermissions {
                mode: PermissionMode::Deny,
                capabilities: Vec::new(),
                denied: merged_denied.into_iter().collect(),
            }
        }
        (PermissionMode::Unspecified, _) | (_, PermissionMode::Unspecified) => child.clone(),
    }
}

pub(crate) fn overflow_code(mode: OverflowMode) -> u8 {
    match mode {
        OverflowMode::Unbounded => 0,
        OverflowMode::Checked => 1,
        OverflowMode::Bv => 2,
        OverflowMode::Bv32 => 3,
        OverflowMode::Bv64 => 4,
    }
}

pub(crate) fn pointer_width_code(width: PointerWidth) -> u8 {
    match width {
        PointerWidth::Bits64 => 0,
        PointerWidth::Bits32 => 1,
        PointerWidth::Portable => 2,
    }
}

fn compose_limits(
    parent: &SpecLimits,
    parent_src: &str,
    child: &SpecLimits,
    child_src: &str,
    diags: &mut Vec<Diagnostic>,
) -> SpecLimits {
    let mut merged = child.clone();

    if parent.overflow_explicit {
        if child.overflow_explicit {
            if !can_tighten_overflow_mode(
                overflow_code(parent.overflow),
                overflow_code(child.overflow),
            ) {
                diags.push(
                    Diagnostic::error(
                        "parse",
                        format!(
                            "monotonic limit violation: '{child_src}' sets '- Overflow: {:?}', weakening/conflicting with '{parent_src}' ('{:?}')",
                            child.overflow, parent.overflow
                        ),
                    )
                    .with_spec(child_src),
                );
            }
        } else {
            merged.overflow = parent.overflow;
            merged.overflow_explicit = true;
        }
    }

    if parent.panic_explicit {
        if child.panic_explicit {
            if !can_tighten_panic_mode(
                parent.panic == PanicMode::Forbid,
                child.panic == PanicMode::Forbid,
            ) {
                diags.push(
                    Diagnostic::error(
                        "parse",
                        format!(
                            "monotonic limit violation: '{child_src}' weakens '- Panic: forbid' inherited from '{parent_src}'"
                        ),
                    )
                    .with_spec(child_src),
                );
            }
        } else {
            merged.panic = parent.panic;
            merged.panic_explicit = true;
        }
    }

    if parent.pointer_width_explicit {
        if child.pointer_width_explicit {
            if !can_tighten_pointer_width(
                pointer_width_code(parent.pointer_width),
                pointer_width_code(child.pointer_width),
            ) {
                diags.push(
                    Diagnostic::error(
                        "parse",
                        format!(
                            "monotonic limit violation: '{child_src}' sets '- Pointer width: {:?}', weakening/conflicting with '{parent_src}' ('{:?}')",
                            child.pointer_width, parent.pointer_width
                        ),
                    )
                    .with_spec(child_src),
                );
            }
        } else {
            merged.pointer_width = parent.pointer_width;
            merged.pointer_width_explicit = true;
        }
    }

    for (k, v) in &parent.directives {
        merged
            .directives
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    merged
}
