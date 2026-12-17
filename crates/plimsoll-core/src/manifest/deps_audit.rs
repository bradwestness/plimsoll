//! `## Dependencies` capability and `Cargo.toml` / `Cargo.lock` dependency-ceiling auditor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::manifest::compose::canonicalize_capability;
use crate::manifest::toml_mini::{CargoManifestInfo, parse_cargo_lock, transitive_closure};
use crate::spec::{Diagnostic, SpecDocument, SpecPermissions};

#[derive(Debug, Default)]
struct DependencyPolicy {
    mode: Option<DepPolicyMode>,
    only_none: bool,
    allowed: BTreeMap<String, Vec<String>>,
    denied: BTreeSet<String>,
    forbid_undeclared_transitive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DepPolicyMode {
    Only,
    Allow,
    Deny,
}

/// Locates the `## Dependencies` profile section inside `spec`, if present.
pub fn find_dependencies_section(spec: &SpecDocument) -> Option<&Vec<String>> {
    spec.profile_sections
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("dependencies"))
        .map(|(_, v)| v)
}

/// Audits `## Dependencies` rules against `Cargo.toml` and `Cargo.lock` (`stage = "dependencies"`).
pub fn audit_dependencies_section(
    crate_dir: &Path,
    cargo_info: Option<&CargoManifestInfo>,
    perms: &SpecPermissions,
    lines: &[String],
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let policy = match parse_dependency_policy(lines) {
        Ok(p) => p,
        Err(msg) => {
            diags.push(Diagnostic::error("dependencies", msg).with_spec(display));
            return Ok(());
        }
    };

    check_dep_capability_ceilings(&policy, perms, display, diags);

    let Some(cargo) = cargo_info else {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "crate manifest '{display}' declares '## Dependencies' but no Cargo.toml was found in '{}'",
                    crate_dir.display()
                ),
            )
            .with_spec(display),
        );
        return Ok(());
    };

    check_direct_runtime_deps(&policy, cargo, display, diags);
    check_transitive_lockfile_deps(crate_dir, &policy, cargo, display, diags)?;
    Ok(())
}

fn check_dep_capability_ceilings(
    policy: &DependencyPolicy,
    perms: &SpecPermissions,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    for (crate_name, dep_caps) in &policy.allowed {
        for raw_cap in dep_caps {
            let expanded = canonicalize_capability(raw_cap);
            if expanded.is_empty() {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "unknown capability '{raw_cap}' declared for dependency '{crate_name}'"
                        ),
                    )
                    .with_spec(display)
                    .with_target(crate_name),
                );
                continue;
            }
            for cap in expanded {
                if cap != "pure" && !perms.allows(cap) {
                    diags.push(
                        Diagnostic::error(
                            "dependencies",
                            format!(
                                "dependency '{crate_name}' declares capability '{cap}' which exceeds crate '## Permissions' ceiling"
                            ),
                        )
                        .with_spec(display)
                        .with_target(crate_name),
                    );
                }
            }
        }
    }
}

fn norm_crate_name(name: &str) -> String {
    name.trim().replace('-', "_").to_ascii_lowercase()
}

fn check_direct_runtime_deps(
    policy: &DependencyPolicy,
    cargo: &CargoManifestInfo,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    for dep in &cargo.runtime_deps {
        let norm = norm_crate_name(dep);
        if policy.denied.contains(&norm) {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "forbidden runtime dependency '{dep}' in Cargo.toml (denied by '## Dependencies')"
                    ),
                )
                .with_spec(display)
                .with_target(dep),
            );
        } else if policy.mode == Some(DepPolicyMode::Only) && !policy.allowed.contains_key(&norm) {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "undeclared runtime dependency '{dep}' in Cargo.toml (not permitted under '- Only:')"
                    ),
                )
                .with_spec(display)
                .with_target(dep),
            );
        }
    }
}

fn check_transitive_lockfile_deps(
    crate_dir: &Path,
    policy: &DependencyPolicy,
    cargo: &CargoManifestInfo,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let Some(lock_path) = locate_cargo_lock(crate_dir) else {
        return Ok(());
    };
    let lock_text = std::fs::read_to_string(&lock_path)?;
    let graph = parse_cargo_lock(&lock_text);
    let direct_norm: BTreeSet<String> = cargo
        .runtime_deps
        .iter()
        .map(|d| norm_crate_name(d))
        .collect();
    let norm_graph: BTreeMap<String, BTreeSet<String>> = graph
        .into_iter()
        .map(|(k, v)| {
            (
                norm_crate_name(&k),
                v.into_iter().map(|c| norm_crate_name(&c)).collect(),
            )
        })
        .collect();
    let closure = transitive_closure(&direct_norm, &norm_graph);
    for pkg in closure {
        if direct_norm.contains(&pkg) {
            continue;
        }
        if policy.denied.contains(&pkg) {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!("forbidden transitive runtime dependency '{pkg}' found in Cargo.lock"),
                )
                .with_spec(display)
                .with_target(&pkg),
            );
        } else if policy.forbid_undeclared_transitive && !policy.allowed.contains_key(&pkg) {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "undeclared transitive runtime dependency '{pkg}' found in Cargo.lock (forbidden by '- Transitive: forbid')"
                    ),
                )
                .with_spec(display)
                .with_target(&pkg),
            );
        }
    }
    Ok(())
}

fn locate_cargo_lock(crate_dir: &Path) -> Option<PathBuf> {
    let mut cur = Some(crate_dir);
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    None
}

fn parse_dependency_policy(lines: &[String]) -> Result<DependencyPolicy, String> {
    let mut policy = DependencyPolicy::default();
    for raw in lines {
        let Some(body) = raw.strip_prefix("- ").map(str::trim) else {
            continue;
        };
        apply_dependency_bullet(&mut policy, body)?;
    }
    Ok(policy)
}

fn apply_dependency_bullet(policy: &mut DependencyPolicy, body: &str) -> Result<(), String> {
    if let Some(rest) = body.strip_prefix("Only:") {
        if policy.mode == Some(DepPolicyMode::Only) {
            return Err("duplicate '- Only:' directive in '## Dependencies'".to_string());
        }
        if policy.mode == Some(DepPolicyMode::Allow) {
            return Err(
                "cannot mix '- Only:' and '- Allow:' directives in '## Dependencies'".to_string(),
            );
        }
        policy.mode = Some(DepPolicyMode::Only);
        let entries = split_dep_list(rest);
        if entries.is_empty() {
            return Err("'- Only:' in '## Dependencies' cannot be empty".to_string());
        }
        for item in entries {
            if matches!(item.as_str(), "none" | "pure") {
                policy.only_none = true;
            } else {
                policy.allowed.entry(norm_crate_name(&item)).or_default();
            }
        }
        return Ok(());
    }
    if let Some(rest) = body
        .strip_prefix("Allow:")
        .or_else(|| body.strip_prefix("Allows:"))
    {
        if policy.mode == Some(DepPolicyMode::Only) {
            return Err(
                "cannot mix '- Only:' and '- Allow:' directives in '## Dependencies'".to_string(),
            );
        }
        policy.mode = Some(DepPolicyMode::Allow);
        for item in split_dep_list(rest) {
            policy.allowed.entry(norm_crate_name(&item)).or_default();
        }
        return Ok(());
    }
    if let Some(rest) = body
        .strip_prefix("Deny:")
        .or_else(|| body.strip_prefix("Denies:"))
        .or_else(|| body.strip_prefix("Forbid:"))
        .or_else(|| body.strip_prefix("Forbids:"))
    {
        if policy.mode.is_none() {
            policy.mode = Some(DepPolicyMode::Deny);
        }
        for item in split_dep_list(rest) {
            policy.denied.insert(norm_crate_name(&item));
        }
        return Ok(());
    }
    if let Some(rest) = body.strip_prefix("Transitive:") {
        match rest.trim().trim_matches('`').to_ascii_lowercase().as_str() {
            "forbid" | "deny" => policy.forbid_undeclared_transitive = true,
            "allow" => policy.forbid_undeclared_transitive = false,
            other => {
                return Err(format!(
                    "invalid '- Transitive: {other}' in '## Dependencies'; expected 'forbid' or 'allow'"
                ));
            }
        }
        return Ok(());
    }
    if let Some((lhs, rhs)) = body.split_once(':') {
        let crate_name = lhs.trim().trim_matches('`').trim();
        if crate_name.is_empty() {
            return Err(format!("malformed '## Dependencies' bullet '- {body}'"));
        }
        if policy.only_none {
            return Err(format!(
                "cannot declare dependency '{crate_name}' alongside '- Only: none'"
            ));
        }
        if policy.mode.is_none() {
            policy.mode = Some(DepPolicyMode::Only);
        }
        let caps = split_dep_list(rhs);
        if caps.is_empty() {
            return Err(format!(
                "dependency '{crate_name}' must declare at least one capability"
            ));
        }
        policy
            .allowed
            .entry(norm_crate_name(crate_name))
            .or_default()
            .extend(caps);
        return Ok(());
    }
    Err(format!(
        "unsupported '## Dependencies' directive '- {body}'"
    ))
}

fn split_dep_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_matches('`').trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
