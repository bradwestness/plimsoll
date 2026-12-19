//! `## Dependencies` capability and `Cargo.toml` / `Cargo.lock` dependency-ceiling auditor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::manifest::compose::canonicalize_capability;
use crate::manifest::toml_mini::{
    CargoManifestInfo, parse_cargo_lock_checked, parse_cargo_toml, transitive_closure,
};
use crate::spec::{Diagnostic, SpecDocument, SpecPermissions};

#[derive(Debug, Default)]
struct DependencyPolicy {
    mode: Option<DepPolicyMode>,
    only_none: bool,
    allowed: BTreeMap<String, Vec<String>>,
    denied: BTreeSet<String>,
    forbid_undeclared_transitive: bool,
    transitive_explicit: bool,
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
        let msg = format!(
            "crate manifest '{display}' declares '## Dependencies' but no Cargo.toml was found in '{}'",
            crate_dir.display()
        );
        diags.push(Diagnostic::error("dependencies", msg).with_spec(display));
        return Ok(());
    };
    if let Some(err) = &cargo.parse_error {
        let msg = format!(
            "failed to parse Cargo.toml in '{}': {err}",
            crate_dir.display()
        );
        diags.push(Diagnostic::error("dependencies", msg).with_spec(display));
        return Ok(());
    }

    let abs_dir = normalize_dir(crate_dir);
    let Some(runtime_deps) = resolve_effective_runtime_deps(&abs_dir, cargo, display, diags)?
    else {
        return Ok(());
    };
    check_direct_runtime_deps(&policy, &runtime_deps, display, diags);
    crate::manifest::crate_audit::check_local_path_dep_manifests(
        &abs_dir,
        &policy.allowed,
        perms,
        display,
        diags,
    )?;
    check_transitive_lockfile_deps(&abs_dir, &policy, &runtime_deps, display, diags)?;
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

fn normalize_dir(dir: &Path) -> PathBuf {
    let base = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    std::fs::canonicalize(base)
        .or_else(|_| std::env::current_dir().map(|cwd| cwd.join(base)))
        .unwrap_or_else(|_| base.to_path_buf())
}

fn norm_crate_name(name: &str) -> String {
    name.trim().replace('-', "_").to_ascii_lowercase()
}

fn resolve_effective_runtime_deps(
    crate_dir: &Path,
    cargo: &CargoManifestInfo,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<Option<BTreeSet<String>>, PlimsollError> {
    if cargo.workspace_runtime_deps.is_empty() {
        return Ok(Some(cargo.runtime_deps.clone()));
    }
    let mut ws_pkg_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &cargo.workspace_dep_packages {
        ws_pkg_map.insert(norm_crate_name(k), v.clone());
    }
    let mut cur = crate_dir.parent();
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate)?;
            let ws = parse_cargo_toml(&text);
            if let Some(err) = &ws.parse_error {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "failed to parse workspace Cargo.toml '{}' (fail-closed): {err}",
                            candidate.display()
                        ),
                    )
                    .with_spec(display),
                );
                return Ok(None);
            }
            if ws.has_workspace {
                for (k, v) in &ws.workspace_dep_packages {
                    ws_pkg_map
                        .entry(norm_crate_name(k))
                        .or_insert_with(|| v.clone());
                }
                break;
            }
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    let mut resolved = cargo.non_workspace_runtime_deps.clone();
    for (alias_norm, pkg_name) in &cargo.workspace_runtime_deps {
        let key = norm_crate_name(alias_norm);
        resolved.insert(ws_pkg_map.get(&key).unwrap_or(pkg_name).clone());
    }
    Ok(Some(resolved))
}

fn check_direct_runtime_deps(
    policy: &DependencyPolicy,
    runtime_deps: &BTreeSet<String>,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    for dep in runtime_deps {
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
    runtime_deps: &BTreeSet<String>,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), PlimsollError> {
    let Some(lock_path) = locate_cargo_lock(crate_dir) else {
        if policy.forbid_undeclared_transitive {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    "'- Transitive: forbid' requires a Cargo.lock file to audit transitive dependencies (fail-closed)",
                )
                .with_spec(display),
            );
        }
        return Ok(());
    };
    let lock_text = std::fs::read_to_string(&lock_path)?;
    let needs_complete_lock = policy.forbid_undeclared_transitive || !policy.denied.is_empty();
    let graph = match parse_cargo_lock_checked(&lock_text) {
        Ok(g) => g,
        Err(err) => {
            if needs_complete_lock {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "failed to parse Cargo.lock '{}' (fail-closed): {err}",
                            lock_path.display()
                        ),
                    )
                    .with_spec(display),
                );
            }
            return Ok(());
        }
    };
    let direct_norm: BTreeSet<String> = runtime_deps.iter().map(|d| norm_crate_name(d)).collect();
    let norm_graph: BTreeMap<String, BTreeSet<String>> = graph
        .into_iter()
        .map(|(k, v)| {
            (
                norm_crate_name(&k),
                v.into_iter().map(|c| norm_crate_name(&c)).collect(),
            )
        })
        .collect();
    if needs_complete_lock {
        for dep in &direct_norm {
            if !norm_graph.contains_key(dep) {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "direct runtime dependency '{dep}' is missing from Cargo.lock '{}' (empty or stale lockfile; fail-closed)",
                            lock_path.display()
                        ),
                    )
                    .with_spec(display)
                    .with_target(dep),
                );
            }
        }
    }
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
    if policy.only_none && !policy.allowed.is_empty() {
        return Err(
            "cannot declare dependencies alongside '- Only: none' in '## Dependencies'".to_string(),
        );
    }
    if policy.mode.is_none() && !policy.allowed.is_empty() {
        policy.mode = Some(DepPolicyMode::Only);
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
            if item == "none" {
                policy.only_none = true;
            } else {
                policy.allowed.entry(norm_crate_name(&item)).or_default();
            }
        }
        if policy.only_none && !policy.allowed.is_empty() {
            return Err(
                "cannot mix 'none' with crate names under '- Only:' in '## Dependencies'"
                    .to_string(),
            );
        }
        return Ok(());
    }
    if let Some(rest) = body.strip_prefix("Allow:") {
        if policy.mode == Some(DepPolicyMode::Only) {
            return Err(
                "cannot mix '- Only:' and '- Allow:' directives in '## Dependencies'".to_string(),
            );
        }
        policy.mode = Some(DepPolicyMode::Allow);
        let entries = split_dep_list(rest);
        if entries.is_empty() {
            return Err("'- Allow:' in '## Dependencies' cannot be empty".to_string());
        }
        for item in entries {
            policy.allowed.entry(norm_crate_name(&item)).or_default();
        }
        return Ok(());
    }
    if let Some(rest) = body.strip_prefix("Deny:") {
        if policy.mode.is_none() {
            policy.mode = Some(DepPolicyMode::Deny);
        }
        let entries = split_dep_list(rest);
        if entries.is_empty() {
            return Err("'- Deny:' in '## Dependencies' cannot be empty".to_string());
        }
        for item in entries {
            policy.denied.insert(norm_crate_name(&item));
        }
        return Ok(());
    }
    if let Some(rest) = body.strip_prefix("Transitive:") {
        if policy.transitive_explicit {
            return Err("duplicate '- Transitive:' directive in '## Dependencies'".to_string());
        }
        match rest.trim().trim_matches('`').to_ascii_lowercase().as_str() {
            "forbid" => policy.forbid_undeclared_transitive = true,
            "allow" => policy.forbid_undeclared_transitive = false,
            other => {
                return Err(format!(
                    "invalid '- Transitive: {other}' in '## Dependencies'; expected 'forbid' or 'allow'"
                ));
            }
        }
        policy.transitive_explicit = true;
        return Ok(());
    }
    if let Some((lhs, rhs)) = body.split_once(':') {
        return apply_crate_cap_bullet(policy, body, lhs, rhs);
    }
    Err(format!(
        "unsupported '## Dependencies' directive '- {body}'"
    ))
}

fn apply_crate_cap_bullet(
    policy: &mut DependencyPolicy,
    body: &str,
    lhs: &str,
    rhs: &str,
) -> Result<(), String> {
    let lhs_trim = lhs.trim();
    let is_quoted = lhs_trim.starts_with('`') && lhs_trim.ends_with('`');
    let crate_name = lhs_trim.trim_matches('`').trim();
    if crate_name.is_empty() {
        return Err(format!("malformed '## Dependencies' bullet '- {body}'"));
    }
    if !is_quoted
        && (matches!(
            crate_name.to_ascii_lowercase().as_str(),
            "allows" | "denies" | "forbid" | "forbids" | "only" | "allow" | "deny" | "transitive"
        ) || crate_name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase()))
    {
        return Err(format!(
            "unrecognized or removed '## Dependencies' directive '- {body}'"
        ));
    }
    if policy.only_none {
        return Err(format!(
            "cannot declare dependency '{crate_name}' alongside '- Only: none'"
        ));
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
    Ok(())
}

fn split_dep_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_matches('`').trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
