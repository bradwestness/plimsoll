//! Closed-world Mermaid `## Topology` verification against `## Imports` & Rust deps (`SPEC.md` §9.3, stage 2).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::manifest::digests::parse_foreign_spec_meta;
use crate::manifest::imports::{CeilingContext, check_within_ceiling};
use crate::manifest::topology_parse::detect_topology_cycle;
pub use crate::manifest::topology_parse::{TopologyEdge, TopologyGraph, parse_mermaid_topology};
use crate::manifest::{
    compose_with_ancestors, find_crate_root, is_manifest_file, resolve_local_path_deps,
};
use crate::smt::imports::{collect_module_refs, resolve_module_spec_path};
use crate::spec::{
    Diagnostic, DocumentKind, PermissionMode, SpecDocument, SpecPermissions, parse_document,
};

#[derive(Debug, Clone)]
struct ActualDep {
    label: String,
    aliases: BTreeSet<String>,
    permissions: Option<SpecPermissions>,
}

/// Validates `spec.topology` at `stage = "dependencies"` (`SPEC.md` §9.3 & §12).
pub fn verify_topology(
    spec_path: &Path,
    impl_path: Option<&Path>,
    spec: &SpecDocument,
    display: &str,
) -> Result<Vec<Diagnostic>, crate::PlimsollError> {
    let Some(mermaid) = &spec.topology else {
        return Ok(Vec::new());
    };
    let mut diags = Vec::new();
    let graph = match parse_mermaid_topology(mermaid) {
        Ok(g) => g,
        Err(msg) => {
            diags.push(Diagnostic::error("dependencies", msg).with_spec(display));
            return Ok(diags);
        }
    };

    if let Some(cycle_path) = detect_topology_cycle(&graph.edges) {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "cyclic dependency detected in '## Topology': {}",
                    cycle_path.join(" -> ")
                ),
            )
            .with_spec(display),
        );
    }

    for edge in &graph.edges {
        for cap in &edge.capabilities {
            if cap != "pure" && !spec.permissions.allows(cap) {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "'## Topology' edge '{} -> {}' uses forbidden capability '{cap}' not allowed by '## Permissions'",
                            edge.from, edge.to
                        ),
                    )
                    .with_spec(display),
                );
            }
        }
    }

    if spec.document_kind == DocumentKind::Manifest {
        verify_manifest_topology(spec_path, spec, &graph, display, &mut diags);
    } else {
        verify_leaf_topology(spec_path, impl_path, spec, &graph, display, &mut diags);
    }

    Ok(diags)
}

fn verify_leaf_topology(
    spec_path: &Path,
    impl_path: Option<&Path>,
    spec: &SpecDocument,
    graph: &TopologyGraph,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let self_aliases = spec_node_aliases(spec_path, &spec.name);
    let actual_deps = collect_actual_deps(spec_path, impl_path, spec);

    for dep in &actual_deps {
        let matching: Vec<&TopologyEdge> = graph
            .edges
            .iter()
            .filter(|e| matches_any(&e.from, &self_aliases) && matches_any(&e.to, &dep.aliases))
            .collect();
        if matching.is_empty() {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "missing '## Topology' edge from '{}' to dependency '{}'",
                        spec.name, dep.label
                    ),
                )
                .with_spec(display),
            );
            continue;
        }
        if let Some(dep_perms) = &dep.permissions {
            for edge in matching {
                check_edge_caps_cover_target(edge, dep_perms, &dep.label, display, diags);
            }
        }
    }

    for edge in &graph.edges {
        if matches_any(&edge.from, &self_aliases)
            && !actual_deps
                .iter()
                .any(|dep| matches_any(&edge.to, &dep.aliases))
        {
            diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "undeclared '## Topology' edge '{} -> {}' does not match any '## Imports' or Rust module dependency",
                        edge.from, edge.to
                    ),
                )
                .with_spec(display),
            );
        }
    }
}

fn verify_manifest_topology(
    manifest_path: &Path,
    manifest_spec: &SpecDocument,
    graph: &TopologyGraph,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(dir) = manifest_path.parent() else {
        return;
    };
    let mut dir_specs: Vec<(PathBuf, SpecDocument, BTreeSet<String>)> = Vec::new();
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !matches!(
                    e.file_name().to_str().unwrap_or(""),
                    "target" | ".git" | ".plimsoll-cache" | "node_modules"
                )
        })
        .flatten()
    {
        let p = entry.path();
        if !entry.file_type().is_file()
            || !p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".rs.v.md"))
            || is_manifest_file(p)
        {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(p)
            && let Some(raw) = parse_document(&text, None).spec
            && let Ok((composed, comp_diags)) = compose_with_ancestors(p, &raw, display)
            && comp_diags.is_empty()
        {
            let aliases = spec_node_aliases(p, &composed.name);
            dir_specs.push((p.to_path_buf(), composed, aliases));
        }
    }

    for edge in &graph.edges {
        for (_, child_spec, aliases) in &dir_specs {
            if matches_any(&edge.to, aliases) {
                check_edge_caps_cover_target(
                    edge,
                    &child_spec.permissions,
                    &child_spec.name,
                    display,
                    diags,
                );
            }
        }
    }

    for (child_path, child_spec, child_aliases) in &dir_specs {
        let impl_p = crate::pipeline::companion_impl_path(child_path);
        let deps = collect_actual_deps(child_path, impl_p.as_deref(), child_spec);
        for dep in &deps {
            let has_edge = graph
                .edges
                .iter()
                .any(|e| matches_any(&e.from, child_aliases) && matches_any(&e.to, &dep.aliases));
            if !has_edge {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "missing '## Topology' edge from '{}' to dependency '{}'",
                            child_spec.name, dep.label
                        ),
                    )
                    .with_spec(display),
                );
            }
        }
    }

    if !manifest_spec.imports.is_empty() {
        let self_aliases = spec_node_aliases(manifest_path, &manifest_spec.name);
        let deps = collect_actual_deps(manifest_path, None, manifest_spec);
        for dep in &deps {
            let has_edge = graph
                .edges
                .iter()
                .any(|e| matches_any(&e.from, &self_aliases) && matches_any(&e.to, &dep.aliases));
            if !has_edge {
                diags.push(
                    Diagnostic::error(
                        "dependencies",
                        format!(
                            "missing '## Topology' edge from '{}' to imported dependency '{}'",
                            manifest_spec.name, dep.label
                        ),
                    )
                    .with_spec(display),
                );
            }
        }
    }
}

fn check_edge_caps_cover_target(
    edge: &TopologyEdge,
    target_perms: &SpecPermissions,
    target_label: &str,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    if edge.capabilities.is_empty() {
        return;
    }
    let edge_ceiling = SpecPermissions {
        mode: PermissionMode::Only,
        capabilities: edge.capabilities.clone(),
        denied: Vec::new(),
    };
    let ctx = CeilingContext {
        stage: "dependencies",
        subject: "'## Topology' target",
        display,
        target: None,
        line: 1,
    };
    let edge_label = format!("{} -> {}", edge.from, edge.to);
    check_within_ceiling(
        &edge_ceiling,
        &edge_label,
        target_perms,
        target_label,
        &ctx,
        diags,
    );
}

fn collect_actual_deps(
    spec_path: &Path,
    impl_path: Option<&Path>,
    spec: &SpecDocument,
) -> Vec<ActualDep> {
    let mut deps = Vec::new();
    let owner_dir = spec_path.parent().unwrap_or_else(|| Path::new("."));
    let self_canon = std::fs::canonicalize(spec_path).unwrap_or_else(|_| spec_path.to_path_buf());
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    seen_paths.insert(self_canon);

    for imp in &spec.imports {
        let candidate = owner_dir.join(&imp.path);
        let canon = std::fs::canonicalize(&candidate).unwrap_or(candidate);
        seen_paths.insert(canon.clone());
        let mut aliases = BTreeSet::new();
        if let Some(a) = &imp.alias {
            insert_norm(&mut aliases, a);
        }
        if let Some(stem) = spec_stem(&canon) {
            insert_norm(&mut aliases, &stem);
        }
        let permissions = read_dep_meta(&canon, &imp.path, &mut aliases);
        let label = imp.alias.clone().unwrap_or_else(|| imp.path.clone());
        deps.push(ActualDep {
            label,
            aliases,
            permissions,
        });
    }

    collect_rust_module_deps(spec_path, impl_path, &mut seen_paths, &mut deps);
    deps
}

fn read_dep_meta(
    canon: &Path,
    raw_path: &str,
    aliases: &mut BTreeSet<String>,
) -> Option<SpecPermissions> {
    let text = std::fs::read_to_string(canon).ok()?;
    if raw_path.ends_with(".rs.v.md") {
        let raw = parse_document(&text, None).spec?;
        aliases.extend(spec_node_aliases(canon, &raw.name));
        let (composed, comp_diags) = compose_with_ancestors(canon, &raw, "").ok()?;
        comp_diags.is_empty().then_some(composed.permissions)
    } else {
        if let Some(h1) = extract_h1_title(&text) {
            aliases.extend(spec_node_aliases(canon, &h1));
        }
        parse_foreign_spec_meta(&text).ok().map(|m| m.permissions)
    }
}

fn collect_rust_module_deps(
    spec_path: &Path,
    impl_path: Option<&Path>,
    seen_paths: &mut BTreeSet<PathBuf>,
    deps: &mut Vec<ActualDep>,
) {
    let Some(rs_path) = impl_path.filter(|p| p.is_file()) else {
        return;
    };
    let Ok(rs_src) = std::fs::read_to_string(rs_path) else {
        return;
    };
    let Ok(syn_file) = syn::parse_file(&rs_src) else {
        return;
    };
    let crate_root = find_crate_root(spec_path);
    let path_deps = crate_root
        .as_deref()
        .map(resolve_local_path_deps)
        .unwrap_or_default();
    let refs = collect_module_refs(&syn_file);
    let mut seen_mod_keys: BTreeSet<String> = BTreeSet::new();
    for segs in refs
        .items
        .iter()
        .map(|r| &r.mod_segments)
        .chain(refs.modules.iter().map(|r| &r.mod_segments))
    {
        if let Some((mod_key, target_spec_path)) =
            resolve_module_spec_path(segs, spec_path, crate_root.as_deref(), &path_deps)
        {
            let target_canon = std::fs::canonicalize(&target_spec_path)
                .unwrap_or_else(|_| target_spec_path.clone());
            if !seen_paths.insert(target_canon.clone()) {
                continue;
            }
            let mut aliases = BTreeSet::new();
            insert_norm(&mut aliases, &mod_key);
            if let Some(last) = segs.last() {
                insert_norm(&mut aliases, last);
            }
            let permissions = read_dep_meta(&target_canon, ".rs.v.md", &mut aliases);
            deps.push(ActualDep {
                label: mod_key,
                aliases,
                permissions,
            });
        } else if let Some(first) = segs.first()
            && matches!(first.as_str(), "crate" | "super")
            && let Some(mod_seg) = segs.get(1)
            && seen_mod_keys.insert(mod_seg.clone())
            && !deps
                .iter()
                .any(|d| d.aliases.contains(&normalize_node(mod_seg)))
        {
            let mut aliases = BTreeSet::new();
            insert_norm(&mut aliases, mod_seg);
            insert_norm(&mut aliases, &segs.join("::"));
            deps.push(ActualDep {
                label: mod_seg.clone(),
                aliases,
                permissions: None,
            });
        }
    }
}

fn spec_node_aliases(path: &Path, spec_name: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    insert_norm(&mut set, spec_name);
    if let Some(last) = spec_name.rsplit('/').next() {
        insert_norm(&mut set, last);
    }
    if let Some(stem) = spec_stem(path) {
        insert_norm(&mut set, &stem);
    }
    set
}

fn spec_stem(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    for suffix in [
        ".rs.v.md",
        ".cs.v.md",
        ".wasm.v.md",
        ".trn.v.md",
        ".py.v.md",
        ".go.v.md",
        ".ts.v.md",
        ".js.v.md",
        ".v.md",
    ] {
        if let Some(stem) = name.strip_suffix(suffix) {
            return Some(stem.to_string());
        }
    }
    None
}

fn extract_h1_title(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("# ").map(|t| t.trim().to_string()))
}

fn normalize_node(name: &str) -> String {
    name.trim().replace('-', "_").to_ascii_lowercase()
}

fn insert_norm(set: &mut BTreeSet<String>, raw: &str) {
    let norm = normalize_node(raw);
    if !norm.is_empty() {
        set.insert(norm);
    }
}

fn matches_any(node: &str, aliases: &BTreeSet<String>) -> bool {
    aliases.contains(&normalize_node(node))
}
