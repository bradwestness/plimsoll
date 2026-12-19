//! Workspace-graph receiver binding for Mermaid `sequenceDiagram` (`SPEC.md` §9.2, `#45`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::analyzer::{ParsedModule, collect_module};
use crate::manifest::{find_crate_root, find_workspace_root, is_manifest_file};
use crate::pipeline::companion_impl_path;
use crate::runner::compile::ExtraRustModule;
use crate::runner::file_has_no_std_attr;
use crate::runner::sequence_ast::{SequenceModuleProvider, normalize_ident};
use crate::runner::sim_runtime::discover_host_traits;
use crate::spec::{Diagnostic, DocumentKind, SpecDocument, SpecSequence, parse_document};

#[derive(Debug, Clone)]
struct WorkspaceCandidate {
    impl_path: Option<PathBuf>,
    display_name: String,
    exact_keys: BTreeSet<String>,
    stem_keys: BTreeSet<String>,
    document_kind: DocumentKind,
}

/// Validates all `## Sequence` / `#### Sequence` participant bindings at Stage 2 (`dependencies`).
pub(crate) fn verify_sequence_dependencies(
    spec_path: &Path,
    spec: &SpecDocument,
    display: &str,
) -> Vec<Diagnostic> {
    if spec.sequences.is_empty() {
        return Vec::new();
    }
    let candidates = discover_workspace_candidates(spec_path, spec);
    let mut diags = Vec::new();
    for (idx, seq) in spec.sequences.iter().enumerate() {
        let label = sequence_label(seq, idx);
        let declared: BTreeMap<&str, Option<&str>> = seq
            .participants
            .iter()
            .map(|p| (p.alias.as_str(), p.target.as_deref()))
            .collect();
        let receivers = extract_receiver_aliases(&seq.mermaid);
        let multi = receivers.len() >= 2;
        for receiver in &receivers {
            match declared.get(receiver.as_str()).copied().flatten() {
                Some(target) => {
                    if let Err(msg) = resolve_candidate_index(target, &candidates) {
                        diags.push(
                            Diagnostic::error(
                                "dependencies",
                                format!("Sequence '{label}': receiver '{receiver}' {msg}"),
                            )
                            .with_spec(display)
                            .with_target(receiver),
                        );
                    }
                }
                None if multi => {
                    diags.push(
                        Diagnostic::error(
                            "dependencies",
                            format!(
                                "Sequence '{label}': multi-receiver sequence requires explicit 'participant {receiver} as <workspace/module>' binding"
                            ),
                        )
                        .with_spec(display)
                        .with_target(receiver),
                    );
                }
                None => {}
            }
        }
    }
    diags
}

/// Builds the ordered list of [`SequenceModuleProvider`]s and [`ExtraRustModule`]s for Stage 8
/// sequence execution (index `0` is always the local module).
pub(super) fn resolve_sequence_providers(
    spec: &SpecDocument,
    local_module: &ParsedModule,
    spec_path: &Path,
    local_trait_names: &BTreeSet<String>,
) -> (Vec<SequenceModuleProvider>, Vec<ExtraRustModule>) {
    let candidates = discover_workspace_candidates(spec_path, spec);
    let mut providers = Vec::new();
    let mut extra_modules = Vec::new();

    if let Some(local) = candidates.first() {
        providers.push(SequenceModuleProvider {
            crate_alias: "plimsoll_target".to_string(),
            display_name: local.display_name.clone(),
            exact_keys: local.exact_keys.clone(),
            stem_keys: local.stem_keys.clone(),
            module: local_module.clone(),
            host_traits: local_trait_names.clone(),
        });
    } else {
        let (exact_keys, stem_keys) = keys_for_spec(spec_path, &spec.name, None, None);
        providers.push(SequenceModuleProvider {
            crate_alias: "plimsoll_target".to_string(),
            display_name: spec.name.clone(),
            exact_keys,
            stem_keys,
            module: local_module.clone(),
            host_traits: local_trait_names.clone(),
        });
    }

    // Collect indices of non-local candidates explicitly referenced by any sequence participant.
    let mut needed_indices = BTreeSet::new();
    for seq in &spec.sequences {
        let receivers = extract_receiver_aliases(&seq.mermaid);
        for p in &seq.participants {
            if let Some(target) = &p.target
                && receivers.iter().any(|r| r == &p.alias)
                && let Ok(idx) = resolve_candidate_index(target, &candidates)
                && idx > 0
            {
                needed_indices.insert(idx);
            }
        }
    }

    for (dep_num, idx) in needed_indices.into_iter().enumerate() {
        let cand = &candidates[idx];
        let Some(rs_path) = cand.impl_path.as_ref().filter(|p| p.is_file()) else {
            continue;
        };
        let Ok(rs_src) = std::fs::read_to_string(rs_path) else {
            continue;
        };
        let Ok(imp_syn) = syn::parse_file(&rs_src) else {
            continue;
        };
        let imp_mod = collect_module(&imp_syn);
        let imp_traits: BTreeSet<String> = discover_host_traits(&imp_syn)
            .into_iter()
            .map(|t| t.name)
            .collect();
        let crate_alias = format!("plimsoll_seq_dep_{dep_num}");
        providers.push(SequenceModuleProvider {
            crate_alias: crate_alias.clone(),
            display_name: cand.display_name.clone(),
            exact_keys: cand.exact_keys.clone(),
            stem_keys: cand.stem_keys.clone(),
            module: imp_mod,
            host_traits: imp_traits,
        });
        extra_modules.push(ExtraRustModule {
            alias: crate_alias,
            rs_src,
            has_no_std_attr: file_has_no_std_attr(&imp_syn),
        });
    }

    (providers, extra_modules)
}

/// Resolves an explicit target (`participant <Alias> as <target>`) against `providers`.
pub(crate) fn resolve_provider_by_target(
    target: &str,
    providers: &[SequenceModuleProvider],
) -> Result<usize, String> {
    let norm = normalize_module_path(target);
    let exact: Vec<usize> = providers
        .iter()
        .enumerate()
        .filter(|(_, p)| p.exact_keys.contains(&norm))
        .map(|(i, _)| i)
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    if exact.len() > 1 {
        let names: Vec<&str> = exact
            .iter()
            .map(|&i| providers[i].display_name.as_str())
            .collect();
        return Err(format!(
            "bound to '{target}' ambiguously matches multiple modules ({})",
            names.join(", ")
        ));
    }
    let stem: Vec<usize> = providers
        .iter()
        .enumerate()
        .filter(|(_, p)| p.stem_keys.contains(&norm))
        .map(|(i, _)| i)
        .collect();
    match stem.len() {
        0 => Err(format!(
            "bound to '{target}' did not resolve to any verified workspace module"
        )),
        1 => Ok(stem[0]),
        _ => {
            let names: Vec<&str> = stem
                .iter()
                .map(|&i| providers[i].display_name.as_str())
                .collect();
            Err(format!(
                "bound to '{target}' ambiguously matches multiple modules ({})",
                names.join(", ")
            ))
        }
    }
}

fn resolve_candidate_index(
    target: &str,
    candidates: &[WorkspaceCandidate],
) -> Result<usize, String> {
    let norm = normalize_module_path(target);
    let exact: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| c.exact_keys.contains(&norm))
        .map(|(i, _)| i)
        .collect();
    let matched = if exact.is_empty() {
        candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| c.stem_keys.contains(&norm))
            .map(|(i, _)| i)
            .collect()
    } else {
        exact
    };
    match matched.len() {
        0 => Err(format!(
            "bound to '{target}' did not resolve to any verified workspace module"
        )),
        1 => {
            let idx = matched[0];
            let cand = &candidates[idx];
            if cand.document_kind == DocumentKind::Interface {
                return Err(format!(
                    "bound to '{target}' resolved to abstract '## Interface' module '{}' without concrete implementation",
                    cand.display_name
                ));
            }
            if idx > 0 && !cand.impl_path.as_ref().is_some_and(|p| p.is_file()) {
                return Err(format!(
                    "bound to '{target}' has no companion Rust implementation file"
                ));
            }
            Ok(idx)
        }
        _ => {
            let names: Vec<&str> = matched
                .iter()
                .map(|&i| candidates[i].display_name.as_str())
                .collect();
            Err(format!(
                "bound to '{target}' ambiguously matches multiple workspace modules ({})",
                names.join(", ")
            ))
        }
    }
}

fn discover_workspace_candidates(spec_path: &Path, spec: &SpecDocument) -> Vec<WorkspaceCandidate> {
    let spec_canon = std::fs::canonicalize(spec_path).unwrap_or_else(|_| spec_path.to_path_buf());
    let ws_root = resolve_ws_root(&spec_canon);
    let mut candidates = Vec::new();
    let mut seen: BTreeMap<PathBuf, usize> = BTreeMap::new();

    let (mut local_exact, local_stem) =
        keys_for_spec(&spec_canon, &spec.name, Some(&ws_root), None);
    local_exact.insert("self".to_string());
    candidates.push(WorkspaceCandidate {
        impl_path: companion_impl_path(&spec_canon),
        display_name: spec.name.clone(),
        exact_keys: local_exact,
        stem_keys: local_stem,
        document_kind: spec.document_kind,
    });
    seen.insert(spec_canon.clone(), 0);

    // Register explicit Rust `## Imports` first so import aliases attach to exact_keys.
    let owner_dir = spec_canon.parent().unwrap_or_else(|| Path::new("."));
    for imp in &spec.imports {
        if !imp.path.ends_with(".rs.v.md") {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(owner_dir.join(&imp.path)) else {
            continue;
        };
        if let Some(&existing_idx) = seen.get(&canon) {
            if let Some(alias) = &imp.alias {
                candidates[existing_idx]
                    .exact_keys
                    .insert(normalize_module_path(alias));
            }
            continue;
        }
        if let Some(cand) = load_candidate(&canon, &ws_root, imp.alias.as_deref()) {
            let idx = candidates.len();
            seen.insert(canon, idx);
            candidates.push(cand);
        }
    }

    // Walk enclosing workspace root for any sibling `*.rs.v.md` modules bound by module path.
    for entry in WalkDir::new(&ws_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            !matches!(
                e.file_name().to_str(),
                Some("target" | ".git" | ".plimsoll-cache" | "node_modules")
            )
        })
        .flatten()
    {
        let path = entry.path();
        if !path.is_file() || is_manifest_file(path) {
            continue;
        }
        if !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".rs.v.md"))
        {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(path) else {
            continue;
        };
        if seen.contains_key(&canon) {
            continue;
        }
        if let Some(cand) = load_candidate(&canon, &ws_root, None) {
            let idx = candidates.len();
            seen.insert(canon, idx);
            candidates.push(cand);
        }
    }

    candidates
}

fn load_candidate(
    spec_canon: &Path,
    ws_root: &Path,
    explicit_alias: Option<&str>,
) -> Option<WorkspaceCandidate> {
    let text = std::fs::read_to_string(spec_canon).ok()?;
    let doc = parse_document(&text, None).spec?;
    let (exact_keys, stem_keys) =
        keys_for_spec(spec_canon, &doc.name, Some(ws_root), explicit_alias);
    Some(WorkspaceCandidate {
        impl_path: companion_impl_path(spec_canon),
        display_name: explicit_alias.map_or_else(|| doc.name.clone(), ToString::to_string),
        exact_keys,
        stem_keys,
        document_kind: doc.document_kind,
    })
}

fn keys_for_spec(
    spec_path: &Path,
    spec_name: &str,
    ws_root: Option<&Path>,
    explicit_alias: Option<&str>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut exact = BTreeSet::new();
    let mut stem = BTreeSet::new();
    if let Some(a) = explicit_alias {
        exact.insert(normalize_module_path(a));
    }
    let norm_name = normalize_module_path(spec_name);
    if !norm_name.is_empty() {
        exact.insert(norm_name);
    }
    if let Some(root) = ws_root
        && let Ok(rel) = spec_path.strip_prefix(root)
    {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if let Some(stripped) = rel_str.strip_suffix(".rs.v.md") {
            let norm_rel = normalize_module_path(stripped);
            if !norm_rel.is_empty() {
                exact.insert(norm_rel.clone());
            }
            if let Some(after_src) = norm_rel.strip_prefix("src/") {
                exact.insert(after_src.to_string());
            }
        }
    }
    if let Some(name) = spec_path.file_name().and_then(|n| n.to_str())
        && let Some(s) = name.strip_suffix(".rs.v.md")
    {
        let norm_stem = normalize_ident(s);
        if !norm_stem.is_empty() {
            stem.insert(norm_stem);
        }
    }
    (exact, stem)
}

fn resolve_ws_root(spec_canon: &Path) -> PathBuf {
    let dir = spec_canon.parent().unwrap_or_else(|| Path::new("."));
    if let Some(ws) = find_workspace_root(dir) {
        return std::fs::canonicalize(&ws).unwrap_or(ws);
    }
    if let Some(cr) = find_crate_root(spec_canon) {
        return std::fs::canonicalize(&cr).unwrap_or(cr);
    }
    dir.to_path_buf()
}

/// Extracts all distinct receiver participant aliases (`A->>B: ...` -> `B`) in declaration order.
pub(crate) fn extract_receiver_aliases(mermaid: &str) -> Vec<String> {
    let mut receivers = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in mermaid.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("%%") || line.contains("-->>") {
            continue;
        }
        if let Some((_, rhs)) = line.split_once("->>")
            && let Some((to_raw, _)) = rhs.split_once(':')
        {
            let to = to_raw.trim();
            if !to.is_empty() && seen.insert(to.to_string()) {
                receivers.push(to.to_string());
            }
        }
    }
    receivers
}

/// Normalizes a workspace/module path (`a-b/C_D` -> `a_b/c_d`).
pub(crate) fn normalize_module_path(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_matches('/')
        .split('/')
        .map(normalize_ident)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

fn sequence_label(seq: &SpecSequence, idx: usize) -> String {
    if seq.label.trim().is_empty() {
        format!("sequence#{}", idx + 1)
    } else {
        seq.label.trim().to_string()
    }
}
