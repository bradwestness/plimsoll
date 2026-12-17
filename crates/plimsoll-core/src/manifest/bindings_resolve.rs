//! Target resolution, policy subtyping checks, and method lookup helpers for `## Bindings`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::CollectedFn;
use crate::limits::{can_tighten_overflow_mode, can_tighten_panic_mode, can_tighten_pointer_width};
use crate::manifest::compose::{discover_ancestor_manifests, overflow_code, pointer_width_code};
use crate::manifest::imports::{CeilingContext, check_within_ceiling};
use crate::manifest::{find_crate_root, find_workspace_root, resolve_local_path_deps};
use crate::pipeline::discover_specs;
use crate::spec::{
    Diagnostic, PanicMode, SpecBinding, SpecConstant, SpecDocument, SpecLimits, SpecPermissions,
    parse_document,
};

/// Returns `true` if `caller_spec_path` or any of its ancestor manifests binds `iface_canon`
/// inside a `## Bindings` section (`SPEC.md` §10.3 Rule 4).
pub fn is_interface_bound_by_ancestors(
    caller_spec_path: &Path,
    iface_canon: &Path,
) -> Result<bool, PlimsollError> {
    let mut candidates = discover_ancestor_manifests(caller_spec_path);
    candidates.push(caller_spec_path.to_path_buf());

    for spec_path in candidates {
        let Ok(text) = std::fs::read_to_string(&spec_path) else {
            continue;
        };
        let parsed = parse_document(&text, None);
        let Some(doc) = parsed.spec else {
            continue;
        };
        for binding in &doc.bindings {
            if let Some(resolved) = resolve_spec_ref(&spec_path, &binding.interface) {
                let canon = std::fs::canonicalize(&resolved).unwrap_or(resolved);
                if canon == iface_canon {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Checks monotonic permissions and limits subtyping (`impl` must stay within `iface` ceilings),
/// returning the effective narrowed permission ceiling.
pub(crate) fn check_subtyping_policy(
    iface_spec: &SpecDocument,
    impl_spec: &SpecDocument,
    binding: &SpecBinding,
    owner_display: &str,
    diags: &mut Vec<Diagnostic>,
) -> SpecPermissions {
    let ctx = CeilingContext {
        stage: "capabilities",
        subject: "bound implementation",
        display: owner_display,
        target: Some(&binding.implementation),
        line: binding.line,
    };
    let effective = check_within_ceiling(
        &iface_spec.permissions,
        &binding.interface,
        &impl_spec.permissions,
        &binding.implementation,
        &ctx,
        diags,
    );
    check_subtyping_limits(
        &iface_spec.limits,
        &impl_spec.limits,
        binding,
        owner_display,
        diags,
    );
    effective
}

/// Records `stage = "dependencies"` errors for any unbound interfaces referenced by a bound impl.
pub(crate) fn report_unbound_interfaces(
    unbound: &[String],
    binding: &SpecBinding,
    display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    for iface in unbound {
        diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "unbound interface '{iface}' referenced by bound implementation '{}' (bind it in an ancestor manifest's '## Bindings' section)",
                    binding.implementation
                ),
            )
            .with_spec(display)
            .with_target(iface)
            .with_line(binding.line),
        );
    }
}

fn check_subtyping_limits(
    iface_limits: &SpecLimits,
    impl_limits: &SpecLimits,
    binding: &SpecBinding,
    owner_display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    if !can_tighten_overflow_mode(
        overflow_code(iface_limits.overflow),
        overflow_code(impl_limits.overflow),
    ) {
        diags.push(
            Diagnostic::error(
                "proof",
                format!(
                    "binding '{}' = '{}': implementation overflow mode '{:?}' weakens/conflicts with interface '{:?}'",
                    binding.interface,
                    binding.implementation,
                    impl_limits.overflow,
                    iface_limits.overflow
                ),
            )
            .with_spec(owner_display)
            .with_target(&binding.implementation)
            .with_line(binding.line),
        );
    }
    if !can_tighten_panic_mode(
        iface_limits.panic == PanicMode::Forbid,
        impl_limits.panic == PanicMode::Forbid,
    ) {
        diags.push(
            Diagnostic::error(
                "proof",
                format!(
                    "binding '{}' = '{}': implementation weakens interface '- Panic: forbid'",
                    binding.interface, binding.implementation
                ),
            )
            .with_spec(owner_display)
            .with_target(&binding.implementation)
            .with_line(binding.line),
        );
    }
    if !can_tighten_pointer_width(
        pointer_width_code(iface_limits.pointer_width),
        pointer_width_code(impl_limits.pointer_width),
    ) {
        diags.push(
            Diagnostic::error(
                "proof",
                format!(
                    "binding '{}' = '{}': implementation pointer width '{:?}' conflicts with interface '{:?}'",
                    binding.interface,
                    binding.implementation,
                    impl_limits.pointer_width,
                    iface_limits.pointer_width
                ),
            )
            .with_spec(owner_display)
            .with_target(&binding.implementation)
            .with_line(binding.line),
        );
    }
}

/// Builds the synthesized behavioral-subtyping overlay spec combining `iface_spec` contracts
/// with `impl_spec` limits, constants, and concrete receiver struct invariants.
pub(crate) fn build_overlay_spec(
    iface_spec: &SpecDocument,
    impl_spec: &SpecDocument,
    impl_module: &ParsedModule,
    target_type: Option<&str>,
    binding: &SpecBinding,
    owner_display: &str,
    diags: &mut Vec<Diagnostic>,
) -> Option<SpecDocument> {
    let mut overlay = iface_spec.clone();
    overlay.limits = impl_spec.limits.clone();

    let mut merged_consts: BTreeMap<String, SpecConstant> = BTreeMap::new();
    for c in &impl_spec.constants {
        merged_consts.insert(c.name.clone(), c.clone());
    }
    for c in &iface_spec.constants {
        if let Some(existing) = merged_consts.get(&c.name)
            && existing.raw_value.trim() != c.raw_value.trim()
        {
            diags.push(
                Diagnostic::error(
                    "proof",
                    format!(
                        "binding '{}' = '{}': conflicting constant '{}' ('{}' vs '{}')",
                        binding.interface,
                        binding.implementation,
                        c.name,
                        c.raw_value,
                        existing.raw_value
                    ),
                )
                .with_spec(owner_display)
                .with_target(&c.name)
                .with_line(binding.line),
            );
            return None;
        }
        merged_consts.insert(c.name.clone(), c.clone());
    }
    overlay.constants = merged_consts.into_values().collect();

    let iface_param_types = collect_iface_param_types(iface_spec);
    let mut failed = false;
    for inv in &impl_spec.invariants {
        if overlay
            .invariants
            .iter()
            .any(|i| i.type_name == inv.type_name && i.expression == inv.expression)
        {
            continue;
        }
        if !impl_module.structs.contains_key(&inv.type_name)
            || iface_param_types.contains(inv.type_name.as_str())
        {
            diags.push(
                Diagnostic::error(
                    "proof",
                    format!(
                        "binding '{}' = '{}': implementation declares invariant on external or interface parameter type '{}' not declared by interface '{}'",
                        binding.interface, binding.implementation, inv.type_name, binding.interface
                    ),
                )
                .with_spec(owner_display)
                .with_target(&inv.type_name)
                .with_line(binding.line),
            );
            failed = true;
        } else if is_allowed_receiver_invariant(impl_module, target_type, &inv.type_name) {
            overlay.invariants.push(inv.clone());
        }
    }
    if failed {
        return None;
    }
    Some(overlay)
}

fn collect_iface_param_types(iface_spec: &SpecDocument) -> BTreeSet<&str> {
    let mut types = BTreeSet::new();
    for func in &iface_spec.functions {
        for param in &func.parameters {
            if param.name == "self" {
                continue;
            }
            let bytes = param.ty.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    types.insert(&param.ty[start..i]);
                } else {
                    i += param.ty[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
        }
    }
    types
}

fn is_allowed_receiver_invariant(
    impl_module: &ParsedModule,
    target_type: Option<&str>,
    type_name: &str,
) -> bool {
    match target_type {
        Some(ty) => ty == type_name,
        None => impl_module
            .trait_impls
            .iter()
            .any(|ti| ti.self_ty == type_name),
    }
}

/// Resolves an interface function/method declaration against free functions, inherent methods,
/// or `impl Trait for Type` blocks in `module`.
pub(crate) fn resolve_bound_method<'a>(
    module: &'a ParsedModule,
    iface_fn_name: &str,
    target_type: Option<&str>,
) -> Result<&'a CollectedFn, String> {
    let (req_trait, short_method) = match iface_fn_name.split_once("::") {
        Some((tr, m)) => (Some(tr), m),
        None => (None, iface_fn_name),
    };

    if let Some(ty_name) = target_type {
        let matches: Vec<&CollectedFn> = module
            .trait_impls
            .iter()
            .filter(|ti| ti.self_ty == ty_name && req_trait.is_none_or(|rt| ti.trait_name == rt))
            .filter_map(|ti| ti.methods.get(short_method))
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0]);
        }
        if matches.len() > 1 {
            return Err(format!(
                "ambiguous trait method '{iface_fn_name}' on type '{ty_name}' (qualify interface method as `Trait::{short_method}`)"
            ));
        }
        if req_trait.is_none() {
            let inherent_key = format!("{ty_name}::{short_method}");
            if let Some(f) = module.functions.get(&inherent_key)
                && f.is_pub
            {
                return Ok(f);
            }
        }
        return Err(format!(
            "method '{iface_fn_name}' not found on concrete type '{ty_name}'"
        ));
    }

    if req_trait.is_none()
        && let Some(f) = module.functions.get(iface_fn_name)
        && f.is_pub
    {
        return Ok(f);
    }

    let matches: Vec<&CollectedFn> = module
        .trait_impls
        .iter()
        .filter(|ti| req_trait.is_none_or(|rt| ti.trait_name == rt))
        .filter_map(|ti| ti.methods.get(short_method))
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!(
            "interface function '{iface_fn_name}' not found as a `pub fn` or trait method in bound implementation"
        )),
        _ => Err(format!(
            "multiple types implement '{iface_fn_name}' in bound module (specify `module::ConcreteType` in '## Bindings')"
        )),
    }
}

/// Splits an optional trailing `::ConcreteType` suffix (starting with uppercase ASCII) from an
/// implementation binding target.
pub(crate) fn split_impl_target(raw: &str) -> (&str, Option<String>) {
    if let Some((prefix, last)) = raw.rsplit_once("::")
        && last.chars().next().is_some_and(|c| c.is_ascii_uppercase())
    {
        return (prefix, Some(last.to_string()));
    }
    (raw, None)
}

/// Resolves an interface or implementation spec reference relative to `owner_spec_path`,
/// rejecting path traversal and confining every resolved file to the workspace or matched dep root.
pub(crate) fn resolve_spec_ref(owner_spec_path: &Path, raw_ref: &str) -> Option<PathBuf> {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_ascii_control())
    {
        return None;
    }
    let normalized = trimmed.trim_end_matches(".rs.v.md");
    let segs: Vec<&str> = normalized
        .split("::")
        .flat_map(|p| p.split('/'))
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty()
        || segs
            .iter()
            .any(|s| *s == "." || *s == ".." || s.contains(':'))
    {
        return None;
    }

    let ws_canon = resolve_workspace_canon(owner_spec_path)?;
    let owner_dir = owner_spec_path.parent()?;
    let crate_root = find_crate_root(owner_spec_path);

    if let Some(root) = crate_root.as_deref() {
        let deps = resolve_local_path_deps(root);
        let first_norm = segs[0].replace('-', "_");
        if let Some(dep_root) = deps.get(&first_norm)
            && let Ok(dep_canon) = std::fs::canonicalize(dep_root)
            && let Some(found) = probe_spec_path(&dep_root.join("src"), &segs[1..])
            && let Some(confined) = confine_path(&found, &dep_canon)
        {
            return Some(confined);
        }
    }

    let rel_segs = if segs[0] == "crate" {
        &segs[1..]
    } else {
        &segs[..]
    };
    let mut bases = vec![owner_dir.to_path_buf(), owner_dir.join("src")];
    if let Some(root) = crate_root.as_deref() {
        bases.push(root.join("src"));
        bases.push(root.to_path_buf());
    }
    for base in bases {
        if let Some(found) = probe_spec_path(&base, rel_segs)
            && let Some(confined) = confine_path(&found, &ws_canon)
        {
            return Some(confined);
        }
    }

    let search_root = crate_root.unwrap_or_else(|| owner_dir.to_path_buf());
    for cand in discover_specs(&[search_root]) {
        let Some(confined) = confine_path(&cand, &ws_canon) else {
            continue;
        };
        if let Ok(text) = std::fs::read_to_string(&confined)
            && let Some(doc) = parse_document(&text, None).spec
            && doc.name == normalized
        {
            return Some(confined);
        }
    }
    None
}

/// Canonicalizes `candidate` and returns `Some` only if it resides inside `root_canon`.
pub(crate) fn confine_path(candidate: &Path, root_canon: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(candidate).ok()?;
    canon.starts_with(root_canon).then_some(canon)
}

/// Resolves the canonicalized enclosing workspace or crate root for `spec_path`.
pub(crate) fn resolve_workspace_canon(spec_path: &Path) -> Option<PathBuf> {
    let spec_canon = std::fs::canonicalize(spec_path).ok()?;
    let start_dir = spec_canon.parent()?;
    let root = find_workspace_root(start_dir)
        .or_else(|| find_crate_root(&spec_canon))
        .unwrap_or_else(|| start_dir.to_path_buf());
    std::fs::canonicalize(root).ok()
}

fn probe_spec_path(base: &Path, segs: &[&str]) -> Option<PathBuf> {
    if segs.is_empty() {
        let lib = base.join("lib.rs.v.md");
        return lib.is_file().then_some(lib);
    }
    let mut cur = base.to_path_buf();
    for seg in &segs[..segs.len() - 1] {
        cur.push(seg);
    }
    let leaf = segs[segs.len() - 1];
    let file_cand = cur.join(format!("{leaf}.rs.v.md"));
    if file_cand.is_file() {
        return Some(file_cand);
    }
    let mod_cand = cur.join(leaf).join("mod.rs.v.md");
    if mod_cand.is_file() {
        return Some(mod_cand);
    }
    None
}
