//! Target resolution, policy subtyping checks, and method lookup helpers for `## Bindings`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::CollectedFn;
use crate::limits::{can_tighten_overflow_mode, can_tighten_panic_mode, can_tighten_pointer_width};
use crate::manifest::compose::{
    compose_permissions, discover_ancestor_manifests, overflow_code, pointer_width_code,
};
use crate::manifest::{find_crate_root, resolve_local_path_deps};
use crate::pipeline::discover_specs;
use crate::spec::{
    Diagnostic, PanicMode, PermissionMode, SpecBinding, SpecConstant, SpecDocument, SpecLimits,
    parse_document,
};

/// Returns `true` if `caller_spec_path` or any of its ancestor manifests binds `iface_canon`
/// inside a `## Bindings` section (`SPEC.md` §10.2 Rule 3).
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

/// Checks monotonic permissions and limits subtyping (`impl` must stay within `iface` ceilings).
pub(crate) fn check_subtyping_policy(
    iface_spec: &SpecDocument,
    impl_spec: &SpecDocument,
    binding: &SpecBinding,
    owner_display: &str,
    diags: &mut Vec<Diagnostic>,
) {
    if iface_spec.permissions.mode != PermissionMode::Unspecified
        && impl_spec.permissions.mode == PermissionMode::Unspecified
    {
        diags.push(
            Diagnostic::error(
                "capabilities",
                format!(
                    "bound implementation '{}' must declare '## Permissions' within interface '{}' ceiling",
                    binding.implementation, binding.interface
                ),
            )
            .with_spec(owner_display)
            .with_target(&binding.implementation)
            .with_line(binding.line),
        );
    } else {
        let mut perm_diags = Vec::new();
        let _ = compose_permissions(
            &iface_spec.permissions,
            &binding.interface,
            &impl_spec.permissions,
            &binding.implementation,
            &mut perm_diags,
        );
        for mut d in perm_diags {
            d.stage = "capabilities".to_string();
            d.spec = Some(owner_display.to_string());
            d.line = Some(binding.line);
            diags.push(d);
        }
    }

    check_subtyping_limits(
        &iface_spec.limits,
        &impl_spec.limits,
        binding,
        owner_display,
        diags,
    );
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
/// with `impl_spec` limits, constants, and struct invariants.
pub(crate) fn build_overlay_spec(
    iface_spec: &SpecDocument,
    impl_spec: &SpecDocument,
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

    for inv in &impl_spec.invariants {
        if !overlay
            .invariants
            .iter()
            .any(|i| i.type_name == inv.type_name && i.expression == inv.expression)
        {
            overlay.invariants.push(inv.clone());
        }
    }
    Some(overlay)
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
        let inherent_key = format!("{ty_name}::{short_method}");
        if let Some(f) = module.functions.get(&inherent_key)
            && f.is_pub
        {
            return Ok(f);
        }
        return Err(format!(
            "method '{iface_fn_name}' not found on concrete type '{ty_name}'"
        ));
    }

    if let Some(f) = module.functions.get(iface_fn_name)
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

/// Resolves an interface or implementation spec reference relative to `owner_spec_path`.
pub(crate) fn resolve_spec_ref(owner_spec_path: &Path, raw_ref: &str) -> Option<PathBuf> {
    let normalized = raw_ref.trim().trim_end_matches(".rs.v.md");
    let segs: Vec<&str> = normalized
        .split("::")
        .flat_map(|p| p.split('/'))
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return None;
    }

    let owner_dir = owner_spec_path.parent()?;
    let crate_root = find_crate_root(owner_spec_path);

    if let Some(root) = crate_root.as_deref() {
        let deps = resolve_local_path_deps(root);
        let first_norm = segs[0].replace('-', "_");
        if let Some(dep_root) = deps.get(&first_norm)
            && let Some(found) = probe_spec_path(&dep_root.join("src"), &segs[1..])
        {
            return Some(found);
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
        if let Some(found) = probe_spec_path(&base, rel_segs) {
            return Some(found);
        }
    }

    let search_root = crate_root.unwrap_or_else(|| owner_dir.to_path_buf());
    for cand in discover_specs(&[search_root]) {
        if let Ok(text) = std::fs::read_to_string(&cand)
            && let Some(doc) = parse_document(&text, None).spec
            && doc.name == normalized
        {
            return Some(cand);
        }
    }
    None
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
