//! `## Interface`, `## Implements`, & `## Bindings` Z3 behavioral subtyping verification orchestrator
//! (`SPEC.md` §10, `verifiedmark-rust/0.2` §6).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::analyzer::exports::check_signature_parity;
use crate::analyzer::{check_capabilities, collect_module};
pub use crate::manifest::bindings_resolve::is_interface_bound_by_ancestors;
use crate::manifest::bindings_resolve::{
    build_overlay_spec, check_subtyping_policy, confine_path, report_unbound_interfaces,
    resolve_bound_method, resolve_spec_ref, resolve_workspace_canon, split_impl_target,
};
use crate::manifest::compose::compose_with_ancestors;
use crate::manifest::imports::verify_imports_with_ceiling;
use crate::pipeline::{VerifyOptions, companion_impl_path};
use crate::smt::registry::VerifiedRegistry;
use crate::smt::verify::verify_function_with_scope;
use crate::spec::{Diagnostic, DocumentKind, SpecBinding, SpecDocument, parse_document};

/// Outcome of verifying all `## Bindings` entries declared in a manifest or composition spec.
#[derive(Debug, Clone, Default)]
pub struct BindingsOutcome {
    /// Number of interface methods proved via Z3 behavioral subtyping overlay.
    pub functions_proved: usize,
    /// Number of Z3 proof obligations served from cache.
    pub cache_hits: usize,
    /// Failure diagnostics emitted across `dependencies`, `capabilities`, `export`, or `proof`.
    pub diagnostics: Vec<Diagnostic>,
}

/// Verifies every `## Bindings` entry in `owner_spec` (`iface = impl`), enforcing:
/// 1. LHS resolves to a `## Interface` spec and RHS resolves to a `## Behavior` spec + `.rs` impl.
/// 2. Concrete permissions & limits monotonically respect the interface's ceilings.
/// 3. Concrete Rust module exports every interface function/trait method with exact signature parity.
/// 4. Concrete implementation bodies satisfy all `## Interface` contracts via Z3 proof overlay.
pub fn verify_bindings(
    owner_spec_path: &Path,
    owner_spec: &SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
) -> Result<BindingsOutcome, PlimsollError> {
    let mut outcome = BindingsOutcome::default();
    if owner_spec.bindings.is_empty() {
        return Ok(outcome);
    }

    let mut seen_interfaces: BTreeSet<PathBuf> = BTreeSet::new();
    for binding in &owner_spec.bindings {
        verify_single_binding(
            owner_spec_path,
            binding,
            display,
            opts,
            registry,
            &mut seen_interfaces,
            &mut outcome,
        )?;
    }
    Ok(outcome)
}

/// Verifies every many-to-many `## Implements` entry in a concrete `## Behavior` spec (`SPEC.md` §10.2).
///
/// Reuses the exact same behavioral subtyping relation as `## Bindings` without enforcing
/// single-winner interface uniqueness.
pub fn verify_implements(
    owner_spec_path: &Path,
    owner_spec: &SpecDocument,
    impl_rs_path: &Path,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
) -> Result<BindingsOutcome, PlimsollError> {
    let mut outcome = BindingsOutcome::default();
    if owner_spec.implements.is_empty() {
        return Ok(outcome);
    }
    let impl_label_base = owner_spec_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".rs.v.md"))
        .unwrap_or(&owner_spec.name);

    for item in &owner_spec.implements {
        let synth_binding = SpecBinding {
            interface: item.interface.clone(),
            implementation: match &item.target {
                Some(ty) => format!("{impl_label_base}::{ty}"),
                None => impl_label_base.to_string(),
            },
            line: item.line,
        };
        let Some(iface_path) = resolve_spec_ref(owner_spec_path, &item.interface) else {
            let msg = format!(
                "'## Implements' interface '{}' could not be resolved to a '*.rs.v.md' spec",
                item.interface
            );
            dep_err(&mut outcome, display, &item.interface, item.line, msg);
            continue;
        };
        let Some(iface_spec) = load_composed_spec(
            &iface_path,
            DocumentKind::Interface,
            &synth_binding,
            display,
            &mut outcome,
        )?
        else {
            continue;
        };
        verify_loaded_pair(
            &iface_spec,
            owner_spec_path,
            owner_spec,
            impl_rs_path,
            item.target.as_deref(),
            &synth_binding,
            display,
            opts,
            registry,
            &mut outcome,
        )?;
    }
    Ok(outcome)
}

fn verify_single_binding(
    owner_spec_path: &Path,
    binding: &SpecBinding,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    seen_interfaces: &mut BTreeSet<PathBuf>,
    outcome: &mut BindingsOutcome,
) -> Result<(), PlimsollError> {
    let Some((iface_spec, impl_spec_path, impl_spec, impl_rs_path, target_type)) =
        resolve_and_load_binding_pair(owner_spec_path, binding, display, seen_interfaces, outcome)?
    else {
        return Ok(());
    };
    verify_loaded_pair(
        &iface_spec,
        &impl_spec_path,
        &impl_spec,
        &impl_rs_path,
        target_type.as_deref(),
        binding,
        display,
        opts,
        registry,
        outcome,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_loaded_pair(
    iface_spec: &SpecDocument,
    impl_spec_path: &Path,
    impl_spec: &SpecDocument,
    impl_rs_path: &Path,
    target_type: Option<&str>,
    binding: &SpecBinding,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    outcome: &mut BindingsOutcome,
) -> Result<(), PlimsollError> {
    if iface_spec.functions.is_empty() {
        let msg = format!(
            "interface '{}' declares no functions under '## Interface'",
            binding.interface
        );
        dep_err(outcome, display, &binding.interface, binding.line, msg);
        return Ok(());
    }

    let mut sub_diags = Vec::new();
    let effective_perms =
        check_subtyping_policy(iface_spec, impl_spec, binding, display, &mut sub_diags);

    let rs_src = std::fs::read_to_string(impl_rs_path)?;
    let syn_file = match syn::parse_file(&rs_src) {
        Ok(f) => f,
        Err(err) => {
            outcome.diagnostics.push(
                Diagnostic::error(
                    "check",
                    format!(
                        "Rust syntax error in bound implementation '{}': {err}",
                        impl_rs_path.display()
                    ),
                )
                .with_spec(display)
                .with_line(binding.line),
            );
            return Ok(());
        }
    };

    let impl_display = impl_spec_path.display().to_string();
    sub_diags.extend(check_capabilities(&syn_file, iface_spec, &impl_display));
    sub_diags.extend(check_capabilities(&syn_file, impl_spec, &impl_display));
    if sub_diags.is_empty() && !impl_spec.imports.is_empty() {
        sub_diags.extend(verify_imports_with_ceiling(
            impl_spec_path,
            impl_spec,
            &effective_perms,
            &impl_display,
            opts,
            registry,
        )?);
    }
    if !sub_diags.is_empty() {
        outcome.diagnostics.extend(sub_diags);
        return Ok(());
    }

    let mut impl_module = collect_module(&syn_file);
    impl_module.loop_invariants = crate::analyzer::collect::extract_loop_invariants(&rs_src);
    let Some(overlay_spec) = build_overlay_spec(
        iface_spec,
        impl_spec,
        &impl_module,
        target_type,
        binding,
        display,
        &mut outcome.diagnostics,
    ) else {
        return Ok(());
    };

    let imported = match registry.build_imported_scope(impl_spec_path, &syn_file, opts) {
        Ok(scope) => scope,
        Err(msg) => {
            outcome.diagnostics.push(
                Diagnostic::error("proof", msg)
                    .with_spec(display)
                    .with_target(&binding.implementation)
                    .with_line(binding.line),
            );
            return Ok(());
        }
    };
    if !imported.unbound_interfaces.is_empty() {
        report_unbound_interfaces(
            &imported.unbound_interfaces,
            binding,
            display,
            &mut outcome.diagnostics,
        );
        return Ok(());
    }
    let merged_module = imported.merge_types_into(&impl_module);

    prove_interface_methods(
        iface_spec,
        &overlay_spec,
        &merged_module,
        &imported,
        target_type,
        binding,
        display,
        opts,
        outcome,
    )
}

#[allow(clippy::too_many_arguments)]
fn prove_interface_methods(
    iface_spec: &SpecDocument,
    overlay_spec: &SpecDocument,
    merged_module: &crate::analyzer::ParsedModule,
    imported: &crate::smt::registry::ImportedScope,
    target_type: Option<&str>,
    binding: &SpecBinding,
    display: &str,
    opts: &VerifyOptions,
    outcome: &mut BindingsOutcome,
) -> Result<(), PlimsollError> {
    for iface_fn in &iface_spec.functions {
        let impl_fn = match resolve_bound_method(merged_module, &iface_fn.name, target_type) {
            Ok(f) => f,
            Err(msg) => {
                outcome.diagnostics.push(
                    Diagnostic::error(
                        "export",
                        format!(
                            "binding '{}' = '{}': {msg}",
                            binding.interface, binding.implementation
                        ),
                    )
                    .with_spec(display)
                    .with_target(&iface_fn.name)
                    .with_line(binding.line),
                );
                continue;
            }
        };

        let mut sig_diags = Vec::new();
        check_signature_parity(iface_fn, impl_fn, display, &mut sig_diags);
        if !sig_diags.is_empty() {
            outcome.diagnostics.extend(sig_diags);
            continue;
        }
        if opts.check_only {
            continue;
        }

        let proof = verify_function_with_scope(
            iface_fn,
            impl_fn,
            overlay_spec,
            merged_module,
            imported,
            display,
            &opts.z3,
        )?;
        outcome.cache_hits += proof.cache_hits;
        if proof.proved {
            outcome.functions_proved += 1;
        } else {
            for mut d in proof.diagnostics {
                d.message = format!(
                    "behavioral subtyping failed for binding '{}' = '{}': {}",
                    binding.interface, binding.implementation, d.message
                );
                outcome.diagnostics.push(d);
            }
        }
    }
    Ok(())
}

type LoadedBindingPair = (SpecDocument, PathBuf, SpecDocument, PathBuf, Option<String>);

fn dep_err(out: &mut BindingsOutcome, spec: &str, target: &str, line: usize, msg: String) {
    out.diagnostics.push(
        Diagnostic::error("dependencies", msg)
            .with_spec(spec)
            .with_target(target)
            .with_line(line),
    );
}

fn resolve_and_load_binding_pair(
    owner_spec_path: &Path,
    binding: &SpecBinding,
    display: &str,
    seen_interfaces: &mut BTreeSet<PathBuf>,
    outcome: &mut BindingsOutcome,
) -> Result<Option<LoadedBindingPair>, PlimsollError> {
    let Some(iface_path) = resolve_spec_ref(owner_spec_path, &binding.interface) else {
        let msg = format!(
            "binding interface '{}' could not be resolved to a '*.rs.v.md' spec",
            binding.interface
        );
        dep_err(outcome, display, &binding.interface, binding.line, msg);
        return Ok(None);
    };
    let iface_canon = std::fs::canonicalize(&iface_path).unwrap_or_else(|_| iface_path.clone());
    if !seen_interfaces.insert(iface_canon) {
        let msg = format!(
            "duplicate binding for interface '{}' in '{display}'",
            binding.interface
        );
        dep_err(outcome, display, &binding.interface, binding.line, msg);
        return Ok(None);
    }

    let Some(iface_spec) = load_composed_spec(
        &iface_path,
        DocumentKind::Interface,
        binding,
        display,
        outcome,
    )?
    else {
        return Ok(None);
    };

    let (impl_ref, target_type) = split_impl_target(&binding.implementation);
    let Some(impl_spec_path) = resolve_spec_ref(owner_spec_path, impl_ref) else {
        let msg = format!(
            "binding implementation '{}' could not be resolved to a '*.rs.v.md' spec",
            binding.implementation
        );
        dep_err(outcome, display, &binding.implementation, binding.line, msg);
        return Ok(None);
    };
    let Some(impl_spec) = load_composed_spec(
        &impl_spec_path,
        DocumentKind::Behavior,
        binding,
        display,
        outcome,
    )?
    else {
        return Ok(None);
    };

    let Some(impl_rs_path) =
        resolve_confined_companion_rs(&impl_spec_path, binding, display, outcome)
    else {
        return Ok(None);
    };

    Ok(Some((
        iface_spec,
        impl_spec_path,
        impl_spec,
        impl_rs_path,
        target_type,
    )))
}

fn resolve_confined_companion_rs(
    impl_spec_path: &Path,
    binding: &SpecBinding,
    display: &str,
    outcome: &mut BindingsOutcome,
) -> Option<PathBuf> {
    let Some(impl_rs_raw) = companion_impl_path(impl_spec_path).filter(|p| p.is_file()) else {
        let msg = format!(
            "bound implementation '{}' is missing its companion '.rs' file",
            binding.implementation
        );
        dep_err(outcome, display, &binding.implementation, binding.line, msg);
        return None;
    };
    let allowed_root = resolve_workspace_canon(impl_spec_path)?;
    if let Some(confined) = confine_path(&impl_rs_raw, &allowed_root) {
        return Some(confined);
    }
    let msg = format!(
        "bound implementation '{}' companion '.rs' file escapes workspace root (fail-closed)",
        binding.implementation
    );
    dep_err(outcome, display, &binding.implementation, binding.line, msg);
    None
}

fn load_composed_spec(
    spec_path: &Path,
    expected_kind: DocumentKind,
    binding: &SpecBinding,
    owner_display: &str,
    outcome: &mut BindingsOutcome,
) -> Result<Option<SpecDocument>, PlimsollError> {
    let display = spec_path.display().to_string();
    let text = std::fs::read_to_string(spec_path)?;
    let parsed = parse_document(&text, Some(&display));
    let Some(raw) = parsed.spec else {
        outcome.diagnostics.extend(parsed.diagnostics);
        return Ok(None);
    };
    let (composed, comp_diags) = compose_with_ancestors(spec_path, &raw, &display)?;
    if !comp_diags.is_empty() {
        outcome.diagnostics.extend(comp_diags);
        return Ok(None);
    }
    if composed.document_kind != expected_kind {
        let role = match expected_kind {
            DocumentKind::Interface => "left-hand binding target must be a '## Interface' spec",
            DocumentKind::Behavior => "right-hand binding target must be a '## Behavior' spec",
            _ => "unexpected binding target kind",
        };
        let msg = format!("{role}, but '{display}' is {:?}", composed.document_kind);
        dep_err(
            outcome,
            owner_display,
            &binding.interface,
            binding.line,
            msg,
        );
        return Ok(None);
    }
    Ok(Some(composed))
}
