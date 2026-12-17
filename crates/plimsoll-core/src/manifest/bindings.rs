//! `## Interface` & `## Bindings` Z3 behavioral subtyping verification orchestrator
//! (`SPEC.md` §10, `verifiedmark-rust/0.1` §6).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::PlimsollError;
use crate::analyzer::exports::check_signature_parity;
use crate::analyzer::{check_capabilities, collect_module};
pub use crate::manifest::bindings_resolve::is_interface_bound_by_ancestors;
use crate::manifest::bindings_resolve::{
    build_overlay_spec, check_subtyping_policy, resolve_bound_method, resolve_spec_ref,
    split_impl_target,
};
use crate::manifest::compose::compose_with_ancestors;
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

    if iface_spec.functions.is_empty() {
        outcome.diagnostics.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "interface '{}' declares no functions under '## Interface'",
                    binding.interface
                ),
            )
            .with_spec(display)
            .with_target(&binding.interface)
            .with_line(binding.line),
        );
        return Ok(());
    }

    let mut sub_diags = Vec::new();
    check_subtyping_policy(&iface_spec, &impl_spec, binding, display, &mut sub_diags);

    let rs_src = std::fs::read_to_string(&impl_rs_path)?;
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
    sub_diags.extend(check_capabilities(&syn_file, &iface_spec, &impl_display));
    sub_diags.extend(check_capabilities(&syn_file, &impl_spec, &impl_display));
    if !sub_diags.is_empty() {
        outcome.diagnostics.extend(sub_diags);
        return Ok(());
    }

    let impl_module = collect_module(&syn_file);
    let Some(overlay_spec) = build_overlay_spec(
        &iface_spec,
        &impl_spec,
        binding,
        display,
        &mut outcome.diagnostics,
    ) else {
        return Ok(());
    };

    let imported = match registry.build_imported_scope(&impl_spec_path, &syn_file, opts) {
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
    let merged_module = imported.merge_types_into(&impl_module);

    prove_interface_methods(
        &iface_spec,
        &overlay_spec,
        &merged_module,
        &imported,
        target_type.as_deref(),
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

fn resolve_and_load_binding_pair(
    owner_spec_path: &Path,
    binding: &SpecBinding,
    display: &str,
    seen_interfaces: &mut BTreeSet<PathBuf>,
    outcome: &mut BindingsOutcome,
) -> Result<Option<LoadedBindingPair>, PlimsollError> {
    let Some(iface_path) = resolve_spec_ref(owner_spec_path, &binding.interface) else {
        outcome.diagnostics.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "binding interface '{}' could not be resolved to a '*.rs.v.md' spec",
                    binding.interface
                ),
            )
            .with_spec(display)
            .with_target(&binding.interface)
            .with_line(binding.line),
        );
        return Ok(None);
    };
    let iface_canon = std::fs::canonicalize(&iface_path).unwrap_or_else(|_| iface_path.clone());
    if !seen_interfaces.insert(iface_canon) {
        outcome.diagnostics.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "duplicate binding for interface '{}' in '{display}'",
                    binding.interface
                ),
            )
            .with_spec(display)
            .with_target(&binding.interface)
            .with_line(binding.line),
        );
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
        outcome.diagnostics.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "binding implementation '{}' could not be resolved to a '*.rs.v.md' spec",
                    binding.implementation
                ),
            )
            .with_spec(display)
            .with_target(&binding.implementation)
            .with_line(binding.line),
        );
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

    let Some(impl_rs_path) = companion_impl_path(&impl_spec_path).filter(|p| p.is_file()) else {
        outcome.diagnostics.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "bound implementation '{}' is missing its companion '.rs' file",
                    binding.implementation
                ),
            )
            .with_spec(display)
            .with_target(&binding.implementation)
            .with_line(binding.line),
        );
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
        outcome.diagnostics.push(
            Diagnostic::error(
                "dependencies",
                format!("{role}, but '{display}' is {:?}", composed.document_kind),
            )
            .with_spec(owner_display)
            .with_target(&binding.interface)
            .with_line(binding.line),
        );
        return Ok(None);
    }
    Ok(Some(composed))
}
