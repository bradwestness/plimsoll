//! Multi-stage VerifiedMark verification pipeline (`SPEC.md` §12).

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::analyzer::{check_capabilities, check_exports, collect_module};
use crate::manifest::bindings::verify_bindings;
use crate::manifest::{audit_crate_manifest, compose_with_ancestors, is_crate_manifest};
use crate::smt::registry::{ImportedScope, VerifiedModuleEntry, VerifiedRegistry};
use crate::smt::verify::{parse_int_constant, verify_function_with_scope};
use crate::smt::{Z3Config, verify_state_machine};
use crate::spec::{Diagnostic, DocumentKind, VerifyReport, VerifySummary, parse_document};
use crate::{PROFILE_ID, PlimsollError, REPORT_SCHEMA_VERSION};

/// Options controlling [`verify_paths`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Z3 solver and proof-cache configuration.
    pub z3: Z3Config,
    /// When `true`, skip Z3 proofs (parse + capability + export checks only).
    pub check_only: bool,
}

/// Discovers all `*.rs.v.md` specifications under `paths` in deterministic sorted order.
pub fn discover_specs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for root in paths {
        if root.is_file() {
            if is_rust_spec(root) {
                found.push(root.clone());
            }
            continue;
        }
        for entry in WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| !is_ignored_dir(e.file_name().to_str().unwrap_or("")))
            .flatten()
        {
            if entry.file_type().is_file() && is_rust_spec(entry.path()) {
                found.push(entry.into_path());
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

fn is_rust_spec(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|s| s.ends_with(".rs.v.md"))
}

fn is_ignored_dir(name: &str) -> bool {
    matches!(name, "target" | ".git" | ".plimsoll-cache" | "node_modules")
}

/// Resolves the companion `<name>.rs` implementation path for a `<name>.rs.v.md` spec.
pub fn companion_impl_path(spec_path: &Path) -> Option<PathBuf> {
    let file_name = spec_path.file_name()?.to_str()?;
    let stem = file_name.strip_suffix(".rs.v.md")?;
    Some(spec_path.with_file_name(format!("{stem}.rs")))
}

/// Verifies all `*.rs.v.md` specs under `paths` and returns a canonical `verifiedmark-report/0.1`.
pub fn verify_paths(
    paths: &[PathBuf],
    opts: &VerifyOptions,
) -> Result<VerifyReport, PlimsollError> {
    let specs = discover_specs(paths);
    let mut diagnostics = Vec::new();
    let mut summary = VerifySummary::default();
    let mut registry = VerifiedRegistry::default();

    for spec_path in specs {
        verify_single_spec(
            &spec_path,
            opts,
            &mut registry,
            &mut diagnostics,
            &mut summary,
        )?;
    }

    let first_fail_stage = diagnostics
        .iter()
        .find(|d| d.severity == crate::spec::model::Severity::Error)
        .map(|d| d.stage.clone());
    let passed = first_fail_stage.is_none();

    Ok(VerifyReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        profile: PROFILE_ID.to_string(),
        passed,
        stage: first_fail_stage.unwrap_or_else(|| "ok".to_string()),
        diagnostics,
        summary,
    })
}

fn verify_single_spec(
    spec_path: &Path,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    out_diags: &mut Vec<Diagnostic>,
    summary: &mut VerifySummary,
) -> Result<(), PlimsollError> {
    summary.specs_checked += 1;
    let display = spec_path.display().to_string();
    let text = std::fs::read_to_string(spec_path)?;

    // Stage 1: parse + ancestor manifest monotonic composition
    let parsed = parse_document(&text, Some(&display));
    let Some(raw_spec) = parsed.spec else {
        out_diags.extend(parsed.diagnostics);
        return Ok(());
    };
    let (spec, mut spec_diags) = compose_with_ancestors(spec_path, &raw_spec, &display)?;
    if !spec_diags.is_empty() {
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    }

    for func in &spec.functions {
        if let Some(tbl) = &func.examples {
            summary.example_rows += tbl.rows.len();
        }
    }

    let impl_path = companion_impl_path(spec_path);

    if spec.document_kind == DocumentKind::Manifest {
        if is_crate_manifest(spec_path) {
            spec_diags.extend(audit_crate_manifest(spec_path, &spec, &display)?);
        }
        if spec_diags.is_empty() && !spec.bindings.is_empty() {
            let b_out = verify_bindings(spec_path, &spec, &display, opts, registry)?;
            summary.functions_proved += b_out.functions_proved;
            summary.cache_hits += b_out.cache_hits;
            spec_diags.extend(b_out.diagnostics);
        }
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    }

    if spec.document_kind == DocumentKind::Interface {
        if let Some(p) = &impl_path
            && p.is_file()
        {
            spec_diags.push(
                Diagnostic::error(
                    "export",
                    format!(
                        "interface spec '{}' must not have an implementation file '{}'",
                        display,
                        p.display()
                    ),
                )
                .with_spec(&display),
            );
        }
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    }

    if spec.document_kind != DocumentKind::Behavior {
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    }

    let Some(impl_path) = impl_path else {
        spec_diags.push(
            Diagnostic::error("export", "could not derive companion .rs path").with_spec(&display),
        );
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    };

    if !spec.bindings.is_empty() {
        let b_out = verify_bindings(spec_path, &spec, &display, opts, registry)?;
        summary.functions_proved += b_out.functions_proved;
        summary.cache_hits += b_out.cache_hits;
        spec_diags.extend(b_out.diagnostics);
        if !spec_diags.is_empty() {
            finalize_expect_failure(&spec, &display, spec_diags, out_diags);
            return Ok(());
        }
    }

    verify_behavior_impl(
        spec_path,
        &impl_path,
        &spec,
        &display,
        opts,
        registry,
        &mut spec_diags,
        summary,
    )?;
    finalize_expect_failure(&spec, &display, spec_diags, out_diags);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_behavior_impl(
    spec_path: &Path,
    impl_path: &Path,
    spec: &crate::spec::SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    spec_diags: &mut Vec<Diagnostic>,
    summary: &mut VerifySummary,
) -> Result<(), PlimsollError> {
    if !impl_path.is_file() {
        spec_diags.push(
            Diagnostic::error(
                "export",
                format!("missing implementation artifact '{}'", impl_path.display()),
            )
            .with_spec(display),
        );
        return Ok(());
    }

    // Stage 3: check (Rust syntax parse via syn)
    let rs_src = std::fs::read_to_string(impl_path)?;
    let syn_file = match syn::parse_file(&rs_src) {
        Ok(f) => f,
        Err(err) => {
            spec_diags.push(
                Diagnostic::error(
                    "check",
                    format!("Rust syntax error in '{}': {err}", impl_path.display()),
                )
                .with_spec(display),
            );
            return Ok(());
        }
    };

    // Stage 4: capabilities
    spec_diags.extend(check_capabilities(&syn_file, spec, display));
    if !spec_diags.is_empty() {
        return Ok(());
    }

    // Stage 5: export
    let module = collect_module(&syn_file);
    spec_diags.extend(check_exports(&module, spec, display));
    if !spec_diags.is_empty() || opts.check_only {
        return Ok(());
    }

    // Stage 6: proof (Z3 contracts + invariants + overflow + panic-freedom + Mermaid FSMs)
    let spec_canon = std::fs::canonicalize(spec_path).unwrap_or_else(|_| spec_path.to_path_buf());
    registry.in_progress.insert(spec_canon.clone());
    let imported = match registry.build_imported_scope(spec_path, &syn_file, opts) {
        Ok(scope) => scope,
        Err(msg) => {
            registry.in_progress.remove(&spec_canon);
            spec_diags.push(Diagnostic::error("proof", msg).with_spec(display));
            return Ok(());
        }
    };
    if !imported.unbound_interfaces.is_empty() {
        registry.in_progress.remove(&spec_canon);
        for iface in &imported.unbound_interfaces {
            spec_diags.push(
                Diagnostic::error(
                    "dependencies",
                    format!(
                        "unbound interface '{iface}' referenced by '{display}' (bind it in an ancestor manifest's '## Bindings' section)"
                    ),
                )
                .with_spec(display)
                .with_target(iface),
            );
        }
        return Ok(());
    }
    let merged_module = imported.merge_types_into(&module);
    let proved_fns = run_proof_stage(
        spec,
        &merged_module,
        &imported,
        display,
        opts,
        spec_diags,
        summary,
    )?;
    registry.in_progress.remove(&spec_canon);
    if spec_diags.is_empty() {
        let mut constants = module.consts.clone();
        for c in &spec.constants {
            if let Ok(v) = parse_int_constant(&c.raw_value) {
                constants.insert(c.name.clone(), v);
            }
        }
        registry.entries.insert(
            spec_canon.clone(),
            VerifiedModuleEntry {
                spec_path: spec_canon,
                spec: spec.clone(),
                module: module.clone(),
                constants,
                is_pure: spec.permissions.is_pure(),
                is_interface: false,
                proved_fns,
            },
        );
        run_exec_stages(
            spec, &module, &syn_file, &rs_src, impl_path, display, opts, spec_diags, summary,
        );
    } else if let Some(first) = spec_diags.first() {
        registry.failed.insert(spec_canon, first.message.clone());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_exec_stages(
    spec: &crate::spec::SpecDocument,
    module: &crate::analyzer::ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    display: &str,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    summary: &mut VerifySummary,
) {
    // Stage 8: scenario (stateful `#### Scenario:` against SimHost & bounded seeded `#### Fuzz`)
    if spec
        .functions
        .iter()
        .any(|f| !f.scenarios.is_empty() || !f.fuzz.is_empty())
    {
        let outcome = crate::runner::run_scenarios_and_fuzz(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            display,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
        );
        summary.scenarios_passed += outcome.scenarios_passed;
        summary.fuzz_runs_passed += outcome.fuzz_runs_passed;
        spec_diags.extend(outcome.diagnostics);
    }
    if !spec_diags.is_empty() {
        return;
    }
    // Stage 9: simulate (multi-seed `#### Simulate` sweeps & first-seed replay determinism)
    if spec.functions.iter().any(|f| !f.simulate.is_empty()) {
        let outcome = crate::runner::run_simulate(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            display,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
        );
        summary.simulate_seeds_passed += outcome.simulate_seeds_passed;
        spec_diags.extend(outcome.diagnostics);
    }
}

fn run_proof_stage(
    spec: &crate::spec::SpecDocument,
    module: &crate::analyzer::ParsedModule,
    imported: &ImportedScope,
    display: &str,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    summary: &mut VerifySummary,
) -> Result<std::collections::BTreeSet<String>, PlimsollError> {
    let mut proved_fns = std::collections::BTreeSet::new();
    let fsm_targets: std::collections::BTreeSet<&str> = spec
        .state_machines
        .iter()
        .filter_map(|sm| sm.target_method.as_deref())
        .collect();

    for spec_fn in &spec.functions {
        let has_exec_only = spec_fn.contracts.is_empty()
            && (!spec_fn.scenarios.is_empty()
                || !spec_fn.fuzz.is_empty()
                || !spec_fn.simulate.is_empty());
        if (fsm_targets.contains(spec_fn.name.as_str()) && spec_fn.contracts.is_empty())
            || has_exec_only
        {
            continue;
        }
        if let Some(impl_fn) = module.find_fn_or_trait_method(&spec_fn.name) {
            let outcome = verify_function_with_scope(
                spec_fn, impl_fn, spec, module, imported, display, &opts.z3,
            )?;
            summary.cache_hits += outcome.cache_hits;
            if outcome.proved {
                summary.functions_proved += 1;
                proved_fns.insert(spec_fn.name.clone());
            } else {
                spec_diags.extend(outcome.diagnostics);
            }
        }
    }

    for fsm in &spec.state_machines {
        let (fsm_diags, hits) = verify_state_machine(fsm, spec, module, display, &opts.z3)?;
        summary.cache_hits += hits;
        if fsm_diags.is_empty() {
            summary.state_machines_verified += 1;
            if let Some(target) = &fsm.target_method {
                proved_fns.insert(target.clone());
            }
        } else {
            spec_diags.extend(fsm_diags);
        }
    }
    Ok(proved_fns)
}

fn finalize_expect_failure(
    spec: &crate::spec::SpecDocument,
    display: &str,
    spec_diags: Vec<Diagnostic>,
    out_diags: &mut Vec<Diagnostic>,
) {
    let Some(expected) = &spec.expect_failure else {
        out_diags.extend(spec_diags);
        return;
    };

    let matched = spec_diags.iter().any(|d| {
        d.stage == expected.stage
            && expected.contains.as_deref().is_none_or(|needle| {
                d.message.contains(needle)
                    || d.target.as_deref().is_some_and(|t| t.contains(needle))
            })
    });

    if !matched {
        out_diags.push(
            Diagnostic::error(
                "scenario",
                format!(
                    "expected failure at stage '{}' (contains {:?}), but got {} diagnostic(s)",
                    expected.stage,
                    expected.contains,
                    spec_diags.len()
                ),
            )
            .with_spec(display),
        );
    }
}
