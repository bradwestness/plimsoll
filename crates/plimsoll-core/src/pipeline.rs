//! Multi-stage VerifiedMark verification pipeline (`SPEC.md` §12).

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::analyzer::{check_capabilities, check_exports, collect_module};
use crate::manifest::{audit_crate_manifest, compose_with_ancestors, is_crate_manifest};
use crate::smt::{Z3Config, verify_function, verify_state_machine};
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

    for spec_path in specs {
        verify_single_spec(&spec_path, opts, &mut diagnostics, &mut summary)?;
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

    verify_behavior_impl(&impl_path, &spec, &display, opts, &mut spec_diags, summary)?;
    finalize_expect_failure(&spec, &display, spec_diags, out_diags);
    Ok(())
}

fn verify_behavior_impl(
    impl_path: &Path,
    spec: &crate::spec::SpecDocument,
    display: &str,
    opts: &VerifyOptions,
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
    run_proof_stage(spec, &module, display, opts, spec_diags, summary)?;
    if spec_diags.is_empty() {
        run_exec_stages(
            spec, &module, &syn_file, &rs_src, display, opts, spec_diags, summary,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_exec_stages(
    spec: &crate::spec::SpecDocument,
    module: &crate::analyzer::ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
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
    display: &str,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    summary: &mut VerifySummary,
) -> Result<(), PlimsollError> {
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
        if let Some(impl_fn) = module.functions.get(&spec_fn.name) {
            let outcome = verify_function(spec_fn, impl_fn, spec, module, display, &opts.z3)?;
            summary.cache_hits += outcome.cache_hits;
            if outcome.proved {
                summary.functions_proved += 1;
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
        } else {
            spec_diags.extend(fsm_diags);
        }
    }
    Ok(())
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
