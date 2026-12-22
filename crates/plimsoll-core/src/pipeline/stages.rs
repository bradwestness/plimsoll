//! Proof (Stage 6), executable runner (Stages 8/9), and `## Expect Failure` helpers.

use std::collections::BTreeSet;
use std::path::Path;

use crate::PlimsollError;
use crate::analyzer::exports::check_test_exports;
use crate::analyzer::{ParsedModule, check_capabilities, collect_module};
use crate::pipeline::{RunCounters, VerifyOptions};
use crate::smt::registry::ImportedScope;
use crate::smt::verify::verify_function_with_scope;
use crate::smt::verify_state_machine_with_scope;
use crate::spec::{Diagnostic, Severity, SpecDocument, SpecExpectFailure, VerifySummary};

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_exec_stages(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    spec_path: &Path,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
) {
    // Stage 8: example tables, stateful scenarios and deterministic fuzzing.
    if spec.functions.iter().any(|f| {
        f.examples.is_some() || !f.cases.is_empty() || !f.scenarios.is_empty() || !f.fuzz.is_empty()
    }) {
        let outcome = crate::runner::run_scenarios_and_fuzz(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
        );
        counters.scenarios_passed += outcome.scenarios_passed;
        counters.summary.examples_checked += outcome.examples_checked;
        counters.summary.fuzz_runs += outcome.fuzz_runs_passed;
        spec_diags.extend(outcome.diagnostics);
    }
    if !spec_diags.is_empty() {
        return;
    }
    // Stage 8b: executable Mermaid `## Sequence` / `#### Sequence` verification.
    if !spec.sequences.is_empty() {
        let seq_outcome = crate::runner::sequence_exec::run_sequences(
            spec,
            module,
            syn_file,
            rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
        );
        counters.scenarios_passed += seq_outcome.scenarios_passed;
        spec_diags.extend(seq_outcome.diagnostics);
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
            &spec_path.to_string_lossy(),
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
        );
        counters.summary.simulations_run += outcome.simulate_seeds_passed;
        spec_diags.extend(outcome.diagnostics);
    }
}

pub(crate) fn run_proof_stage(
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    display: &str,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    summary: &mut VerifySummary,
) -> Result<BTreeSet<String>, PlimsollError> {
    let mut proved_fns = BTreeSet::new();
    let fsm_targets: BTreeSet<&str> = spec
        .state_machines
        .iter()
        .filter_map(|sm| sm.target_method.as_deref())
        .collect();

    if let Some(filter) = &opts.function_filter {
        for req in filter {
            if !spec.functions.iter().any(|f| &f.name == req) {
                spec_diags.push(
                    Diagnostic::error(
                        "check",
                        format!("requested function '{req}' not found in specification"),
                    )
                    .with_spec(display)
                    .with_target(req),
                );
            }
        }
        if !spec_diags.is_empty() {
            return Ok(proved_fns);
        }
    }

    for spec_fn in &spec.functions {
        if opts
            .function_filter
            .as_ref()
            .is_some_and(|f| !f.contains(&spec_fn.name))
        {
            continue;
        }
        let is_seq_host_fn = !spec.sequences.is_empty()
            && spec_fn
                .parameters
                .first()
                .is_some_and(|p| p.ty.contains("SimHost") || p.ty.contains("Host"));
        let has_exec_only = spec_fn.contracts.is_empty()
            && (!spec_fn.scenarios.is_empty()
                || !spec_fn.fuzz.is_empty()
                || !spec_fn.simulate.is_empty()
                || is_seq_host_fn);
        let is_unchecked_only = spec_fn.unchecked_reason.is_some() && spec_fn.contracts.is_empty();
        if (fsm_targets.contains(spec_fn.name.as_str()) && spec_fn.contracts.is_empty())
            || has_exec_only
            || is_unchecked_only
        {
            continue;
        }
        if let Some(impl_fn) = module.find_fn_or_trait_method(&spec_fn.name) {
            if opts.check_only {
                proved_fns.insert(spec_fn.name.clone());
                continue;
            }
            let outcome = verify_function_with_scope(
                spec_fn, impl_fn, spec, module, imported, display, &opts.z3,
            )?;
            summary.proofs_cached += outcome.cache_hits;
            if outcome.proved {
                summary.proofs_proved += 1;
                proved_fns.insert(spec_fn.name.clone());
            } else if outcome.diagnostics.is_empty() {
                spec_diags.push(
                    Diagnostic::error("proof", "proof failed without a diagnostic")
                        .with_spec(display)
                        .with_target(&spec_fn.name),
                );
            } else {
                spec_diags.extend(outcome.diagnostics);
            }
        }
    }

    if opts.function_filter.is_none() {
        for fsm in &spec.state_machines {
            if opts.check_only {
                proved_fns.extend(fsm.target_method.iter().cloned());
                continue;
            }
            let (fsm_diags, hits) =
                verify_state_machine_with_scope(fsm, spec, module, imported, display, &opts.z3)?;
            summary.proofs_cached += hits;
            if fsm_diags.is_empty() {
                summary.state_machines_verified += 1;
                if let Some(target) = &fsm.target_method {
                    proved_fns.insert(target.clone());
                }
                if let Some(tc) = &fsm.terminal_check {
                    proved_fns.insert(tc.clone());
                }
            } else {
                spec_diags.extend(fsm_diags);
            }
        }
    }
    Ok(proved_fns)
}

/// Verifies a `## Tests` specification (`SPEC.md` §11.1): syntax, capabilities, signature
/// rules, production-export exclusion, and Stage 8 test/sequence execution.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_tests_spec(
    spec_path: &Path,
    impl_path: Option<&Path>,
    spec: &SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
) -> Result<(), PlimsollError> {
    let Some(impl_path) = impl_path else {
        spec_diags.push(
            Diagnostic::error(
                "export",
                "could not derive companion .rs path for '## Tests'",
            )
            .with_spec(display),
        );
        return Ok(());
    };
    if !impl_path.is_file() {
        spec_diags.push(
            Diagnostic::error(
                "export",
                format!(
                    "missing implementation artifact '{}' for '## Tests'",
                    impl_path.display()
                ),
            )
            .with_spec(display),
        );
        return Ok(());
    }

    let rs_src = std::fs::read_to_string(impl_path)?;
    let syn_file = match syn::parse_file(&rs_src) {
        Ok(f) => f,
        Err(err) => {
            spec_diags.push(
                Diagnostic::error(
                    "check",
                    format!("Rust syntax error in '{}': {err}", impl_path.display()),
                )
                .with_spec(display)
                .with_file(impl_path.display().to_string()),
            );
            return Ok(());
        }
    };

    spec_diags.extend(check_capabilities(&syn_file, spec, display));
    if !spec_diags.is_empty() {
        return Ok(());
    }

    let module = collect_module(&syn_file);
    spec_diags.extend(check_test_exports(&module, spec, display));
    spec_diags
        .extend(crate::runner::tests_exec::check_tests_not_exported_from_lib(impl_path, display));
    if !spec_diags.is_empty() || opts.check_only {
        return Ok(());
    }

    let outcome = crate::runner::tests_exec::run_tests_suite(
        spec,
        &syn_file,
        &rs_src,
        Some(impl_path),
        spec_path,
        opts.z3.cache_dir.as_deref(),
        opts.z3.timeout_secs,
    );
    counters.scenarios_passed += outcome.scenarios_passed;
    spec_diags.extend(outcome.diagnostics);
    if spec_diags.is_empty() && !spec.sequences.is_empty() {
        let seq_outcome = crate::runner::sequence_exec::run_sequences(
            spec,
            &module,
            &syn_file,
            &rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
        );
        counters.scenarios_passed += seq_outcome.scenarios_passed;
        spec_diags.extend(seq_outcome.diagnostics);
    }
    Ok(())
}

pub(crate) fn finalize_expect_failure(
    spec: &SpecDocument,
    display: &str,
    spec_diags: Vec<Diagnostic>,
    out_diags: &mut Vec<Diagnostic>,
) {
    finalize_expect_failure_with(spec.expect_failure.as_ref(), display, spec_diags, out_diags);
}

pub(crate) fn finalize_expect_failure_with(
    expected: Option<&SpecExpectFailure>,
    display: &str,
    spec_diags: Vec<Diagnostic>,
    out_diags: &mut Vec<Diagnostic>,
) {
    let Some(expected) = expected else {
        out_diags.extend(spec_diags);
        return;
    };
    let has_inconclusive = spec_diags.iter().any(Diagnostic::is_inconclusive);
    if has_inconclusive {
        out_diags.push(
            Diagnostic::error(
                "scenario",
                format!(
                    "inconclusive solver or runner outcome cannot satisfy '## Expect Failure' (expected failure at stage '{}' contains {:?})",
                    expected.stage, expected.contains
                ),
            )
            .with_code(crate::spec::report::INCONCLUSIVE_CODE)
            .with_spec(display),
        );
        return;
    }
    let matched = spec_diags.iter().any(|d| {
        d.severity == Severity::Error
            && d.stage == expected.stage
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
