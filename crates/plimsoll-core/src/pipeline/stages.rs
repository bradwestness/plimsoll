//! Proof (Stage 6), executable runner (Stages 8/9), and `## Expect Failure` helpers.

use std::collections::BTreeSet;
use std::path::Path;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::pipeline::{RunCounters, VerifyOptions};
use crate::smt::registry::ImportedScope;
use crate::smt::verify::verify_function_with_scope;
use crate::smt::verify_state_machine;
use crate::spec::{Diagnostic, SpecDocument, VerifySummary};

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
            let (fsm_diags, hits) = verify_state_machine(fsm, spec, module, display, &opts.z3)?;
            summary.proofs_cached += hits;
            if fsm_diags.is_empty() {
                summary.state_machines_verified += 1;
                if let Some(target) = &fsm.target_method {
                    proved_fns.insert(target.clone());
                }
            } else {
                spec_diags.extend(fsm_diags);
            }
        }
    }
    Ok(proved_fns)
}

pub(crate) fn finalize_expect_failure(
    spec: &SpecDocument,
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
