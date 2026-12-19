//! Stage 8 (`scenario`) execution driver for VerifiedMark `#### Scenario:` and `#### Fuzz` blocks.

mod cargo_context;
pub mod codegen;
pub mod compile;
mod crate_context;
mod crate_overlay;
pub mod deps;
mod examples;
pub mod fuzz_ast;
mod fuzz_codegen;
mod literal_encoding;
pub mod literals;
mod macro_inputs;
pub mod prelude;
mod proc_exec;
pub mod scenario_ast;
pub mod scenario_call;
mod scenario_then;
mod scope_audit;
pub mod sequence_ast;
pub(crate) mod sequence_bind;
pub mod sequence_exec;
mod sequence_qualify;
pub mod sim_runtime;
pub mod simulate_ast;
pub mod simulate_codegen;
pub mod tests_exec;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use crate::analyzer::ParsedModule;
use crate::runner::codegen::generate_execution_harness;
use crate::runner::compile::{CompiledTargetExtra, run_harness_with_extra};
use crate::runner::examples::{ParsedExample, parse_examples};
use crate::runner::fuzz_ast::{ParsedFuzz, parse_fuzz_block};
use crate::runner::scenario_ast::{ParsedScenario, parse_scenario};
use crate::runner::sim_runtime::discover_host_traits;
use crate::runner::simulate_ast::parse_simulate_block;
use crate::runner::simulate_codegen::generate_simulate_harness;
use crate::spec::{Diagnostic, SpecDocument};

const RESULT_PREFIX: &str = "__PLIMSOLL_RESULT__:";

/// Aggregated outcome of executing all `#### Scenario:` and `#### Fuzz` blocks in a spec.
#[derive(Debug, Clone, Default)]
pub struct ScenarioOutcome {
    /// Number of inline example rows that passed.
    pub examples_checked: usize,
    /// Number of `#### Scenario:` blocks that passed.
    pub scenarios_passed: usize,
    /// Total number of `#### Fuzz` runs that passed across all fuzz blocks.
    pub fuzz_runs_passed: usize,
    /// Failure diagnostics emitted at `stage = "scenario"`.
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Deserialize)]
struct HarnessResultLine {
    kind: String,
    target: String,
    label: String,
    line: usize,
    passed: bool,
    runs: usize,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    witness: BTreeMap<String, String>,
}

/// Executes every `#### Scenario:` and `#### Fuzz` block declared in `spec` against `rs_src`.
#[allow(clippy::too_many_arguments)]
pub fn run_scenarios_and_fuzz(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_path: impl AsRef<Path>,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    seed_override: Option<u64>,
) -> ScenarioOutcome {
    run_scenarios_and_fuzz_with_extra(
        spec,
        module,
        syn_file,
        rs_src,
        impl_path,
        spec_path,
        cache_dir,
        timeout_secs,
        seed_override,
        &CompiledTargetExtra::default(),
    )
    .0
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_scenarios_and_fuzz_with_extra(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_path: impl AsRef<Path>,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    seed_override: Option<u64>,
    extra: &CompiledTargetExtra,
) -> (ScenarioOutcome, Option<String>) {
    let spec_path = spec_path.as_ref();
    let display = spec_path.to_string_lossy();
    let spec_display = display.as_ref();
    let mut outcome = ScenarioOutcome::default();
    let host_traits = discover_host_traits(syn_file);
    let host_trait_names: BTreeSet<String> = host_traits.iter().map(|t| t.name.clone()).collect();

    let constants = spec
        .constants
        .iter()
        .map(|c| (c.name.as_str(), c.raw_value.as_str()))
        .collect();
    let mut parsed_examples = Vec::new();
    let mut parsed_scenarios = Vec::new();
    let mut parsed_fuzz = Vec::new();
    let spec_dir = spec_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    for spec_fn in &spec.functions {
        match parse_examples(spec_fn, module, &constants, &host_trait_names, spec_dir) {
            Ok(rows) => parsed_examples.extend(rows),
            Err(msg) => outcome.diagnostics.push(
                Diagnostic::error("scenario", msg)
                    .with_spec(spec_display)
                    .with_target(&spec_fn.name)
                    .with_line(spec_fn.line),
            ),
        }
        for sc in &spec_fn.scenarios {
            match parse_scenario(
                &spec_fn.name,
                spec_fn.line,
                sc,
                module,
                &spec.functions,
                &host_trait_names,
            ) {
                Ok(parsed) => parsed_scenarios.push(parsed),
                Err(msg) => outcome.diagnostics.push(
                    Diagnostic::error("scenario", msg)
                        .with_spec(spec_display)
                        .with_target(&spec_fn.name)
                        .with_line(spec_fn.line),
                ),
            }
        }
        for (fz_idx, fz) in spec_fn.fuzz.iter().enumerate() {
            match parse_fuzz_block(spec_fn, spec, fz, fz_idx) {
                Ok(parsed) => parsed_fuzz.push(parsed),
                Err(msg) => outcome.diagnostics.push(
                    Diagnostic::error("scenario", msg)
                        .with_spec(spec_display)
                        .with_target(&spec_fn.name)
                        .with_line(spec_fn.line),
                ),
            }
        }
    }

    if !outcome.diagnostics.is_empty()
        || (parsed_examples.is_empty() && parsed_scenarios.is_empty() && parsed_fuzz.is_empty())
    {
        return (outcome, None);
    }

    let expected = expected_execution_results(&parsed_examples, &parsed_scenarios, &parsed_fuzz);
    let harness_src = generate_execution_harness(
        &parsed_examples,
        &parsed_scenarios,
        &parsed_fuzz,
        &host_traits,
        seed_override,
    );
    let has_no_std = file_has_no_std_attr(syn_file);

    let run = match run_harness_with_extra(
        rs_src,
        impl_path,
        has_no_std,
        &harness_src,
        cache_dir,
        timeout_secs,
        Some(spec),
        extra,
    ) {
        Ok(r) => r,
        Err(msg) => {
            outcome
                .diagnostics
                .push(harness_error_diag("scenario", msg, spec_display));
            return (outcome, None);
        }
    };

    collect_harness_results(&run, &expected, spec_display, "scenario", &mut outcome);
    (outcome, Some(run.stdout))
}

fn expected_execution_results<'a>(
    examples: &'a [ParsedExample],
    scenarios: &'a [ParsedScenario],
    fuzz: &'a [ParsedFuzz],
) -> Vec<(&'static str, &'a str, String)> {
    let mut expected: Vec<(&str, &str, String)> = examples
        .iter()
        .map(|row| {
            (
                "example",
                row.invocation.owner_fn.as_str(),
                row.invocation.label.clone(),
            )
        })
        .collect();
    for sc in scenarios {
        expected.push(("scenario", sc.owner_fn.as_str(), sc.label.clone()));
    }
    for fz in fuzz {
        expected.push((
            "fuzz",
            fz.owner_fn.as_str(),
            format!("fuzz#{}", fz.block_index + 1),
        ));
    }
    expected
}

fn collect_harness_results(
    run: &crate::runner::compile::RunOutput,
    expected: &[(&str, &str, String)],
    spec_display: &str,
    stage: &str,
    outcome: &mut ScenarioOutcome,
) {
    let mut records = Vec::new();
    for line in run.stdout.lines() {
        if let Some(json_str) = line.strip_prefix(RESULT_PREFIX) {
            match serde_json::from_str::<HarnessResultLine>(json_str) {
                Ok(rec) => records.push(rec),
                Err(err) => {
                    outcome.diagnostics.push(
                        Diagnostic::error(stage, format!("malformed harness result record: {err}"))
                            .with_spec(spec_display),
                    );
                }
            }
        }
    }

    for rec in &records {
        if rec.passed {
            match rec.kind.as_str() {
                "example" => outcome.examples_checked += 1,
                "scenario" => outcome.scenarios_passed += 1,
                "fuzz" | "simulate" => outcome.fuzz_runs_passed += rec.runs,
                _ => {}
            }
        } else {
            let detail = rec
                .error
                .as_deref()
                .unwrap_or("scenario/fuzz assertion failed");
            let msg = if rec.kind == "scenario" {
                format!("Scenario '{}' failed: {detail}", rec.label)
            } else if rec.kind == "example" {
                format!("{} failed: {detail}", rec.label)
            } else {
                detail.to_string()
            };
            let witness = crate::spec::Witness::from_string_map(&rec.kind, rec.witness.clone());
            outcome.diagnostics.push(
                Diagnostic::error(stage, msg)
                    .with_spec(spec_display)
                    .with_target(&rec.target)
                    .with_line(rec.line)
                    .with_witness(witness),
            );
        }
    }

    let order_matches = records.len() == expected.len()
        && records
            .iter()
            .zip(expected.iter())
            .all(|(r, (k, t, l))| r.kind == *k && r.target == *t && r.label == *l);

    if !run.success || !order_matches {
        let stderr_note = if run.stderr.trim().is_empty() {
            String::new()
        } else {
            format!(": {}", run.stderr.trim())
        };
        outcome.diagnostics.push(
            Diagnostic::error(
                stage,
                format!(
                    "{stage} harness result mismatch (received {} of {} expected record(s)){stderr_note}",
                    records.len(),
                    expected.len()
                ),
            )
            .with_spec(spec_display),
        );
    }
}

/// Aggregated outcome of executing all `#### Simulate` blocks in a spec.
#[derive(Debug, Clone, Default)]
pub struct SimulateOutcome {
    /// Total number of `#### Simulate` seeds executed and passed.
    pub simulate_seeds_passed: usize,
    /// Failure diagnostics emitted at `stage = "simulate"`.
    pub diagnostics: Vec<Diagnostic>,
}

/// Executes every `#### Simulate` block declared in `spec` against `rs_src` (Stage 9).
#[allow(clippy::too_many_arguments)]
pub fn run_simulate(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_display: &str,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    seed_override: Option<u64>,
) -> SimulateOutcome {
    run_simulate_with_extra(
        spec,
        module,
        syn_file,
        rs_src,
        impl_path,
        spec_display,
        cache_dir,
        timeout_secs,
        seed_override,
        &CompiledTargetExtra::default(),
    )
    .0
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_simulate_with_extra(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_display: &str,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
    seed_override: Option<u64>,
    extra: &CompiledTargetExtra,
) -> (SimulateOutcome, Option<String>) {
    let mut outcome = SimulateOutcome::default();
    let host_traits = discover_host_traits(syn_file);
    let host_trait_names: BTreeSet<String> = host_traits.iter().map(|t| t.name.clone()).collect();

    let mut parsed_sims = Vec::new();
    for spec_fn in &spec.functions {
        for (sim_idx, sim) in spec_fn.simulate.iter().enumerate() {
            match parse_simulate_block(spec_fn, sim, sim_idx, module, &host_trait_names) {
                Ok(parsed) => parsed_sims.push(parsed),
                Err(msg) => outcome.diagnostics.push(
                    Diagnostic::error("simulate", msg)
                        .with_spec(spec_display)
                        .with_target(&spec_fn.name)
                        .with_line(spec_fn.line),
                ),
            }
        }
    }

    if !outcome.diagnostics.is_empty() || parsed_sims.is_empty() {
        return (outcome, None);
    }

    if let Some(override_seed) = seed_override {
        for sim in &mut parsed_sims {
            sim.seed_start = override_seed;
        }
    }

    let expected: Vec<(&str, &str, String)> = parsed_sims
        .iter()
        .map(|s| {
            (
                "simulate",
                s.owner_fn.as_str(),
                format!("simulate#{}", s.block_index + 1),
            )
        })
        .collect();
    let harness_src = generate_simulate_harness(&parsed_sims, &host_traits);
    let has_no_std = file_has_no_std_attr(syn_file);

    let run = match run_harness_with_extra(
        rs_src,
        impl_path,
        has_no_std,
        &harness_src,
        cache_dir,
        timeout_secs,
        Some(spec),
        extra,
    ) {
        Ok(r) => r,
        Err(msg) => {
            outcome
                .diagnostics
                .push(harness_error_diag("simulate", msg, spec_display));
            return (outcome, None);
        }
    };

    let mut stage8_proxy = ScenarioOutcome::default();
    collect_harness_results(&run, &expected, spec_display, "simulate", &mut stage8_proxy);
    outcome.simulate_seeds_passed = stage8_proxy.fuzz_runs_passed;
    outcome.diagnostics = stage8_proxy.diagnostics;
    (outcome, Some(run.stdout))
}

pub(crate) fn harness_error_diag(stage: &str, msg: String, spec_display: &str) -> Diagnostic {
    let low = msg.to_ascii_lowercase();
    let is_inconclusive = low.contains("timed out")
        || low.contains("timeout")
        || low.contains("resource exhaustion")
        || low.contains("out of memory");
    let diag = Diagnostic::error(stage, msg).with_spec(spec_display);
    if is_inconclusive {
        diag.with_code(crate::spec::report::INCONCLUSIVE_CODE)
    } else {
        diag
    }
}

fn file_has_no_std_attr(file: &syn::File) -> bool {
    file.attrs.iter().any(|attr| {
        attr.path().is_ident("no_std")
            || attr.path().is_ident("no_core")
            || (attr.path().is_ident("cfg_attr")
                && matches!(&attr.meta, syn::Meta::List(ml) if ml.tokens.to_string().contains("no_std")))
    })
}
