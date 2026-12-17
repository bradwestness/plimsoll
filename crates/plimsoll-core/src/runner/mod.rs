//! Stage 8 (`scenario`) execution driver for VerifiedMark `#### Scenario:` and `#### Fuzz` blocks.

pub mod codegen;
pub mod compile;
pub mod fuzz_ast;
pub mod literals;
pub mod prelude;
pub mod scenario_ast;
pub mod scenario_call;
pub mod sim_runtime;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use crate::analyzer::ParsedModule;
use crate::runner::codegen::generate_harness;
use crate::runner::compile::compile_and_run_harness;
use crate::runner::fuzz_ast::parse_fuzz_block;
use crate::runner::scenario_ast::parse_scenario;
use crate::runner::sim_runtime::discover_host_traits;
use crate::spec::{Diagnostic, SpecDocument};

const RESULT_PREFIX: &str = "__PLIMSOLL_RESULT__:";

/// Aggregated outcome of executing all `#### Scenario:` and `#### Fuzz` blocks in a spec.
#[derive(Debug, Clone, Default)]
pub struct ScenarioOutcome {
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
pub fn run_scenarios_and_fuzz(
    spec: &SpecDocument,
    module: &ParsedModule,
    syn_file: &syn::File,
    rs_src: &str,
    spec_display: &str,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
) -> ScenarioOutcome {
    let mut outcome = ScenarioOutcome::default();
    let host_traits = discover_host_traits(syn_file);
    let host_trait_names: BTreeSet<String> = host_traits.iter().map(|t| t.name.clone()).collect();

    let mut parsed_scenarios = Vec::new();
    let mut parsed_fuzz = Vec::new();

    for spec_fn in &spec.functions {
        for sc in &spec_fn.scenarios {
            match parse_scenario(&spec_fn.name, spec_fn.line, sc, module, &host_trait_names) {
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

    if !outcome.diagnostics.is_empty() || (parsed_scenarios.is_empty() && parsed_fuzz.is_empty()) {
        return outcome;
    }

    let mut expected: Vec<(&str, &str, String)> = Vec::new();
    for sc in &parsed_scenarios {
        expected.push(("scenario", sc.owner_fn.as_str(), sc.label.clone()));
    }
    for fz in &parsed_fuzz {
        expected.push((
            "fuzz",
            fz.owner_fn.as_str(),
            format!("fuzz#{}", fz.block_index + 1),
        ));
    }
    let harness_src = generate_harness(&parsed_scenarios, &parsed_fuzz, &host_traits);
    let has_no_std = file_has_no_std_attr(syn_file);

    let run =
        match compile_and_run_harness(rs_src, has_no_std, &harness_src, cache_dir, timeout_secs) {
            Ok(r) => r,
            Err(msg) => {
                outcome
                    .diagnostics
                    .push(Diagnostic::error("scenario", msg).with_spec(spec_display));
                return outcome;
            }
        };

    collect_harness_results(&run, &expected, spec_display, &mut outcome);
    outcome
}

fn collect_harness_results(
    run: &crate::runner::compile::RunOutput,
    expected: &[(&str, &str, String)],
    spec_display: &str,
    outcome: &mut ScenarioOutcome,
) {
    let mut records = Vec::new();
    for line in run.stdout.lines() {
        if let Some(json_str) = line.strip_prefix(RESULT_PREFIX) {
            match serde_json::from_str::<HarnessResultLine>(json_str) {
                Ok(rec) => records.push(rec),
                Err(err) => {
                    outcome.diagnostics.push(
                        Diagnostic::error(
                            "scenario",
                            format!("malformed harness result record: {err}"),
                        )
                        .with_spec(spec_display),
                    );
                }
            }
        }
    }

    for rec in &records {
        if rec.passed {
            match rec.kind.as_str() {
                "scenario" => outcome.scenarios_passed += 1,
                "fuzz" => outcome.fuzz_runs_passed += rec.runs,
                _ => {}
            }
        } else {
            let detail = rec
                .error
                .as_deref()
                .unwrap_or("scenario/fuzz assertion failed");
            let msg = if rec.kind == "scenario" {
                format!("Scenario '{}' failed: {detail}", rec.label)
            } else {
                detail.to_string()
            };
            outcome.diagnostics.push(
                Diagnostic::error("scenario", msg)
                    .with_spec(spec_display)
                    .with_target(&rec.target)
                    .with_line(rec.line)
                    .with_witness(rec.witness.clone()),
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
                "scenario",
                format!(
                    "scenario/fuzz harness result mismatch (received {} of {} expected record(s)){stderr_note}",
                    records.len(),
                    expected.len()
                ),
            )
            .with_spec(spec_display),
        );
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
