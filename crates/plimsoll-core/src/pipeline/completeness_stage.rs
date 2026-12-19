//! Pipeline glue for optional Stage 10 (`coverage`) and Stage 11 (`mutation`) completeness gates.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::completeness::{completeness_pct, run_coverage_stage, run_mutation_stage};
use crate::pipeline::{RunCounters, VerifyOptions};
use crate::smt::registry::ImportedScope;
use crate::spec::{CompletenessMetric, Diagnostic, Severity, SpecDocument, VerifySummary};

pub(crate) fn has_errors(diags: &[Diagnostic]) -> bool {
    diags.iter().any(|d| d.severity == Severity::Error)
}

fn add_metric(slot: &mut Option<CompletenessMetric>, delta: CompletenessMetric) {
    let cur = slot.get_or_insert(CompletenessMetric::default());
    cur.count += delta.count;
    cur.total += delta.total;
}

/// Runs optional Stage 10 (`coverage`) and Stage 11 (`mutation`) on a single verified behavior spec.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_completeness_stages(
    spec: &SpecDocument,
    merged_module: &ParsedModule,
    imported: &ImportedScope,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    spec_path: &Path,
    display: &str,
    proved_fns: &BTreeSet<String>,
    opts: &VerifyOptions,
    spec_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
) -> Result<(), PlimsollError> {
    let expects_stage = spec.expect_failure.as_ref().map(|e| e.stage.as_str());

    // Stage 10: optional branch coverage measurement
    if opts.run_coverage() {
        let cov = run_coverage_stage(
            spec,
            merged_module,
            syn_file,
            rs_src,
            impl_path,
            spec_path,
            opts,
        );
        spec_diags.extend(cov.diagnostics);
        if !has_errors(spec_diags) {
            if expects_stage == Some("coverage") {
                if let Some(min_pct) = opts.min_coverage {
                    let actual_pct = completeness_pct(cov.metric);
                    if actual_pct < min_pct {
                        spec_diags.push(
                            Diagnostic::error(
                                "coverage",
                                format!(
                                    "branch coverage {}/{} ({actual_pct}%) is below required minimum {min_pct}%",
                                    cov.metric.count, cov.metric.total
                                ),
                            )
                            .with_spec(display),
                        );
                    }
                }
            } else {
                add_metric(&mut counters.summary.branch_coverage, cov.metric);
            }
        }
    }

    if has_errors(spec_diags) {
        return Ok(());
    }

    // Stage 11: optional mutation completeness testing
    if opts.run_mutation() {
        let mut_out = run_mutation_stage(
            spec,
            merged_module,
            imported,
            syn_file,
            rs_src,
            impl_path,
            spec_path,
            display,
            proved_fns,
            opts,
        )?;
        spec_diags.extend(mut_out.diagnostics);
        if expects_stage == Some("mutation") {
            if let Some(min_pct) = opts.min_mutation {
                let actual_pct = completeness_pct(mut_out.metric);
                if actual_pct < min_pct {
                    spec_diags.push(
                        Diagnostic::error(
                            "mutation",
                            format!(
                                "mutation completeness {}/{} ({actual_pct}%) is below required minimum {min_pct}%",
                                mut_out.metric.count, mut_out.metric.total
                            ),
                        )
                        .with_spec(display),
                    );
                }
            }
        } else {
            add_metric(&mut counters.summary.mutation_completeness, mut_out.metric);
        }
    }

    Ok(())
}

/// Enforces aggregate `--min-coverage` / `--min-mutation` thresholds across a verification run
/// when all earlier stages succeeded.
pub(crate) fn enforce_completeness_thresholds(
    opts: &VerifyOptions,
    summary: &mut VerifySummary,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if opts.check_only || has_errors(diagnostics) {
        return;
    }
    if opts.run_coverage() {
        let metric = *summary
            .branch_coverage
            .get_or_insert(CompletenessMetric::default());
        if let Some(min_pct) = opts.min_coverage {
            let actual_pct = completeness_pct(metric);
            if actual_pct < min_pct {
                diagnostics.push(Diagnostic::error(
                    "coverage",
                    format!(
                        "branch coverage {}/{} ({actual_pct}%) is below required minimum {min_pct}%",
                        metric.count, metric.total
                    ),
                ));
                return;
            }
        }
    }
    if opts.run_mutation() {
        let metric = *summary
            .mutation_completeness
            .get_or_insert(CompletenessMetric::default());
        if let Some(min_pct) = opts.min_mutation {
            let actual_pct = completeness_pct(metric);
            if actual_pct < min_pct {
                diagnostics.push(Diagnostic::error(
                    "mutation",
                    format!(
                        "mutation completeness {}/{} ({actual_pct}%) is below required minimum {min_pct}%",
                        metric.count, metric.total
                    ),
                ));
            }
        }
    }
}

pub(crate) fn format_passing_message(summary: &VerifySummary) -> String {
    let mut msg = format!(
        "Verified {} spec(s): {} proof(s) proved ({} cached), {} example row(s), {} state machine(s)",
        summary.specs_checked,
        summary.proofs_proved,
        summary.proofs_cached,
        summary.examples_checked,
        summary.state_machines_verified,
    );
    if let Some(cov) = summary.branch_coverage {
        let pct = completeness_pct(cov);
        let _ = write!(
            msg,
            ", branch coverage {}/{} ({pct}%)",
            cov.count, cov.total
        );
    }
    if let Some(mut_m) = summary.mutation_completeness {
        let pct = completeness_pct(mut_m);
        let _ = write!(msg, ", mutation {}/{} ({pct}%)", mut_m.count, mut_m.total);
    }
    msg.push('.');
    msg
}
