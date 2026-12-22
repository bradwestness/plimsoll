//! Human-readable terminal report formatting for `cargo plimsoll verify` / `check`.

use std::fmt::Write as _;

use plimsoll_core::completeness::completeness_pct;
use plimsoll_core::spec::{Severity, VerifyReport};

pub(crate) fn print_human_report(report: &VerifyReport) {
    if report.passed {
        let mut extras = String::new();
        let scenarios = report.scenarios_passed();
        if scenarios > 0 {
            let _ = write!(extras, ", {scenarios} scenario(s)");
        }
        if report.summary.fuzz_runs > 0 {
            let _ = write!(extras, ", {} fuzz run(s)", report.summary.fuzz_runs);
        }
        if report.summary.simulations_run > 0 {
            let _ = write!(
                extras,
                ", {} simulate seed(s)",
                report.summary.simulations_run
            );
        }
        if let Some(stubs) = report.summary.stub_checks {
            let _ = write!(extras, ", {}/{} stub check(s)", stubs.count, stubs.total);
        }
        if report.summary.unchecked_exports > 0 {
            let _ = write!(
                extras,
                ", {} unchecked export(s)",
                report.summary.unchecked_exports
            );
        }
        if let Some(cov) = report.summary.branch_coverage {
            let pct = completeness_pct(cov);
            let _ = write!(
                extras,
                ", branch coverage {}/{} ({pct}%)",
                cov.count, cov.total
            );
        }
        if let Some(mut_m) = report.summary.mutation_completeness {
            let pct = completeness_pct(mut_m);
            let _ = write!(
                extras,
                ", mutation {}/{} ({pct}%)",
                mut_m.count, mut_m.total
            );
        }
        println!(
            "Plimsoll verification passed: {} spec(s), {} function(s) proved ({} cache hit(s)), {} FSM(s), {} example row(s){extras}.",
            report.summary.specs_checked,
            report.summary.proofs_proved,
            report.summary.proofs_cached,
            report.summary.state_machines_verified,
            report.summary.examples_checked
        );
        for d in report
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
        {
            let loc = format_loc(d.spec.as_deref(), d.line);
            eprintln!(
                "  warning [{stage}] {loc}{msg}",
                stage = d.stage,
                msg = d.message
            );
        }
    } else {
        eprintln!(
            "Plimsoll verification FAILED at stage '{}' ({} diagnostic(s)):",
            report.stage,
            report.diagnostics.len()
        );
        for d in &report.diagnostics {
            let loc = format_loc(d.spec.as_deref(), d.line);
            eprintln!("  [{stage}] {loc}{msg}", stage = d.stage, msg = d.message);
            if let Some(w) = &d.witness {
                eprintln!("    counterexample: {w:?}");
            }
        }
    }
}

fn format_loc(spec: Option<&str>, line: Option<usize>) -> String {
    match (spec, line) {
        (Some(s), Some(l)) => format!("{s}:{l}: "),
        (Some(s), None) => format!("{s}: "),
        _ => String::new(),
    }
}
