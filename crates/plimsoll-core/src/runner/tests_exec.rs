//! Stage 8 (`scenario`) compilation and execution driver for VerifiedMark `## Tests` suites (`SPEC.md` §11.1).

use std::fmt::Write as _;
use std::path::Path;

use crate::analyzer::exports::normalize_type;
use crate::runner::compile::{CompiledTargetExtra, run_harness_with_extra};
use crate::runner::literals::emit_str_expr;
use crate::runner::prelude::HARNESS_PRELUDE;
use crate::runner::{
    ScenarioOutcome, collect_harness_results, file_has_no_std_attr, harness_error_diag,
};
use crate::spec::{Diagnostic, SpecDocument};

/// Executes all zero-argument `-> bool` / `-> ()` test functions declared under `## Tests`.
#[allow(clippy::too_many_arguments)]
pub fn run_tests_suite(
    spec: &SpecDocument,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: Option<&Path>,
    spec_path: &Path,
    cache_dir: Option<&Path>,
    timeout_secs: u32,
) -> ScenarioOutcome {
    let display = spec_path.to_string_lossy();
    let spec_display = display.as_ref();
    let mut outcome = ScenarioOutcome::default();

    if spec.functions.is_empty() {
        return outcome;
    }

    let (bridge, harness, expected) = build_tests_bridge_and_harness(spec);
    let mut augmented_src = String::with_capacity(rs_src.len() + bridge.len());
    augmented_src.push_str(rs_src);
    augmented_src.push_str(&bridge);

    let has_no_std = file_has_no_std_attr(syn_file);
    let extra = CompiledTargetExtra {
        force_standalone: true,
        include_enclosing_lib: true,
        ..CompiledTargetExtra::default()
    };

    let run = match run_harness_with_extra(
        &augmented_src,
        impl_path,
        has_no_std,
        &harness,
        cache_dir,
        timeout_secs,
        Some(spec),
        &extra,
    ) {
        Ok(r) => r,
        Err(msg) => {
            outcome
                .diagnostics
                .push(harness_error_diag("scenario", msg, spec_display));
            return outcome;
        }
    };

    collect_harness_results(&run, &expected, spec_display, "scenario", &mut outcome);
    for diag in &mut outcome.diagnostics {
        if let Some(rest) = diag.message.strip_prefix("Scenario 'test ")
            && let Some((_, detail)) = rest.split_once("' failed: ")
        {
            diag.message = detail.to_string();
        }
    }
    outcome
}

fn build_tests_bridge_and_harness(
    spec: &SpecDocument,
) -> (String, String, Vec<(&'static str, &str, String)>) {
    let mut bridge = String::from("\n#[doc(hidden)]\npub mod __plimsoll_tests_bridge {\n");
    let mut harness = String::with_capacity(4096);
    harness.push_str(HARNESS_PRELUDE);
    let mut expected: Vec<(&'static str, &str, String)> = Vec::new();

    for (idx, spec_fn) in spec.functions.iter().enumerate() {
        let is_bool = normalize_type(&spec_fn.return_type) == "bool";
        let fn_name = &spec_fn.name;
        if is_bool {
            let _ = writeln!(
                bridge,
                "    pub fn __test_{idx}() -> bool {{ super::{fn_name}() }}"
            );
        } else {
            let _ = writeln!(
                bridge,
                "    pub fn __test_{idx}() {{ super::{fn_name}(); }}"
            );
        }

        let target_lit = emit_str_expr(fn_name);
        let label = format!("test {fn_name}");
        let label_lit = emit_str_expr(&label);
        expected.push(("scenario", fn_name.as_str(), label));

        let _ = writeln!(harness, "fn __run_test_{idx}() {{");
        harness.push_str("    let outcome: Result<(), String> = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {\n");
        if is_bool {
            let _ = writeln!(
                harness,
                "        if !plimsoll_target::__plimsoll_tests_bridge::__test_{idx}() {{ return Err(format!(\"test '{{}}' returned false\", {target_lit})); }}"
            );
        } else {
            let _ = writeln!(
                harness,
                "        plimsoll_target::__plimsoll_tests_bridge::__test_{idx}();"
            );
        }
        harness.push_str("        Ok(())\n");
        harness.push_str("    })) {\n");
        harness.push_str("        Ok(res) => res,\n");
        let _ = writeln!(
            harness,
            "        Err(payload) => Err(format!(\"test '{fn_name}' panicked: {{}}\", __panic_msg(payload))),"
        );
        harness.push_str("    };\n");
        harness.push_str("    match outcome {\n");
        let _ = writeln!(
            harness,
            "        Ok(()) => __emit_result(\"scenario\", {target_lit}, {label_lit}, {}, true, 1, None, &[]),",
            spec_fn.line
        );
        let _ = writeln!(
            harness,
            "        Err(err) => __emit_result(\"scenario\", {target_lit}, {label_lit}, {}, false, 1, Some(&err), &[]),",
            spec_fn.line
        );
        harness.push_str("    }\n}\n");
    }
    bridge.push_str("}\n");

    harness.push_str("fn main() {\n");
    for idx in 0..spec.functions.len() {
        let _ = writeln!(harness, "    __run_test_{idx}();");
    }
    harness.push_str("}\n");
    (bridge, harness, expected)
}

/// Validates that a `## Tests` implementation file is NOT publicly exported from a Cargo library
/// crate (`SPEC.md` §11.1: `## Tests` functions are excluded from production exports).
pub fn check_tests_not_exported_from_lib(impl_path: &Path, spec_display: &str) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    if crate::runner::crate_context::is_publicly_exported_from_library(impl_path) {
        diags.push(
            Diagnostic::error(
                "export",
                format!(
                    "'## Tests' module '{}' must be excluded from production library exports (do not expose it via `pub mod` in `lib.rs`)",
                    impl_path.display()
                ),
            )
            .with_spec(spec_display),
        );
    }
    diags
}
