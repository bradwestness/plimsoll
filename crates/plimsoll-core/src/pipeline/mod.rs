//! Multi-stage VerifiedMark verification pipeline (`SPEC.md` §12, 12 canonical stages).

mod completeness_stage;
mod discovery;
mod evidence;
pub(crate) mod stages;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use discovery::discover_specs_checked;
pub use discovery::{companion_impl_path, discover_specs};
use evidence::record_evidence_if_ok;

use crate::analyzer::{check_capabilities, check_exports, collect_module};
use crate::manifest::bindings::{verify_bindings, verify_implements};
use crate::manifest::deps_audit::find_dependencies_section;
use crate::manifest::imports::verify_imports;
use crate::manifest::topology::verify_topology;
use crate::manifest::{audit_crate_manifest, compose_with_ancestors, is_crate_manifest};
use crate::pipeline::completeness_stage::{
    enforce_completeness_thresholds, format_passing_message, has_errors, run_completeness_stages,
};
use crate::pipeline::stages::{
    finalize_expect_failure, finalize_expect_failure_with, run_exec_stages, run_proof_stage,
    verify_tests_spec,
};
use crate::runner::sequence_bind::verify_sequence_dependencies;
use crate::smt::Z3Config;
use crate::smt::registry::{VerifiedModuleEntry, VerifiedRegistry};
use crate::smt::verify::parse_int_constant;
use crate::spec::{
    Diagnostic, DocumentKind, OverflowMode, Severity, SpecDocument, ToolInfo, VerificationEvidence,
    VerifyReport, VerifySummary, parse_document,
};
use crate::{PROFILE_ID, PlimsollError, REPORT_SCHEMA_VERSION};

/// Options controlling [`verify_paths`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Z3 solver and proof-cache configuration.
    pub z3: Z3Config,
    /// When `true`, skip Z3 proofs (parse + capability + export checks only).
    pub check_only: bool,
    /// Optional explicit implementation file path overriding auto-resolution (single-spec calls).
    pub implementation_path: Option<PathBuf>,
    /// Optional arithmetic overflow verification mode override.
    pub overflow_override: Option<OverflowMode>,
    /// Optional deterministic seed override for scenario, fuzz, and simulation execution.
    pub seed_override: Option<u64>,
    /// Optional subset of function names for targeted SMT proving (`verifiedmark_prove_fn`).
    pub function_filter: Option<BTreeSet<String>>,
    /// Optional path to a JSON attestations file for cross-profile `## Imports` receipts.
    pub attestations_path: Option<PathBuf>,
    /// Enable optional Stage 10 (`coverage`) deterministic branch coverage measurement.
    pub coverage: bool,
    /// Optional minimum branch coverage percentage (`0..=100`); implies `coverage = true`.
    pub min_coverage: Option<u8>,
    /// Enable optional Stage 11 (`mutation`) deterministic mutation completeness testing.
    pub mutation: bool,
    /// Optional minimum mutation completeness percentage (`0..=100`); implies `mutation = true`.
    pub min_mutation: Option<u8>,
}

impl VerifyOptions {
    /// Returns `true` when Stage 10 (`coverage`) is enabled directly or via `min_coverage`.
    pub const fn run_coverage(&self) -> bool {
        self.coverage || self.min_coverage.is_some()
    }

    /// Returns `true` when Stage 11 (`mutation`) is enabled directly or via `min_mutation`.
    pub const fn run_mutation(&self) -> bool {
        self.mutation || self.min_mutation.is_some()
    }
}

#[derive(Default)]
pub(crate) struct RunCounters {
    pub(crate) summary: VerifySummary,
    pub(crate) scenarios_passed: usize,
    pub(crate) digests: BTreeMap<String, String>,
    pub(crate) evidence: Vec<VerificationEvidence>,
}

/// Verifies all `*.rs.v.md` specs under `paths` and returns a canonical `verifiedmark-report/0.3`.
pub fn verify_paths(
    paths: &[PathBuf],
    opts: &VerifyOptions,
) -> Result<VerifyReport, PlimsollError> {
    let (specs, mut diagnostics) = discover_specs_checked(paths);
    let mut counters = RunCounters::default();
    let mut registry = VerifiedRegistry::default();

    for spec_path in specs {
        verify_single_spec(
            &spec_path,
            opts,
            &mut registry,
            &mut diagnostics,
            &mut counters,
        )?;
    }

    enforce_completeness_thresholds(opts, &mut counters.summary, &mut diagnostics);

    let first_fail = diagnostics.iter().find(|d| d.severity == Severity::Error);
    let passed = first_fail.is_none();
    let stage = first_fail.map_or_else(|| "ok".to_string(), |d| d.stage.clone());
    let message = if passed {
        format_passing_message(&counters.summary)
    } else {
        first_fail.map_or_else(|| "Verification failed.".to_string(), |d| d.message.clone())
    };
    let extensions = (counters.scenarios_passed > 0).then(|| {
        let mut map: BTreeMap<String, Value> = BTreeMap::new();
        map.insert(
            "scenarios_passed".to_string(),
            json!(counters.scenarios_passed),
        );
        map
    });

    Ok(VerifyReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        profile: PROFILE_ID.to_string(),
        tool: Some(ToolInfo::plimsoll()),
        passed,
        stage,
        message: Some(message),
        summary: counters.summary,
        diagnostics,
        reports: None,
        digests: (!counters.digests.is_empty()).then_some(counters.digests),
        evidence: (!counters.evidence.is_empty()).then_some(counters.evidence),
        extensions,
    })
}

fn verify_single_spec(
    spec_path: &Path,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    out_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
) -> Result<(), PlimsollError> {
    counters.summary.specs_checked += 1;
    let display = spec_path.display().to_string();
    let raw_bytes = std::fs::read(spec_path)?;
    let text = String::from_utf8(raw_bytes.clone()).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("spec '{display}' is not valid UTF-8: {e}"),
        )
    })?;
    let prev_out_len = out_diags.len();

    // Stage 1: parse + ancestor manifest monotonic composition
    let parsed = parse_document(&text, Some(&display));
    let Some(raw_spec) = parsed.spec else {
        finalize_expect_failure_with(
            parsed.expect_failure.as_ref(),
            &display,
            parsed.diagnostics,
            out_diags,
        );
        record_evidence_if_ok(
            spec_path,
            &raw_bytes,
            None,
            None,
            opts,
            &out_diags[prev_out_len..],
            counters,
        );
        return Ok(());
    };
    let (mut spec, mut spec_diags) = compose_with_ancestors(spec_path, &raw_spec, &display)?;
    if let Some(ov) = opts.overflow_override {
        spec.limits.overflow = ov;
        spec.limits.overflow_explicit = true;
    }
    let impl_path = opts
        .implementation_path
        .clone()
        .or_else(|| companion_impl_path(spec_path));
    if spec_diags.is_empty() {
        verify_composed_spec(
            spec_path,
            impl_path.as_deref(),
            &spec,
            &display,
            opts,
            registry,
            &mut spec_diags,
            counters,
        )?;
    }
    finalize_expect_failure(&spec, &display, spec_diags, out_diags);
    record_evidence_if_ok(
        spec_path,
        &raw_bytes,
        Some(&spec),
        impl_path.as_deref(),
        opts,
        &out_diags[prev_out_len..],
        counters,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_composed_spec(
    spec_path: &Path,
    impl_path: Option<&Path>,
    spec: &SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    spec_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
) -> Result<(), PlimsollError> {
    // Stage 2: federated `## Imports`, closed-world `## Topology`, & sequence receiver bindings
    if !spec.imports.is_empty() {
        spec_diags.extend(verify_imports(spec_path, spec, display, opts, registry)?);
    }
    if spec_diags.is_empty() && spec.topology.is_some() {
        spec_diags.extend(verify_topology(spec_path, impl_path, spec, display)?);
    }
    if spec_diags.is_empty() && !spec.sequences.is_empty() {
        spec_diags.extend(verify_sequence_dependencies(spec_path, spec, display));
    }
    if !spec_diags.is_empty() {
        return Ok(());
    }

    if find_dependencies_section(spec).is_some() && !is_crate_manifest(spec_path) {
        spec_diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "'## Dependencies' is only allowed in '_crate.rs.v.md' manifests, not '{display}'"
                ),
            )
            .with_spec(display),
        );
        return Ok(());
    }

    if spec.document_kind != DocumentKind::Behavior {
        return verify_non_behavior_spec(
            spec_path, impl_path, spec, display, opts, registry, spec_diags, counters,
        );
    }

    let Some(impl_path) = impl_path else {
        spec_diags.push(
            Diagnostic::error("export", "could not derive companion .rs path").with_spec(display),
        );
        return Ok(());
    };

    if !spec.bindings.is_empty() {
        let b_out = verify_bindings(spec_path, spec, display, opts, registry)?;
        counters.summary.proofs_proved += b_out.functions_proved;
        counters.summary.proofs_cached += b_out.cache_hits;
        spec_diags.extend(b_out.diagnostics);
        if !spec_diags.is_empty() {
            return Ok(());
        }
    }

    verify_behavior_impl(
        spec_path, impl_path, spec, display, opts, registry, spec_diags, counters,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_non_behavior_spec(
    spec_path: &Path,
    impl_path: Option<&Path>,
    spec: &SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    spec_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
) -> Result<(), PlimsollError> {
    if spec.document_kind == DocumentKind::Manifest {
        if is_crate_manifest(spec_path) {
            spec_diags.extend(audit_crate_manifest(spec_path, spec, display)?);
        }
        if spec_diags.is_empty() && !spec.bindings.is_empty() {
            let b_out = verify_bindings(spec_path, spec, display, opts, registry)?;
            counters.summary.proofs_proved += b_out.functions_proved;
            counters.summary.proofs_cached += b_out.cache_hits;
            spec_diags.extend(b_out.diagnostics);
        }
    } else if spec.document_kind == DocumentKind::Tests {
        verify_tests_spec(
            spec_path, impl_path, spec, display, opts, spec_diags, counters,
        )?;
    } else if spec.document_kind == DocumentKind::Interface
        && let Some(p) = impl_path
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
            .with_spec(display),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_behavior_impl(
    spec_path: &Path,
    impl_path: &Path,
    spec: &SpecDocument,
    display: &str,
    opts: &VerifyOptions,
    registry: &mut VerifiedRegistry,
    spec_diags: &mut Vec<Diagnostic>,
    counters: &mut RunCounters,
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
                .with_spec(display)
                .with_file(impl_path.display().to_string()),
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
    let mut module = collect_module(&syn_file);
    module.loop_invariants = crate::analyzer::collect::extract_loop_invariants(&rs_src);
    spec_diags.extend(check_exports(&module, spec, display));
    if !spec_diags.is_empty() {
        return Ok(());
    }

    if !spec.implements.is_empty() {
        let impl_out = verify_implements(spec_path, spec, impl_path, display, opts, registry)?;
        counters.summary.proofs_proved += impl_out.functions_proved;
        counters.summary.proofs_cached += impl_out.cache_hits;
        spec_diags.extend(impl_out.diagnostics);
        if !spec_diags.is_empty() {
            return Ok(());
        }
    }
    counters.summary.unchecked_exports += spec
        .functions
        .iter()
        .filter(|f| f.unchecked_reason.is_some())
        .count();
    if opts.check_only {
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
        &mut counters.summary,
    )?;
    registry.in_progress.remove(&spec_canon);
    if !has_errors(spec_diags) && opts.function_filter.is_none() {
        run_exec_stages(
            spec,
            &merged_module,
            &syn_file,
            &rs_src,
            impl_path,
            spec_path,
            opts,
            spec_diags,
            counters,
        );
    }
    if !has_errors(spec_diags)
        && (opts.function_filter.is_none() || opts.run_coverage() || opts.run_mutation())
    {
        run_completeness_stages(
            spec,
            &merged_module,
            &imported,
            &syn_file,
            &rs_src,
            impl_path,
            spec_path,
            display,
            &proved_fns,
            opts,
            spec_diags,
            counters,
        )?;
    }
    if !has_errors(spec_diags) {
        if opts.function_filter.is_none() {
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
        }
    } else if let Some(first) = spec_diags.iter().find(|d| d.severity == Severity::Error) {
        registry.failed.insert(spec_canon, first.message.clone());
    }
    Ok(())
}
