//! Multi-stage VerifiedMark verification pipeline (`SPEC.md` §12, 11 canonical stages).

pub(crate) mod stages;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use walkdir::WalkDir;

use crate::analyzer::{check_capabilities, check_exports, collect_module};
use crate::manifest::bindings::{verify_bindings, verify_implements};
use crate::manifest::deps_audit::find_dependencies_section;
use crate::manifest::imports::verify_imports;
use crate::manifest::{audit_crate_manifest, compose_with_ancestors, is_crate_manifest};
use crate::pipeline::stages::{finalize_expect_failure, run_exec_stages, run_proof_stage};
use crate::smt::Z3Config;
use crate::smt::registry::{VerifiedModuleEntry, VerifiedRegistry};
use crate::smt::verify::parse_int_constant;
use crate::spec::{
    Diagnostic, DocumentKind, OverflowMode, Severity, SpecDocument, ToolInfo, VerifyReport,
    VerifySummary, parse_document,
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
}

#[derive(Default)]
pub(crate) struct RunCounters {
    pub(crate) summary: VerifySummary,
    pub(crate) scenarios_passed: usize,
}

/// Discovers all `*.rs.v.md` specifications under `paths` in deterministic sorted order.
pub fn discover_specs(paths: &[PathBuf]) -> Vec<PathBuf> {
    discover_specs_checked(paths).0
}

fn discover_specs_checked(paths: &[PathBuf]) -> (Vec<PathBuf>, Vec<Diagnostic>) {
    let mut found = Vec::new();
    let mut diagnostics = Vec::new();
    for root in paths {
        let meta = match std::fs::metadata(root) {
            Ok(m) => m,
            Err(err) => {
                diagnostics.push(Diagnostic::error(
                    "tool",
                    format!("path '{}' could not be accessed: {err}", root.display()),
                ));
                continue;
            }
        };
        if meta.is_file() {
            if is_rust_spec(root) {
                found.push(root.clone());
            } else {
                diagnostics.push(Diagnostic::error(
                    "tool",
                    format!(
                        "path '{}' is not a '*.rs.v.md' specification file",
                        root.display()
                    ),
                ));
            }
            continue;
        }
        if !meta.is_dir() {
            diagnostics.push(Diagnostic::error(
                "tool",
                format!(
                    "path '{}' is neither a file nor a directory",
                    root.display()
                ),
            ));
            continue;
        }
        for entry in WalkDir::new(root).into_iter().filter_entry(|e| {
            e.depth() == 0 || !is_ignored_dir(e.file_name().to_str().unwrap_or(""))
        }) {
            match entry {
                Ok(e) if e.file_type().is_file() && is_rust_spec(e.path()) => {
                    found.push(e.into_path());
                }
                Ok(_) => {}
                Err(err) => {
                    diagnostics.push(Diagnostic::error(
                        "tool",
                        format!(
                            "failed to traverse '{}': {err}",
                            err.path().unwrap_or(root).display()
                        ),
                    ));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    (found, diagnostics)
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

/// Verifies all `*.rs.v.md` specs under `paths` and returns a canonical `verifiedmark-report/0.2`.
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

    let first_fail = diagnostics.iter().find(|d| d.severity == Severity::Error);
    let passed = first_fail.is_none();
    let stage = first_fail.map_or_else(|| "ok".to_string(), |d| d.stage.clone());
    let message = if passed {
        format!(
            "Verified {} spec(s): {} proof(s) proved ({} cached), {} example row(s), {} state machine(s).",
            counters.summary.specs_checked,
            counters.summary.proofs_proved,
            counters.summary.proofs_cached,
            counters.summary.examples_checked,
            counters.summary.state_machines_verified,
        )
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
        digests: None,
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
    let text = std::fs::read_to_string(spec_path)?;

    // Stage 1: parse + ancestor manifest monotonic composition
    let parsed = parse_document(&text, Some(&display));
    let Some(raw_spec) = parsed.spec else {
        out_diags.extend(parsed.diagnostics);
        return Ok(());
    };
    let (mut spec, mut spec_diags) = compose_with_ancestors(spec_path, &raw_spec, &display)?;
    if let Some(ov) = opts.overflow_override {
        spec.limits.overflow = ov;
        spec.limits.overflow_explicit = true;
    }
    if !spec_diags.is_empty() {
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    }

    // Stage 2: federated `## Imports` verification (workspace confinement, cycles, attenuation)
    if !spec.imports.is_empty() {
        spec_diags.extend(verify_imports(spec_path, &spec, &display, opts, registry)?);
        if !spec_diags.is_empty() {
            finalize_expect_failure(&spec, &display, spec_diags, out_diags);
            return Ok(());
        }
    }

    let impl_path = opts
        .implementation_path
        .clone()
        .or_else(|| companion_impl_path(spec_path));

    if find_dependencies_section(&spec).is_some() && !is_crate_manifest(spec_path) {
        spec_diags.push(
            Diagnostic::error(
                "dependencies",
                format!(
                    "'## Dependencies' is only allowed in '_crate.rs.v.md' manifests, not '{display}'"
                ),
            )
            .with_spec(&display),
        );
        finalize_expect_failure(&spec, &display, spec_diags, out_diags);
        return Ok(());
    }

    if spec.document_kind != DocumentKind::Behavior {
        verify_non_behavior_spec(
            spec_path,
            impl_path.as_deref(),
            &spec,
            &display,
            opts,
            registry,
            &mut spec_diags,
            counters,
        )?;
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
        counters.summary.proofs_proved += b_out.functions_proved;
        counters.summary.proofs_cached += b_out.cache_hits;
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
        counters,
    )?;
    finalize_expect_failure(&spec, &display, spec_diags, out_diags);
    Ok(())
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
    if spec_diags.is_empty() && opts.function_filter.is_none() {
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
    if spec_diags.is_empty() {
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
    } else if let Some(first) = spec_diags.first() {
        registry.failed.insert(spec_canon, first.message.clone());
    }
    Ok(())
}
