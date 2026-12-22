//! Stage 10 (`vacuity`): Core `v0.5` trivial-stub non-vacuity checking (`SPEC.md` §6.5 & §12).
//!
//! For each non-`- Unchecked` `## Behavior` export whose return type is `bool`, an integer type,
//! `string` (`&str`/`String`), or `bytes` (`&[u8]`/`Vec<u8>`), substitutes trivial constant stubs
//! (`true`/`false`, `0`, `""`) and verifies that the specification's contracts, FSMs, or concrete
//! checks reject every stub. If any trivial stub survives, emits a `stage: "vacuity"` error with
//! a `witness` of `kind: "vacuity"` identifying the surviving constant.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};
use syn::Block;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::normalize_type;
use crate::completeness::mutate_ast::replace_module_fn_block;
use crate::completeness::mutation::{ConcreteOutcome, run_concrete_against_mutant};
use crate::completeness::{has_concrete_checks, visit_target_fns_mut};
use crate::pipeline::VerifyOptions;
use crate::smt::registry::ImportedScope;
use crate::smt::verify::verify_function_with_scope;
use crate::smt::verify_state_machine_with_scope;
use crate::spec::core05_syntax::{extract_sequence_called_fns, fn_in_diagram};
use crate::spec::{
    CompletenessMetric, Diagnostic, SpecContractKind, SpecDocument, SpecFunction, Witness,
};

/// Outcome of running Stage 10 (`vacuity`) on a single `## Behavior` specification.
#[derive(Debug, Clone, Default)]
pub struct VacuityOutcome {
    /// Trivial-stub refutation ratio (`count` = refuted exports, `total` = checked exports).
    pub metric: CompletenessMetric,
    /// Error diagnostics at `stage: "vacuity"` for any export with a surviving trivial stub.
    pub diagnostics: Vec<Diagnostic>,
}

struct StubCandidate {
    smt_block: Block,
    rust_block: Block,
    actual_json: Value,
    label: &'static str,
}

/// Runs Stage 10 (`vacuity`) across all non-`- Unchecked` `## Behavior` exports in `spec`.
#[allow(clippy::too_many_arguments)]
pub fn run_vacuity_stage(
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
) -> Result<VacuityOutcome, PlimsollError> {
    let fsm_targets: BTreeSet<&str> = spec
        .state_machines
        .iter()
        .flat_map(|sm| {
            sm.target_method
                .as_deref()
                .into_iter()
                .chain(sm.terminal_check.as_deref())
        })
        .collect();

    let mut total = 0usize;
    let mut refuted = 0usize;
    let mut diagnostics = Vec::new();

    for spec_fn in &spec.functions {
        if spec_fn.unchecked_reason.is_some() {
            continue;
        }
        let stubs = stub_candidates_for_return_type(&spec_fn.return_type);
        if stubs.is_empty() {
            continue;
        }
        total += 1;

        let mut surviving: Option<StubCandidate> = None;
        for stub in stubs {
            let killed = is_stub_refuted(
                spec_fn,
                &stub,
                spec,
                merged_module,
                imported,
                syn_file,
                rs_src,
                impl_path,
                spec_path,
                display,
                proved_fns,
                &fsm_targets,
                opts,
            )?;
            if !killed {
                surviving = Some(stub);
                break;
            }
        }

        if let Some(stub) = surviving {
            let witness = Witness {
                kind: Some("vacuity".to_string()),
                seed: None,
                inputs: None,
                expected: None,
                actual: Some(stub.actual_json),
                extra: std::collections::BTreeMap::new(),
            };
            diagnostics.push(
                Diagnostic::error(
                    "vacuity",
                    format!(
                        "vacuous specification for '{}': trivial constant stub `{}` satisfies all declared contracts and concrete checks",
                        spec_fn.name, stub.label
                    ),
                )
                .with_spec(display)
                .with_target(&spec_fn.name)
                .with_line(spec_fn.line)
                .with_witness(witness),
            );
        } else {
            refuted += 1;
        }
    }

    Ok(VacuityOutcome {
        metric: CompletenessMetric {
            count: refuted,
            total,
        },
        diagnostics,
    })
}

#[allow(clippy::too_many_arguments)]
fn is_stub_refuted(
    spec_fn: &SpecFunction,
    stub: &StubCandidate,
    spec: &SpecDocument,
    merged_module: &ParsedModule,
    imported: &ImportedScope,
    syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    spec_path: &Path,
    display: &str,
    proved_fns: &BTreeSet<String>,
    fsm_targets: &BTreeSet<&str>,
    opts: &VerifyOptions,
) -> Result<bool, PlimsollError> {
    let has_mut_inv = !spec.invariants.is_empty()
        && spec_fn
            .parameters
            .iter()
            .any(|p| p.ty.trim_start().starts_with("&mut "));
    let has_postcondition = spec_fn.contracts.iter().any(|c| {
        matches!(
            c.kind,
            SpecContractKind::Returns | SpecContractKind::WhenReturns
        )
    });
    let smt_checkable = proved_fns.contains(&spec_fn.name) && (has_postcondition || has_mut_inv);

    // Step 1: Attempt refutation via SMT contracts / exit invariants.
    if smt_checkable {
        let stub_module =
            replace_module_fn_block(merged_module, &spec_fn.name, stub.smt_block.clone());
        if let Some(stub_impl) = stub_module.find_fn_or_trait_method(&spec_fn.name) {
            let out = verify_function_with_scope(
                spec_fn,
                stub_impl,
                spec,
                &stub_module,
                imported,
                display,
                &opts.z3,
            )?;
            if !out.proved && !out.diagnostics.iter().any(Diagnostic::is_inconclusive) {
                return Ok(true);
            }
        }
    }

    // Step 2: Attempt refutation via State Machine verification if targeted.
    if fsm_targets.contains(spec_fn.name.as_str()) {
        let stub_module =
            replace_module_fn_block(merged_module, &spec_fn.name, stub.smt_block.clone());
        for fsm in &spec.state_machines {
            let targets_fn = fsm.target_method.as_deref() == Some(spec_fn.name.as_str())
                || fsm.terminal_check.as_deref() == Some(spec_fn.name.as_str());
            if !targets_fn {
                continue;
            }
            let (diags, _) = verify_state_machine_with_scope(
                fsm,
                spec,
                &stub_module,
                imported,
                display,
                &opts.z3,
            )?;
            if !diags.is_empty() && !diags.iter().any(Diagnostic::is_inconclusive) {
                return Ok(true);
            }
        }
    }

    // Step 3: Attempt refutation via this export's declared concrete checks.
    let fn_spec = filter_spec_concrete_for_fn(spec, &spec_fn.name);
    if has_concrete_checks(&fn_spec) {
        let stub_syn = replace_fn_body_in_syn_file(syn_file, &spec_fn.name, &stub.rust_block);
        let outcome = run_concrete_against_mutant(
            &fn_spec,
            merged_module,
            &stub_syn,
            rs_src,
            impl_path,
            spec_path,
            opts,
        );
        if matches!(outcome, ConcreteOutcome::Killed) {
            return Ok(true);
        }
    }

    Ok(false)
}

fn stub_candidates_for_return_type(raw_ret: &str) -> Vec<StubCandidate> {
    let stripped = strip_leading_lifetime(raw_ret);
    let norm = normalize_type(&stripped);
    match norm.as_str() {
        "bool" => vec![
            StubCandidate {
                smt_block: syn::parse_quote!({ true }),
                rust_block: syn::parse_quote!({ true }),
                actual_json: Value::Bool(true),
                label: "true",
            },
            StubCandidate {
                smt_block: syn::parse_quote!({ false }),
                rust_block: syn::parse_quote!({ false }),
                actual_json: Value::Bool(false),
                label: "false",
            },
        ],
        "i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "u8" | "u16" | "u32" | "u64" | "u128"
        | "usize" => vec![StubCandidate {
            smt_block: syn::parse_quote!({ 0 }),
            rust_block: syn::parse_quote!({ 0 }),
            actual_json: json!(0),
            label: "0",
        }],
        "&str" | "str" => vec![StubCandidate {
            smt_block: syn::parse_quote!({ "" }),
            rust_block: syn::parse_quote!({ "" }),
            actual_json: Value::String(String::new()),
            label: "\"\"",
        }],
        "String" | "alloc::string::String" | "std::string::String" => vec![StubCandidate {
            smt_block: syn::parse_quote!({ "" }),
            rust_block: syn::parse_quote!({ ::core::default::Default::default() }),
            actual_json: Value::String(String::new()),
            label: "\"\"",
        }],
        "&[u8]" | "[u8]" => vec![StubCandidate {
            smt_block: syn::parse_quote!({ b"" }),
            rust_block: syn::parse_quote!({ &[] }),
            actual_json: Value::String(String::new()),
            label: "\"\"",
        }],
        "Vec<u8>" | "alloc::vec::Vec<u8>" | "std::vec::Vec<u8>" => vec![StubCandidate {
            smt_block: syn::parse_quote!({ b"" }),
            rust_block: syn::parse_quote!({ ::core::default::Default::default() }),
            actual_json: Value::String(String::new()),
            label: "\"\"",
        }],
        _ => Vec::new(),
    }
}

fn strip_leading_lifetime(ty: &str) -> String {
    let trimmed = ty.trim();
    if let Some(after_amp) = trimmed.strip_prefix('&') {
        let after_ws = after_amp.trim_start();
        if let Some(after_tick) = after_ws.strip_prefix('\'') {
            let rest = after_tick
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                .trim_start();
            return format!("&{rest}");
        }
    }
    trimmed.to_string()
}

fn replace_fn_body_in_syn_file(
    syn_file: &syn::File,
    fn_name: &str,
    new_block: &Block,
) -> syn::File {
    let mut cloned = syn_file.clone();
    let mut targets = BTreeSet::new();
    targets.insert(fn_name.to_string());
    visit_target_fns_mut(&mut cloned, &targets, |_name, _sig, block| {
        *block = new_block.clone();
    });
    cloned
}

fn filter_spec_concrete_for_fn(spec: &SpecDocument, fn_name: &str) -> SpecDocument {
    let mut filtered = spec.clone();
    for f in &mut filtered.functions {
        if f.name != fn_name {
            f.examples = None;
            f.cases.clear();
            f.scenarios.clear();
            f.fuzz.clear();
            f.simulate.clear();
        }
    }
    filtered.sequences.retain(|seq| {
        let called: BTreeSet<String> = extract_sequence_called_fns(&seq.mermaid)
            .into_iter()
            .collect();
        fn_in_diagram(fn_name, &called)
    });
    filtered
}
