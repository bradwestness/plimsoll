//! Stage 11 (`mutation`): deterministic AST mutation completeness testing with
//! SMT proof killing, concrete execution killing, and proof-domain equivalence filtering
//! (`SPEC.md` §12).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::completeness::equivalence::{EquivalenceVerdict, check_mutant_equivalence};
use crate::completeness::mutate_ast::{
    MutantSpec, apply_mutant_to_file, generate_mutants, replace_module_fn_block,
};
use crate::completeness::{has_concrete_checks, target_function_names};
use crate::pipeline::VerifyOptions;
use crate::runner::compile::CompiledTargetExtra;
use crate::runner::sequence_exec::run_sequences_with_extra;
use crate::runner::{run_scenarios_and_fuzz_with_extra, run_simulate_with_extra};
use crate::smt::registry::ImportedScope;
use crate::smt::verify::verify_function_with_scope;
use crate::smt::verify_state_machine_with_scope;
use crate::spec::{CompletenessMetric, Diagnostic, Severity, SpecDocument, SpecFunction, Witness};

/// Details of a single non-equivalent mutant that survived both SMT proofs and concrete checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivingMutant {
    /// Target function name.
    pub function: String,
    /// 1-based source line number of the mutation.
    pub line: usize,
    /// Human-readable mutation description (e.g. `"'<' -> '<='"`).
    pub description: String,
    /// Optional distinguishing input witness where `F_orig(x) != F_mut(x)`.
    pub witness: BTreeMap<String, String>,
}

/// Outcome of running Stage 11 (`mutation`) on a single specification.
#[derive(Debug, Clone, Default)]
pub struct MutationOutcome {
    /// Killed vs total non-equivalent mutants (`count <= total`).
    pub metric: CompletenessMetric,
    /// Number of provably equivalent mutants filtered out.
    pub equivalent_filtered: usize,
    /// Number of stillborn (non-compiling) mutants skipped.
    pub stillborn_skipped: usize,
    /// Non-equivalent mutants that survived all checks.
    pub surviving: Vec<SurvivingMutant>,
    /// Advisory `warning` diagnostics for surviving non-equivalent mutants.
    pub diagnostics: Vec<Diagnostic>,
}

pub(crate) enum ConcreteOutcome {
    Killed,
    Survived,
    Stillborn,
}

enum MutantVerdict {
    Killed,
    Equivalent,
    Stillborn,
    Survived(BTreeMap<String, String>),
}

/// Executes Stage 11 (`mutation`) on `spec`, classifying each deterministic AST mutant as
/// killed (by SMT proof or concrete checks), provably equivalent (filtered out only when both
/// proof domain and all concrete checks agree, per `SPEC.md` §12), stillborn, or surviving.
#[allow(clippy::too_many_arguments)]
pub fn run_mutation_stage(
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
) -> Result<MutationOutcome, PlimsollError> {
    let targets = target_function_names(spec, opts.function_filter.as_ref());
    let mutants = generate_mutants(syn_file, &targets);
    if mutants.is_empty() {
        return Ok(MutationOutcome::default());
    }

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
    let has_concrete = has_concrete_checks(spec);
    let impl_display = impl_path.display().to_string();

    let mut killed = 0usize;
    let mut equivalent_filtered = 0usize;
    let mut stillborn_skipped = 0usize;
    let mut surviving = Vec::new();
    let mut diagnostics = Vec::new();

    for mutant in &mutants {
        let Some((mut_syn_file, mut_block)) = apply_mutant_to_file(syn_file, mutant) else {
            continue;
        };
        let mut_module = replace_module_fn_block(merged_module, &mutant.function, mut_block);
        let verdict = evaluate_mutant(
            mutant,
            spec,
            merged_module,
            &mut_module,
            imported,
            &mut_syn_file,
            rs_src,
            impl_path,
            spec_path,
            display,
            proved_fns,
            &fsm_targets,
            has_concrete,
            opts,
        )?;

        match verdict {
            MutantVerdict::Killed => killed += 1,
            MutantVerdict::Equivalent => equivalent_filtered += 1,
            MutantVerdict::Stillborn => stillborn_skipped += 1,
            MutantVerdict::Survived(witness) => {
                let desc = mutant.op.describe();
                let mut diag = Diagnostic::error(
                    "mutation",
                    format!(
                        "surviving non-equivalent mutant in '{}' (line {}): {desc}",
                        mutant.function, mutant.line
                    ),
                )
                .with_spec(display)
                .with_file(&impl_display)
                .with_target(&mutant.function)
                .with_line(mutant.line);
                diag.severity = Severity::Warning;
                if !witness.is_empty() {
                    diag = diag.with_witness(Witness::from_string_map("mutation", witness.clone()));
                }
                diagnostics.push(diag);
                surviving.push(SurvivingMutant {
                    function: mutant.function.clone(),
                    line: mutant.line,
                    description: desc,
                    witness,
                });
            }
        }
    }

    let total = killed + surviving.len();
    Ok(MutationOutcome {
        metric: CompletenessMetric {
            count: killed,
            total,
        },
        equivalent_filtered,
        stillborn_skipped,
        surviving,
        diagnostics,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_mutant(
    mutant: &MutantSpec,
    spec: &SpecDocument,
    orig_module: &ParsedModule,
    mut_module: &ParsedModule,
    imported: &ImportedScope,
    mut_syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    spec_path: &Path,
    display: &str,
    proved_fns: &BTreeSet<String>,
    fsm_targets: &BTreeSet<&str>,
    has_concrete: bool,
    opts: &VerifyOptions,
) -> Result<MutantVerdict, PlimsollError> {
    let spec_fn = spec.functions.iter().find(|f| f.name == mutant.function);
    let is_smt_fn = spec_fn.is_some_and(|sf| is_smt_proved_fn(sf, spec, fsm_targets, proved_fns));

    // Step A: Attempt kill via SMT proof (function contracts/safety + Mermaid FSMs).
    if is_smt_fn
        && let (Some(sf), Some(mut_impl)) = (
            spec_fn,
            mut_module.find_fn_or_trait_method(&mutant.function),
        )
    {
        let out = verify_function_with_scope(
            sf, mut_impl, spec, mut_module, imported, display, &opts.z3,
        )?;
        if !out.proved && !out.diagnostics.iter().any(Diagnostic::is_inconclusive) {
            return Ok(MutantVerdict::Killed);
        }
    }

    if fsm_targets.contains(mutant.function.as_str()) {
        for fsm in &spec.state_machines {
            let targets_fn = fsm.target_method.as_deref() == Some(mutant.function.as_str())
                || fsm.terminal_check.as_deref() == Some(mutant.function.as_str());
            if !targets_fn {
                continue;
            }
            let (diags, _) = verify_state_machine_with_scope(
                fsm, spec, mut_module, imported, display, &opts.z3,
            )?;
            if !diags.is_empty() && !diags.iter().any(Diagnostic::is_inconclusive) {
                return Ok(MutantVerdict::Killed);
            }
        }
    }

    // Step B: Attempt kill via concrete checks BEFORE equivalence filtering (SPEC.md §12 note:
    // a mutant equivalent on the `Given` proof domain still counts as killed if a concrete case
    // distinguishes it).
    if has_concrete {
        match run_concrete_against_mutant(
            spec,
            orig_module,
            mut_syn_file,
            rs_src,
            impl_path,
            spec_path,
            opts,
        ) {
            ConcreteOutcome::Killed => return Ok(MutantVerdict::Killed),
            ConcreteOutcome::Stillborn => return Ok(MutantVerdict::Stillborn),
            ConcreteOutcome::Survived => {}
        }
    }

    // Step C: Filter provably equivalent mutants (only when BOTH proof domain and concrete checks agree).
    if let (Some(sf), Some(orig_impl), Some(mut_impl)) = (
        spec_fn,
        orig_module.find_fn_or_trait_method(&mutant.function),
        mut_module.find_fn_or_trait_method(&mutant.function),
    ) && !is_exec_only_host_fn(sf, spec)
    {
        match check_mutant_equivalence(
            sf,
            orig_impl,
            mut_impl,
            spec,
            orig_module,
            mut_module,
            imported,
            &opts.z3,
        )? {
            EquivalenceVerdict::Equivalent => return Ok(MutantVerdict::Equivalent),
            EquivalenceVerdict::NonEquivalent { witness } => {
                return Ok(MutantVerdict::Survived(witness));
            }
            EquivalenceVerdict::Inconclusive => {
                return Ok(MutantVerdict::Survived(BTreeMap::new()));
            }
        }
    }

    Ok(MutantVerdict::Survived(BTreeMap::new()))
}

fn is_exec_only_host_fn(spec_fn: &SpecFunction, spec: &SpecDocument) -> bool {
    let is_seq_host_fn = !spec.sequences.is_empty()
        && spec_fn
            .parameters
            .first()
            .is_some_and(|p| p.ty.contains("SimHost") || p.ty.contains("Host"));
    spec_fn.contracts.is_empty()
        && (!spec_fn.scenarios.is_empty()
            || !spec_fn.fuzz.is_empty()
            || !spec_fn.simulate.is_empty()
            || is_seq_host_fn)
}

fn is_smt_proved_fn(
    spec_fn: &SpecFunction,
    spec: &SpecDocument,
    fsm_targets: &BTreeSet<&str>,
    proved_fns: &BTreeSet<String>,
) -> bool {
    if !proved_fns.contains(&spec_fn.name) || is_exec_only_host_fn(spec_fn, spec) {
        return false;
    }
    !(fsm_targets.contains(spec_fn.name.as_str()) && spec_fn.contracts.is_empty())
}

pub(crate) fn run_concrete_against_mutant(
    spec: &SpecDocument,
    module: &ParsedModule,
    mut_syn_file: &syn::File,
    rs_src: &str,
    impl_path: &Path,
    spec_path: &Path,
    opts: &VerifyOptions,
) -> ConcreteOutcome {
    let mut_rs_src = quote::quote!(#mut_syn_file).to_string();
    let mut extra = CompiledTargetExtra::default();
    extra.override_target_source = Some(mut_rs_src.clone());

    if spec.functions.iter().any(|f| {
        f.examples.is_some() || !f.cases.is_empty() || !f.scenarios.is_empty() || !f.fuzz.is_empty()
    }) {
        let (out, _) = run_scenarios_and_fuzz_with_extra(
            spec,
            module,
            mut_syn_file,
            rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
            &extra,
        );
        match classify_concrete_diags(&out.diagnostics) {
            ConcreteOutcome::Survived => {}
            other => return other,
        }
    }

    if !spec.sequences.is_empty() {
        let (out, _) = run_sequences_with_extra(
            spec,
            module,
            mut_syn_file,
            rs_src,
            Some(impl_path),
            spec_path,
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
            Some(mut_rs_src),
            None,
        );
        match classify_concrete_diags(&out.diagnostics) {
            ConcreteOutcome::Survived => {}
            other => return other,
        }
    }

    if spec.functions.iter().any(|f| !f.simulate.is_empty()) {
        let (out, _) = run_simulate_with_extra(
            spec,
            module,
            mut_syn_file,
            rs_src,
            Some(impl_path),
            &spec_path.to_string_lossy(),
            opts.z3.cache_dir.as_deref(),
            opts.z3.timeout_secs,
            opts.seed_override,
            &extra,
        );
        return classify_concrete_diags(&out.diagnostics);
    }

    ConcreteOutcome::Survived
}

fn classify_concrete_diags(diags: &[Diagnostic]) -> ConcreteOutcome {
    if diags.is_empty() {
        return ConcreteOutcome::Survived;
    }
    if diags.iter().any(|d| {
        let msg = d.message.to_ascii_lowercase();
        msg.contains("failed to compile") || msg.contains("rust syntax error")
    }) {
        return ConcreteOutcome::Stillborn;
    }
    if diags.iter().all(Diagnostic::is_inconclusive) {
        return ConcreteOutcome::Survived;
    }
    ConcreteOutcome::Killed
}
