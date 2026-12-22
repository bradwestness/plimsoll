//! VerifiedMark Core `v0.5` non-vacuity and completeness stages:
//! Stage 10 (`vacuity` — mandatory trivial-stub non-vacuity check),
//! Stage 11 (`coverage` — optional deterministic branch coverage), and
//! Stage 12 (`mutation` — optional deterministic AST mutation completeness).

pub mod coverage;
pub mod equivalence;
pub mod mutate_ast;
pub mod mutation;
pub mod vacuity;

use std::collections::BTreeSet;

use syn::{Attribute, ImplItem, Item};

use crate::analyzer::exports::type_to_compact_string;
use crate::spec::{CompletenessMetric, SpecDocument};

pub use coverage::{BranchPoint, CoverageOutcome, run_coverage_stage};
pub use mutation::{MutationOutcome, SurvivingMutant, run_mutation_stage};
pub use vacuity::{VacuityOutcome, run_vacuity_stage};

/// Derives an integer completeness percentage (`0..=100`) per `ORACLE.md` §1.3 #4:
/// returns `100` when `total == 0`, otherwise `floor(count * 100 / total)`.
pub fn completeness_pct(metric: CompletenessMetric) -> u8 {
    let Some(pct) = metric.count.saturating_mul(100).checked_div(metric.total) else {
        return 100;
    };
    u8::try_from(pct.min(100)).unwrap_or(100)
}

/// Collects the deterministic ordered set of target function names declared in `spec`
/// (including `## Behavior` functions and `## State Machine` target/terminal functions).
pub(crate) fn target_function_names(
    spec: &SpecDocument,
    filter: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for f in &spec.functions {
        if filter.is_none_or(|flt| flt.contains(&f.name)) {
            names.insert(f.name.clone());
        }
    }
    if filter.is_none() {
        for sm in &spec.state_machines {
            if let Some(target) = &sm.target_method {
                names.insert(target.clone());
            }
            if let Some(tc) = &sm.terminal_check {
                names.insert(tc.clone());
            }
        }
    }
    names
}

/// Visits every non-`#[cfg(test)]` free function, inherent method, and unique trait impl method
/// in `file` whose canonical name is in `targets`, invoking `f(canonical_name, sig, block)`.
pub(crate) fn visit_target_fns_mut<F>(file: &mut syn::File, targets: &BTreeSet<String>, mut f: F)
where
    F: FnMut(&str, &syn::Signature, &mut syn::Block),
{
    let mut visited = BTreeSet::new();
    for item in &mut file.items {
        match item {
            Item::Fn(func) if !is_cfg_test(&func.attrs) => {
                let name = func.sig.ident.to_string();
                if targets.contains(&name) && visited.insert(name.clone()) {
                    f(&name, &func.sig, &mut func.block);
                }
            }
            Item::Impl(imp) if !is_cfg_test(&imp.attrs) && imp.trait_.is_none() => {
                let ty_name = type_to_compact_string(&imp.self_ty);
                for impl_item in &mut imp.items {
                    if let ImplItem::Fn(method) = impl_item
                        && !is_cfg_test(&method.attrs)
                    {
                        let name = format!("{ty_name}::{}", method.sig.ident);
                        if targets.contains(&name) && visited.insert(name.clone()) {
                            f(&name, &method.sig, &mut method.block);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // Second pass: trait impl methods not already matched by an inherent method.
    for item in &mut file.items {
        if let Item::Impl(imp) = item
            && !is_cfg_test(&imp.attrs)
            && imp.trait_.is_some()
        {
            let ty_name = type_to_compact_string(&imp.self_ty);
            for impl_item in &mut imp.items {
                if let ImplItem::Fn(method) = impl_item
                    && !is_cfg_test(&method.attrs)
                {
                    let name = format!("{ty_name}::{}", method.sig.ident);
                    if targets.contains(&name) && visited.insert(name.clone()) {
                        f(&name, &method.sig, &mut method.block);
                    }
                }
            }
        }
    }
}

/// Returns `true` if `spec` has any concrete executable checks (examples, cases, scenarios,
/// fuzz, sequences, or simulations).
pub(crate) fn has_concrete_checks(spec: &SpecDocument) -> bool {
    !spec.sequences.is_empty()
        || spec.functions.iter().any(|f| {
            f.examples.is_some()
                || !f.cases.is_empty()
                || !f.scenarios.is_empty()
                || !f.fuzz.is_empty()
                || !f.simulate.is_empty()
        })
}

pub(crate) fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && matches!(&attr.meta, syn::Meta::List(ml) if ml.tokens.to_string().trim() == "test")
    })
}
