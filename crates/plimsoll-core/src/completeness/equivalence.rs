//! SMT proof-domain semantic equivalence checker for Stage 11 (`mutation`).
//!
//! Checks whether a mutated function `F_mut` produces identical outputs and `&mut` post-states
//! to `F_orig` on every input satisfying the spec's proof domain (`- Given` + entry `## Invariants`).

use std::collections::{BTreeMap, BTreeSet};

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::CollectedFn;
use crate::smt::invariants::collect_imported_entry_invariants;
use crate::smt::lower::LowerCtx;
use crate::smt::registry::ImportedScope;
use crate::smt::slices::ascii_predicate_implications;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::verify::{lower_bool_contract, parse_int_constant};
use crate::smt::z3::{Z3Config, Z3Verdict, run_smt};
use crate::spec::{PointerWidth, SpecContractKind, SpecDocument, SpecFunction};

/// Result of checking semantic equivalence between `F_orig` and `F_mut` on the proof domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EquivalenceVerdict {
    /// Proved identical for all inputs in the proof domain (`Given` + entry `## Invariants`).
    Equivalent,
    /// Found a distinguishing input in the proof domain where `F_orig(x) != F_mut(x)`.
    NonEquivalent {
        /// Decoded parameter values where `F_orig` and `F_mut` diverge.
        witness: BTreeMap<String, String>,
    },
    /// Equivalence could not be decided (e.g., solver timeout/unknown or lowering limitation).
    Inconclusive,
}

/// Checks whether `orig_fn` and `mut_fn` are semantically equivalent on the proof domain
/// across all active pointer widths (both 32-bit and 64-bit when `PointerWidth::Portable`).
#[allow(clippy::too_many_arguments)]
pub fn check_mutant_equivalence(
    spec_fn: &SpecFunction,
    orig_fn: &CollectedFn,
    mut_fn: &CollectedFn,
    spec: &SpecDocument,
    orig_module: &ParsedModule,
    mut_module: &ParsedModule,
    imported: &ImportedScope,
    z3_cfg: &Z3Config,
) -> Result<EquivalenceVerdict, PlimsollError> {
    if spec.limits.pointer_width == PointerWidth::Portable {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            let verdict = check_equivalence_at_width(
                spec_fn,
                orig_fn,
                mut_fn,
                spec,
                orig_module,
                mut_module,
                imported,
                z3_cfg,
                width,
            )?;
            if verdict != EquivalenceVerdict::Equivalent {
                return Ok(verdict);
            }
        }
        return Ok(EquivalenceVerdict::Equivalent);
    }
    check_equivalence_at_width(
        spec_fn,
        orig_fn,
        mut_fn,
        spec,
        orig_module,
        mut_module,
        imported,
        z3_cfg,
        spec.limits.pointer_width,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn check_equivalence_at_width(
    spec_fn: &SpecFunction,
    orig_fn: &CollectedFn,
    mut_fn: &CollectedFn,
    spec: &SpecDocument,
    orig_module: &ParsedModule,
    mut_module: &ParsedModule,
    imported: &ImportedScope,
    z3_cfg: &Z3Config,
    active_width: PointerWidth,
) -> Result<EquivalenceVerdict, PlimsollError> {
    let Ok(ret_type) = RustType::parse(&spec_fn.return_type, orig_module, active_width) else {
        return Ok(EquivalenceVerdict::Inconclusive);
    };

    let mut decls = Vec::new();
    let mut assumptions = Vec::new();
    let mut env = BTreeMap::new();
    let mut enum_var_types: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut mut_params: Vec<String> = Vec::new();
    let mut param_names: BTreeSet<String> = BTreeSet::new();

    for param in &spec_fn.parameters {
        let resolved_ty = if param.name == "self" {
            orig_fn
                .self_type
                .clone()
                .unwrap_or_else(|| param.ty.clone())
        } else {
            param.ty.clone()
        };
        let Ok(rty) = RustType::parse(&resolved_ty, orig_module, active_width) else {
            return Ok(EquivalenceVerdict::Inconclusive);
        };
        if let RustType::Enum { variants, .. } = &rty {
            enum_var_types.insert(param.name.clone(), variants.clone());
        }
        let val = rty.declare_smt_vars(
            &param.name,
            spec.limits.overflow,
            &mut decls,
            &mut assumptions,
        );
        if param.ty.starts_with("&mut ") {
            mut_params.push(param.name.clone());
        }
        param_names.insert(param.name.clone());
        env.insert(param.name.clone(), val);
    }

    let mut constants = orig_module.consts.clone();
    for c in &spec.constants {
        if let Ok(v) = parse_int_constant(&c.raw_value) {
            constants.insert(c.name.clone(), v);
        }
    }

    let ptr_bits = match active_width {
        PointerWidth::Bits32 => 32,
        PointerWidth::Bits64 | PointerWidth::Portable => 64,
    };

    let mut orig_ctx = make_ctx(
        spec,
        orig_module,
        imported,
        spec_fn,
        orig_fn,
        &ret_type,
        &constants,
        &env,
        ptr_bits,
        0,
    );

    if collect_domain_assumptions(&orig_ctx, spec, spec_fn, &mut assumptions).is_err() {
        return Ok(EquivalenceVerdict::Inconclusive);
    }

    let Ok((orig_ret, orig_post)) = orig_ctx
        .lower_block(&orig_fn.block, Some(&ret_type))
        .and_then(|t| orig_ctx.finalize_returns(t))
    else {
        return Ok(EquivalenceVerdict::Inconclusive);
    };

    let mut mut_ctx = make_ctx(
        spec,
        mut_module,
        imported,
        spec_fn,
        mut_fn,
        &ret_type,
        &constants,
        &env,
        ptr_bits,
        orig_ctx.call_counter + 10_000,
    );
    // Share pure modular calls so identical calls in F_orig and F_mut get congruence axioms.
    mut_ctx.prior_calls.clone_from(&orig_ctx.prior_calls);

    let Ok((mut_ret, mut_post)) = mut_ctx
        .lower_block(&mut_fn.block, Some(&ret_type))
        .and_then(|t| mut_ctx.finalize_returns(t))
    else {
        return Ok(EquivalenceVerdict::Inconclusive);
    };

    let Ok(ret_eq) = SmtVal::eq_smt(&orig_ret, &mut_ret, spec.limits.overflow) else {
        return Ok(EquivalenceVerdict::Inconclusive);
    };

    let mut eq_parts = vec![ret_eq];
    for pname in &mut_params {
        if let (Some(v1), Some(v2)) = (orig_post.get(pname), mut_post.get(pname)) {
            let Ok(peq) = SmtVal::eq_smt(v1, v2, spec.limits.overflow) else {
                return Ok(EquivalenceVerdict::Inconclusive);
            };
            eq_parts.push(peq);
        }
    }
    let goal = if eq_parts.len() == 1 {
        eq_parts.remove(0)
    } else {
        format!("(and {})", eq_parts.join(" "))
    };

    decls.extend(orig_ctx.extra_decls);
    decls.extend(mut_ctx.extra_decls);
    assumptions.extend(orig_ctx.extra_assumptions);
    assumptions.extend(mut_ctx.extra_assumptions);
    let derived = ascii_predicate_implications(&assumptions);

    let mut script = String::from("(set-logic ALL)\n");
    for d in &decls {
        script.push_str(d);
        script.push('\n');
    }
    for a in assumptions.iter().chain(derived.iter()) {
        script.push_str("(assert ");
        script.push_str(a);
        script.push_str(")\n");
    }
    script.push_str("(assert (not ");
    script.push_str(&goal);
    script.push_str("))\n(check-sat)\n(get-model)\n");

    match run_smt(&script, z3_cfg)? {
        Z3Verdict::Proved { .. } => Ok(EquivalenceVerdict::Equivalent),
        Z3Verdict::Refuted { witness } => {
            let decoded = decode_param_witness(witness, &param_names, &enum_var_types);
            Ok(EquivalenceVerdict::NonEquivalent { witness: decoded })
        }
        Z3Verdict::Unknown(_) => Ok(EquivalenceVerdict::Inconclusive),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_ctx<'a>(
    spec: &'a SpecDocument,
    module: &'a ParsedModule,
    imported: &'a ImportedScope,
    spec_fn: &SpecFunction,
    impl_fn: &CollectedFn,
    ret_type: &RustType,
    constants: &BTreeMap<String, i128>,
    env: &BTreeMap<String, SmtVal>,
    ptr_bits: u32,
    call_counter: usize,
) -> LowerCtx<'a> {
    LowerCtx {
        overflow: spec.limits.overflow,
        panic_mode: spec.limits.panic,
        ptr_bits,
        module,
        spec,
        imported,
        current_fn: spec_fn.name.clone(),
        constants: constants.clone(),
        old_env: env.clone(),
        env: env.clone(),
        ret_type: ret_type.clone(),
        self_type: impl_fn.self_type.clone(),
        path_cond: "true".to_string(),
        obligations: Vec::new(),
        call_assumption_starts: Vec::new(),
        extra_decls: Vec::new(),
        extra_assumptions: Vec::new(),
        call_counter,
        prior_calls: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: 0,
        contract_aux: std::cell::RefCell::default(),
    }
}

fn collect_domain_assumptions(
    ctx: &LowerCtx<'_>,
    spec: &SpecDocument,
    spec_fn: &SpecFunction,
    assumptions: &mut Vec<String>,
) -> Result<(), String> {
    let mut deferred = Vec::new();
    for inv in &spec.invariants {
        for pval in ctx.old_env.values() {
            if let SmtVal::Struct { name, fields } = pval
                && name == &inv.type_name
            {
                let mut pre_obls = Vec::new();
                let smt = lower_bool_contract(ctx, &inv.expression, fields, "true", &mut pre_obls)?;
                assumptions.push(smt);
            }
        }
    }
    collect_imported_entry_invariants(ctx, assumptions, &mut deferred).map_err(|(_, msg)| msg)?;
    for (smt, _) in deferred {
        assumptions.push(smt);
    }
    for contract in &spec_fn.contracts {
        if contract.kind == SpecContractKind::Given {
            let mut pre_obls = Vec::new();
            let smt = lower_bool_contract(
                ctx,
                &contract.expression,
                &ctx.old_env,
                "true",
                &mut pre_obls,
            )?;
            assumptions.push(smt);
        }
    }
    Ok(())
}

fn decode_param_witness(
    raw: BTreeMap<String, String>,
    param_names: &BTreeSet<String>,
    enum_var_types: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, mut v) in raw {
        if k.starts_with("__") {
            continue;
        }
        let base = k.split('.').next().unwrap_or(&k);
        if !param_names.contains(base) && !param_names.contains(&k) {
            continue;
        }
        if let Some(variants) = enum_var_types.get(&k)
            && let Ok(idx) = v.parse::<usize>()
            && let Some(vname) = variants.get(idx)
        {
            v.clone_from(vname);
        }
        out.insert(k, v);
    }
    out
}
