//! Function-level SMT verification orchestrator (contract overlay, invariants, and Z3 discharge).

use std::collections::BTreeMap;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::CollectedFn;
use crate::smt::expr::parse_contract_expr;
pub(crate) use crate::smt::from_conv::parse_int_constant;
use crate::smt::invariants::{
    ReturnInvariantTarget, collect_imported_entry_invariants, push_imported_exit_invariants,
    push_return_invariant_with_ctx,
};
use crate::smt::lower::LowerCtx;
use crate::smt::registry::ImportedScope;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::value::same_rust_type;
use crate::smt::z3::{Z3Config, discharge_obligations, discharge_watermarked_obligations};
use crate::spec::{Diagnostic, PointerWidth, SpecContractKind, SpecDocument, SpecFunction};

/// Outcome of verifying a single function in Z3.
#[derive(Debug, Clone)]
pub struct ProofOutcome {
    /// `true` if every proof obligation was discharged.
    pub proved: bool,
    /// Number of obligations served from cache.
    pub cache_hits: usize,
    /// Failure diagnostics (empty when proved).
    pub diagnostics: Vec<Diagnostic>,
}

/// Verifies a single `## Behavior` function against its spec contracts, `## Invariants`,
/// checked overflow rules, and panic-freedom obligations in Z3.
pub fn verify_function(
    spec_fn: &SpecFunction,
    impl_fn: &CollectedFn,
    spec: &SpecDocument,
    module: &ParsedModule,
    spec_path: &str,
    z3_cfg: &Z3Config,
) -> Result<ProofOutcome, PlimsollError> {
    let empty_imported = ImportedScope::default();
    verify_function_with_scope(
        spec_fn,
        impl_fn,
        spec,
        module,
        &empty_imported,
        spec_path,
        z3_cfg,
    )
}

/// Verifies a single `## Behavior` function with imported verified-core scope for modular calls
/// and cross-module `impl From` resolution.
pub fn verify_function_with_scope(
    spec_fn: &SpecFunction,
    impl_fn: &CollectedFn,
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    spec_path: &str,
    z3_cfg: &Z3Config,
) -> Result<ProofOutcome, PlimsollError> {
    if spec.limits.pointer_width == PointerWidth::Portable {
        let mut total_hits = 0usize;
        for (label, width) in [
            ("32-bit", PointerWidth::Bits32),
            ("64-bit", PointerWidth::Bits64),
        ] {
            let mut out = verify_function_at_width(
                spec_fn, impl_fn, spec, module, imported, spec_path, z3_cfg, width,
            )?;
            total_hits += out.cache_hits;
            if !out.proved {
                for d in &mut out.diagnostics {
                    d.message = format!("[portable {label}] {}", d.message);
                }
                out.cache_hits = total_hits;
                return Ok(out);
            }
        }
        return Ok(ProofOutcome {
            proved: true,
            cache_hits: total_hits,
            diagnostics: Vec::new(),
        });
    }
    verify_function_at_width(
        spec_fn,
        impl_fn,
        spec,
        module,
        imported,
        spec_path,
        z3_cfg,
        spec.limits.pointer_width,
    )
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn verify_function_at_width(
    spec_fn: &SpecFunction,
    impl_fn: &CollectedFn,
    spec: &SpecDocument,
    module: &ParsedModule,
    imported: &ImportedScope,
    spec_path: &str,
    z3_cfg: &Z3Config,
    active_width: PointerWidth,
) -> Result<ProofOutcome, PlimsollError> {
    let fail = |msg: String, target: &str, line: usize| ProofOutcome {
        proved: false,
        cache_hits: 0,
        diagnostics: vec![
            Diagnostic::error("proof", msg)
                .with_spec(spec_path)
                .with_target(target)
                .with_line(line),
        ],
    };

    let ret_type = match RustType::parse(&spec_fn.return_type, module, active_width) {
        Ok(t) => t,
        Err(msg) => return Ok(fail(msg, &spec_fn.name, spec_fn.line)),
    };

    let mut decls = Vec::new();
    let mut assumptions = Vec::new();
    let mut env = BTreeMap::new();
    let mut enum_var_types: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut mut_params: Vec<String> = Vec::new();

    for param in &spec_fn.parameters {
        let resolved_ty_str = if param.name == "self" {
            impl_fn
                .self_type
                .clone()
                .unwrap_or_else(|| param.ty.clone())
        } else {
            param.ty.clone()
        };
        let rty = match RustType::parse(&resolved_ty_str, module, active_width) {
            Ok(t) => t,
            Err(msg) => return Ok(fail(msg, &spec_fn.name, spec_fn.line)),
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
        env.insert(param.name.clone(), val);
    }

    let mut constants = module.consts.clone();
    for c in &spec.constants {
        if let Ok(v) = parse_int_constant(&c.raw_value) {
            constants.insert(c.name.clone(), v);
        }
    }

    let ptr_bits = match active_width {
        PointerWidth::Bits32 => 32,
        PointerWidth::Bits64 | PointerWidth::Portable => 64,
    };

    let mut ctx = LowerCtx {
        overflow: spec.limits.overflow,
        panic_mode: spec.limits.panic,
        ptr_bits,
        module,
        spec,
        imported,
        current_fn: spec_fn.name.clone(),
        constants,
        old_env: env.clone(),
        env,
        ret_type: ret_type.clone(),
        self_type: impl_fn.self_type.clone(),
        path_cond: "true".to_string(),
        obligations: Vec::new(),
        call_assumption_starts: Vec::new(),
        extra_decls: Vec::new(),
        extra_assumptions: Vec::new(),
        call_counter: 0,
        prior_calls: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: 0,
        contract_aux: std::cell::RefCell::default(),
    };

    // Validate every `## Invariants` type exists in the Rust module (fail-closed per Core §5.3).
    for inv in &spec.invariants {
        let Some(raw_fields) = module.structs.get(&inv.type_name) else {
            return Ok(fail(
                format!(
                    "unknown type '{}' referenced in '## Invariants'",
                    inv.type_name
                ),
                &inv.type_name,
                inv.line,
            ));
        };
        if raw_fields.is_empty() {
            return Ok(fail(
                format!(
                    "empty struct '{}' referenced in '## Invariants'",
                    inv.type_name
                ),
                &inv.type_name,
                inv.line,
            ));
        }
    }

    // Collect entry struct invariants and `- Given` preconditions, separating `len`-bearing
    // formulas so their `is_ascii` obligations are discharged BEFORE they enter `assumptions`.
    let mut deferred_assumptions: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for inv in &spec.invariants {
        for (pname, pval) in &ctx.old_env {
            if let SmtVal::Struct { name, fields } = pval
                && name == &inv.type_name
            {
                let mut pre_obls = Vec::new();
                let smt =
                    match lower_bool_contract(&ctx, &inv.expression, fields, "true", &mut pre_obls)
                    {
                        Ok(s) => s,
                        Err(msg) => {
                            return Ok(fail(
                                format!("invariant on '{pname}': {msg}"),
                                &inv.type_name,
                                inv.line,
                            ));
                        }
                    };
                if pre_obls.is_empty() {
                    assumptions.push(smt);
                } else {
                    deferred_assumptions.push((smt, pre_obls));
                }
            }
        }
    }

    if let Err((target, msg)) =
        collect_imported_entry_invariants(&ctx, &mut assumptions, &mut deferred_assumptions)
    {
        return Ok(fail(msg, &target, spec_fn.line));
    }

    for contract in &spec_fn.contracts {
        if contract.kind == SpecContractKind::Given {
            let mut pre_obls = Vec::new();
            let smt = match lower_bool_contract(
                &ctx,
                &contract.expression,
                &ctx.old_env,
                "true",
                &mut pre_obls,
            ) {
                Ok(s) => s,
                Err(msg) => return Ok(fail(msg, &spec_fn.name, contract.line)),
            };
            if pre_obls.is_empty() {
                assumptions.push(smt);
            } else {
                deferred_assumptions.push((smt, pre_obls));
            }
        }
    }

    let mut pre_cache_hits = 0usize;
    let pre_decls: Vec<String> = decls
        .iter()
        .chain(ctx.contract_aux.borrow().decls.iter())
        .cloned()
        .collect();
    let mut pre_assumptions = assumptions.clone();
    pre_assumptions.extend(ctx.contract_aux.borrow().assumptions.iter().cloned());
    for (smt, pre_obls) in deferred_assumptions {
        let pre_outcome = discharge_obligations(
            &pre_obls,
            &pre_decls,
            &pre_assumptions,
            &enum_var_types,
            spec_fn,
            spec_path,
            z3_cfg,
        )?;
        pre_cache_hits += pre_outcome.cache_hits;
        if !pre_outcome.proved {
            return Ok(ProofOutcome {
                proved: false,
                cache_hits: pre_cache_hits,
                diagnostics: pre_outcome.diagnostics,
            });
        }
        assumptions.push(smt.clone());
        pre_assumptions.push(smt);
    }

    // Lower the Rust implementation body and fold early returns + post-state mutations.
    let (result_val, mut post_env) = match ctx
        .lower_block(&impl_fn.block, Some(&ret_type))
        .and_then(|t| ctx.finalize_returns(t))
    {
        Ok(pair) => pair,
        Err(msg) => return Ok(fail(msg, &spec_fn.name, spec_fn.line)),
    };
    if !same_rust_type(&result_val.rust_type(), &ret_type) {
        return Ok(fail(
            format!(
                "function '{}' returned {:?}, expected {:?}",
                spec_fn.name,
                result_val.rust_type(),
                ret_type
            ),
            &spec_fn.name,
            spec_fn.line,
        ));
    }
    post_env.insert("result".to_string(), result_val.clone());

    // Prove struct invariants on exit for `&mut` parameters and returned structs
    // (direct `Struct`, `Option::Some(Struct)`, and `Result::Ok(Struct)`).
    for inv in &spec.invariants {
        for pname in &mut_params {
            if let Some(SmtVal::Struct { name, fields }) = post_env.get(pname) {
                let declared = match ctx.old_env.get(pname) {
                    Some(SmtVal::Struct { name: decl, .. }) => decl.as_str(),
                    _ => name.as_str(),
                };
                if declared != inv.type_name {
                    continue;
                }
                let mut inv_obls = Vec::new();
                let smt =
                    match lower_bool_contract(&ctx, &inv.expression, fields, "true", &mut inv_obls)
                    {
                        Ok(s) => s,
                        Err(msg) => return Ok(fail(msg, &inv.type_name, inv.line)),
                    };
                ctx.obligations.extend(inv_obls);
                ctx.obligations.push((
                    format!("exit invariant '{}' on &mut {pname}", inv.type_name),
                    smt,
                ));
            }
        }
        if let Err(msg) = push_return_invariant(
            &mut ctx,
            &result_val,
            &ret_type,
            &inv.type_name,
            &inv.expression,
            "true",
        ) {
            return Ok(fail(msg, &inv.type_name, inv.line));
        }
    }
    if let Err((target, msg)) =
        push_imported_exit_invariants(&mut ctx, &mut_params, &post_env, &result_val, &ret_type)
    {
        return Ok(fail(msg, &target, spec_fn.line));
    }

    // Collect postcondition obligations from `Returns` and `When ..., returns ...`.
    for contract in &spec_fn.contracts {
        match contract.kind {
            SpecContractKind::Given => {}
            SpecContractKind::Returns => {
                let mut post_obls = Vec::new();
                let smt = match lower_bool_contract(
                    &ctx,
                    &contract.expression,
                    &post_env,
                    "true",
                    &mut post_obls,
                ) {
                    Ok(s) => s,
                    Err(msg) => return Ok(fail(msg, &spec_fn.name, contract.line)),
                };
                ctx.obligations.extend(post_obls);
                ctx.obligations
                    .push((format!("Returns `{}`", contract.expression), smt));
            }
            SpecContractKind::WhenReturns => {
                let cond_raw = contract.condition.as_deref().unwrap_or("true");
                let mut cond_obls = Vec::new();
                let cs =
                    match lower_bool_contract(&ctx, cond_raw, &ctx.old_env, "true", &mut cond_obls)
                    {
                        Ok(s) => s,
                        Err(msg) => return Ok(fail(msg, &spec_fn.name, contract.line)),
                    };
                let mut post_obls = Vec::new();
                let ps = match lower_bool_contract(
                    &ctx,
                    &contract.expression,
                    &post_env,
                    &cs,
                    &mut post_obls,
                ) {
                    Ok(s) => s,
                    Err(msg) => return Ok(fail(msg, &spec_fn.name, contract.line)),
                };
                ctx.obligations.extend(cond_obls);
                ctx.obligations.extend(post_obls);
                ctx.obligations.push((
                    format!("When `{cond_raw}`, returns `{}`", contract.expression),
                    format!("(=> {cs} {ps})"),
                ));
            }
        }
    }

    decls.extend(ctx.extra_decls.iter().cloned());
    {
        let aux = ctx.contract_aux.borrow();
        decls.extend(aux.decls.iter().cloned());
        assumptions.extend(aux.assumptions.iter().cloned());
    }
    let mut outcome = discharge_watermarked_obligations(
        &ctx,
        &decls,
        &assumptions,
        &enum_var_types,
        spec_fn,
        spec_path,
        z3_cfg,
    )?;
    outcome.cache_hits += pre_cache_hits;
    Ok(outcome)
}

fn push_return_invariant(
    ctx: &mut LowerCtx<'_>,
    val: &SmtVal,
    expected_ty: &RustType,
    type_name: &str,
    expr: &str,
    guard: &str,
) -> Result<(), String> {
    let mut extra = Vec::new();
    let target = ReturnInvariantTarget {
        type_name,
        expr,
        imported: None,
    };
    push_return_invariant_with_ctx(ctx, &mut extra, val, expected_ty, target, guard)?;
    ctx.obligations.extend(extra);
    Ok(())
}

pub(crate) fn lower_bool_contract(
    ctx: &LowerCtx<'_>,
    raw: &str,
    env: &BTreeMap<String, SmtVal>,
    guard: &str,
    obligations: &mut Vec<(String, String)>,
) -> Result<String, String> {
    let parsed = parse_contract_expr(raw)?;
    let val = ctx.lower_contract(&parsed, env, Some(&RustType::Bool), guard, obligations)?;
    let (_, smt) = val.as_scalar()?;
    Ok(smt.to_string())
}
