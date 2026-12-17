//! Function-level SMT verification orchestrator (contract overlay, invariants, and Z3 discharge).

use std::collections::BTreeMap;

use crate::PlimsollError;
use crate::analyzer::ParsedModule;
use crate::analyzer::exports::CollectedFn;
use crate::smt::expr::parse_contract_expr;
use crate::smt::lower::LowerCtx;
use crate::smt::types::{RustType, SmtVal};
use crate::smt::z3::{Z3Config, Z3Verdict, run_smt};
use crate::spec::{Diagnostic, SpecContractKind, SpecDocument, SpecFunction};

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
#[allow(clippy::too_many_lines)]
pub fn verify_function(
    spec_fn: &SpecFunction,
    impl_fn: &CollectedFn,
    spec: &SpecDocument,
    module: &ParsedModule,
    spec_path: &str,
    z3_cfg: &Z3Config,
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

    let ret_type = match RustType::parse(&spec_fn.return_type, module, spec.limits.pointer_width) {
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
        let rty = match RustType::parse(&resolved_ty_str, module, spec.limits.pointer_width) {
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

    let ptr_bits = match spec.limits.pointer_width {
        crate::spec::PointerWidth::Bits32 => 32,
        crate::spec::PointerWidth::Bits64 | crate::spec::PointerWidth::Portable => 64,
    };

    let mut ctx = LowerCtx {
        overflow: spec.limits.overflow,
        panic_mode: spec.limits.panic,
        ptr_bits,
        module,
        constants,
        old_env: env.clone(),
        env,
        ret_type: ret_type.clone(),
        self_type: impl_fn.self_type.clone(),
        path_cond: "true".to_string(),
        obligations: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: 0,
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
    for (smt, pre_obls) in deferred_assumptions {
        let pre_outcome = discharge_obligations(
            &pre_obls,
            &decls,
            &assumptions,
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
        assumptions.push(smt);
    }

    // Lower the Rust implementation body and fold early returns + post-state mutations.
    let (result_val, mut post_env) = match ctx
        .lower_block(&impl_fn.block, Some(&ret_type))
        .and_then(|t| ctx.finalize_returns(t))
    {
        Ok(pair) => pair,
        Err(msg) => return Ok(fail(msg, &spec_fn.name, spec_fn.line)),
    };
    post_env.insert("result".to_string(), result_val.clone());

    // Prove struct invariants on exit for `&mut` parameters and returned structs.
    for inv in &spec.invariants {
        for pname in &mut_params {
            if let Some(SmtVal::Struct { name, fields }) = post_env.get(pname)
                && name == &inv.type_name
            {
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
        if let SmtVal::Struct { name, fields } = &result_val
            && name == &inv.type_name
        {
            let mut inv_obls = Vec::new();
            let smt =
                match lower_bool_contract(&ctx, &inv.expression, fields, "true", &mut inv_obls) {
                    Ok(s) => s,
                    Err(msg) => return Ok(fail(msg, &inv.type_name, inv.line)),
                };
            ctx.obligations.extend(inv_obls);
            ctx.obligations.push((
                format!("exit invariant '{}' on return value", inv.type_name),
                smt,
            ));
        }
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

    let mut outcome = discharge_obligations(
        &ctx.obligations,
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

fn lower_bool_contract(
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

fn discharge_obligations(
    obligations: &[(String, String)],
    decls: &[String],
    assumptions: &[String],
    enum_var_types: &BTreeMap<String, Vec<String>>,
    spec_fn: &SpecFunction,
    spec_path: &str,
    z3_cfg: &Z3Config,
) -> Result<ProofOutcome, PlimsollError> {
    let mut cache_hits = 0usize;
    let mut diagnostics = Vec::new();
    for (label, goal) in obligations {
        let mut script = String::from("(set-logic ALL)\n");
        for d in decls {
            script.push_str(d);
            script.push('\n');
        }
        for a in assumptions {
            script.push_str("(assert ");
            script.push_str(a);
            script.push_str(")\n");
        }
        script.push_str("(assert (not ");
        script.push_str(goal);
        script.push_str("))\n(check-sat)\n(get-model)\n");

        match run_smt(&script, z3_cfg)? {
            Z3Verdict::Proved { cached } => {
                if cached {
                    cache_hits += 1;
                }
            }
            Z3Verdict::Refuted { mut witness } => {
                for (var, variants) in enum_var_types {
                    if let Some(raw_val) = witness.get(var)
                        && let Ok(idx) = raw_val.parse::<usize>()
                        && let Some(vname) = variants.get(idx)
                    {
                        witness.insert(var.clone(), vname.clone());
                    }
                }
                diagnostics.push(
                    Diagnostic::error(
                        "proof",
                        format!("proof obligation failed for '{}': {label}", spec_fn.name),
                    )
                    .with_spec(spec_path)
                    .with_target(&spec_fn.name)
                    .with_line(spec_fn.line)
                    .with_witness(witness),
                );
            }
            Z3Verdict::Unknown(reason) => {
                diagnostics.push(
                    Diagnostic::error(
                        "proof",
                        format!("Z3 inconclusive for '{}' ({label}): {reason}", spec_fn.name),
                    )
                    .with_spec(spec_path)
                    .with_target(&spec_fn.name)
                    .with_line(spec_fn.line),
                );
            }
        }
    }

    Ok(ProofOutcome {
        proved: diagnostics.is_empty(),
        cache_hits,
        diagnostics,
    })
}

fn parse_int_constant(raw: &str) -> Result<i128, String> {
    let s = raw.trim().replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).map_err(|_| format!("invalid hex constant '{raw}'"))
    } else if let Some(hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        let v =
            i128::from_str_radix(hex, 16).map_err(|_| format!("invalid hex constant '{raw}'"))?;
        Ok(-v)
    } else {
        s.parse::<i128>()
            .map_err(|_| format!("non-integer constant '{raw}'"))
    }
}
