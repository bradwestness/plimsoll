//! Quantifier lowering (`forall(i, lo, hi, body)`) for VerifiedMark contracts and loop invariants.

use std::collections::BTreeMap;

use crate::smt::contract_lower::ContractScope;
use crate::smt::expr::ContractExpr;
use crate::smt::seq::MAX_STATIC_FORALL_SPAN;
use crate::smt::slices::static_contract_int;
use crate::smt::types::{IntKind, RustType, is_bv_mode};
use crate::smt::value::SmtVal;

/// Lowers `forall(i, lo, hi, body)` (`lo <= i < hi`) into either a quantifier-free conjunction
/// (when `lo` and `hi` are static integers with `hi - lo <= 16`) or a fresh-variable SMT `forall`.
///
/// Any soundness obligations emitted while lowering `body` (such as `load(arr, i)` bounds checks)
/// are closed under `(forall ((__q_i_K Int)) ...)` before being pushed to `scope.obligations`.
pub(crate) fn lower_forall(
    scope: &mut ContractScope<'_, '_>,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    if args.len() != 4 {
        return Err(format!(
            "`forall` requires exactly 4 arguments `forall(i, lo, hi, body)`, got {}",
            args.len()
        ));
    }
    let ContractExpr::Ident(var_name) = &args[0] else {
        return Err(
            "first argument of `forall(i, lo, hi, body)` must be an identifier".to_string(),
        );
    };
    if var_name == "result" || var_name.contains("::") {
        return Err(format!(
            "invalid quantifier bound variable name '{var_name}' in `forall`"
        ));
    }
    if is_bv_mode(scope.ctx.overflow) {
        return Err(
            "`forall(...)` is not supported in bit-vector overflow mode (fail-closed)".to_string(),
        );
    }

    if let (Some(lo_v), Some(hi_v)) = (
        static_bound_int(scope, &args[1], env)?,
        static_bound_int(scope, &args[2], env)?,
    ) && let Some(span) = hi_v.checked_sub(lo_v)
        && span <= MAX_STATIC_FORALL_SPAN
    {
        return expand_static_forall(scope, var_name, lo_v, hi_v, span, &args[3], env);
    }

    let usize_kind = IntKind {
        signed: false,
        bits: scope.ctx.ptr_bits,
    };
    let lo_val = scope.lower(&args[1], env, Some(&RustType::Int(usize_kind)))?;
    let (RustType::Int(lo_kind), lo_smt) = lo_val.as_scalar()? else {
        return Err("`forall` lower bound must be an integer".to_string());
    };
    let lo_kind = *lo_kind;
    let lo_smt = lo_smt.to_string();

    let hi_val = scope.lower(&args[2], env, Some(&RustType::Int(lo_kind)))?;
    let (RustType::Int(hi_kind), hi_smt) = hi_val.as_scalar()? else {
        return Err("`forall` upper bound must be an integer".to_string());
    };
    let hi_smt = hi_smt.to_string();

    let idx_kind = IntKind {
        signed: lo_kind.signed || hi_kind.signed,
        bits: scope.ctx.ptr_bits,
    };
    let qid = scope.quant_counter;
    scope.quant_counter += 1;
    let bound_name = format!("__q_{var_name}_{qid}");
    let range_cond = format!("(and (>= {bound_name} {lo_smt}) (< {bound_name} {hi_smt}))");

    let mut inner_env = env.clone();
    inner_env.insert(
        var_name.clone(),
        SmtVal::Scalar {
            ty: RustType::Int(idx_kind),
            expr: bound_name.clone(),
        },
    );

    let obl_start = scope.obligations.len();
    let body_val = scope.with_guard(&range_cond, |s| {
        s.lower(&args[3], &inner_env, Some(&RustType::Bool))
    })?;
    let (RustType::Bool, body_smt) = body_val.as_scalar()? else {
        return Err("`forall` body must evaluate to a `bool`".to_string());
    };
    let body_smt = body_smt.to_string();

    for (_, formula) in &mut scope.obligations[obl_start..] {
        *formula = format!("(forall (({bound_name} Int)) {formula})");
    }

    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr: format!("(forall (({bound_name} Int)) (=> {range_cond} {body_smt}))"),
    })
}

fn expand_static_forall(
    scope: &mut ContractScope<'_, '_>,
    var_name: &str,
    lo_v: i128,
    hi_v: i128,
    span: i128,
    body: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    if span <= 0 {
        return Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: "true".to_string(),
        });
    }
    let idx_kind = IntKind {
        signed: lo_v < 0,
        bits: 64,
    };
    let mut conjuncts = Vec::with_capacity(usize::try_from(span).unwrap_or(0));
    for k in lo_v..hi_v {
        let mut inner_env = env.clone();
        inner_env.insert(
            var_name.to_string(),
            SmtVal::Scalar {
                ty: RustType::Int(idx_kind),
                expr: idx_kind.smt_literal(k, scope.ctx.overflow),
            },
        );
        let body_val = scope.lower(body, &inner_env, Some(&RustType::Bool))?;
        let (RustType::Bool, body_smt) = body_val.as_scalar()? else {
            return Err("`forall` body must evaluate to a `bool`".to_string());
        };
        conjuncts.push(body_smt.to_string());
    }
    let expr = if conjuncts.len() == 1 {
        conjuncts.remove(0)
    } else {
        format!("(and {})", conjuncts.join(" "))
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    })
}

fn static_bound_int(
    scope: &ContractScope<'_, '_>,
    expr: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<Option<i128>, String> {
    if let Some(v) = static_contract_int(scope, expr, env)? {
        return Ok(Some(v));
    }
    if let ContractExpr::Call { name, args } = expr
        && name == "len"
        && args.len() == 1
        && let ContractExpr::Ident(ident) = &args[0]
        && let Some(SmtVal::Scalar {
            ty: RustType::Seq {
                fixed_len: Some(n), ..
            },
            ..
        }) = env.get(ident)
    {
        return Ok(i128::try_from(*n).ok());
    }
    Ok(None)
}
