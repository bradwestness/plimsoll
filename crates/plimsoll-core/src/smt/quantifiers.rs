//! Quantifier & collection contract lowering (`forall`, `exists`, `count`, `permutation`)
//! for VerifiedMark Core `v0.5` (`SPEC.md` §6.3) and loop invariants.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::smt::contract_lower::ContractScope;
use crate::smt::expr::ContractExpr;
use crate::smt::seq::MAX_STATIC_FORALL_SPAN;
use crate::smt::slices::static_contract_int;
use crate::smt::types::{IntKind, RustType, is_bv_mode};
use crate::smt::value::SmtVal;

pub(crate) use crate::smt::permutation::lower_permutation;

/// Lowers `forall(i, lo, hi, body)` (`lo <= i < hi`) into either a quantifier-free conjunction
/// (when `lo` and `hi` are static integers with `hi - lo <= 16`) or a fresh-variable SMT `forall`.
pub(crate) fn lower_forall(
    scope: &mut ContractScope<'_, '_>,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    lower_bool_quantifier(scope, "forall", args, env)
}

/// Lowers `exists(i, lo, hi, body)` (`lo <= i < hi`) into either a quantifier-free disjunction
/// (when `lo` and `hi` are static integers with `hi - lo <= 16`) or a fresh-variable SMT `exists`.
pub(crate) fn lower_exists(
    scope: &mut ContractScope<'_, '_>,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    lower_bool_quantifier(scope, "exists", args, env)
}

fn lower_bool_quantifier(
    scope: &mut ContractScope<'_, '_>,
    op: &str,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    let var_name = validate_quant_header(scope, op, args)?;
    if let (Some(lo_v), Some(hi_v)) = (
        static_bound_int(scope, &args[1], env)?,
        static_bound_int(scope, &args[2], env)?,
    ) && let Some(span) = hi_v.checked_sub(lo_v)
        && span <= MAX_STATIC_FORALL_SPAN
    {
        return expand_static_bool_quant(scope, op, var_name, lo_v, hi_v, span, &args[3], env);
    }

    let (lo_smt, hi_smt, idx_kind) = lower_quant_bounds(scope, op, &args[1], &args[2], env)?;
    let qid = scope.ctx.contract_aux.borrow_mut().next_id();
    let bound_name = format!("__q_{var_name}_{qid}");
    let range_cond = format!("(and (>= {bound_name} {lo_smt}) (< {bound_name} {hi_smt}))");

    let mut inner_env = env.clone();
    inner_env.insert(
        var_name.to_string(),
        SmtVal::Scalar {
            ty: RustType::Int(idx_kind),
            expr: bound_name.clone(),
        },
    );

    let obl_start = scope.obligations.len();
    scope
        .bound_vars
        .push((bound_name.clone(), "Int".to_string()));
    let body_res = scope.with_guard(&range_cond, |s| {
        s.lower(&args[3], &inner_env, Some(&RustType::Bool))
    });
    scope.bound_vars.pop();
    let body_val = body_res?;
    let (RustType::Bool, body_smt) = body_val.as_scalar()? else {
        return Err(format!("`{op}` body must evaluate to a `bool`"));
    };
    let body_smt = body_smt.to_string();

    for (_, formula) in &mut scope.obligations[obl_start..] {
        *formula = format!("(forall (({bound_name} Int)) {formula})");
    }

    let expr = if op == "forall" {
        format!("(forall (({bound_name} Int)) (=> {range_cond} {body_smt}))")
    } else {
        format!("(exists (({bound_name} Int)) (and {range_cond} {body_smt}))")
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    })
}

/// Lowers `count(i, lo, hi, body)` (`0 <= count <= max(0, hi - lo)`) into an exact sum for
/// static spans `<= 16`, or a recursive SMT-LIB2 `define-fun-rec` paired with sound range and
/// `exists`/`forall` equivalence axioms for symbolic bounds.
pub(crate) fn lower_count(
    scope: &mut ContractScope<'_, '_>,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    let var_name = validate_quant_header(scope, "count", args)?;
    let usize_kind = IntKind {
        signed: false,
        bits: scope.ctx.ptr_bits,
    };

    if let (Some(lo_v), Some(hi_v)) = (
        static_bound_int(scope, &args[1], env)?,
        static_bound_int(scope, &args[2], env)?,
    ) && let Some(span) = hi_v.checked_sub(lo_v)
        && span <= MAX_STATIC_FORALL_SPAN
    {
        return expand_static_count(scope, var_name, lo_v, hi_v, span, &args[3], env, usize_kind);
    }

    let (lo_smt, hi_smt, idx_kind) = lower_quant_bounds(scope, "count", &args[1], &args[2], env)?;
    let qid = scope.ctx.contract_aux.borrow_mut().next_id();
    let idx_name = format!("__c_{var_name}_{qid}");
    let range_cond = format!("(and (>= {idx_name} {lo_smt}) (< {idx_name} {hi_smt}))");

    let mut inner_env = env.clone();
    inner_env.insert(
        var_name.to_string(),
        SmtVal::Scalar {
            ty: RustType::Int(idx_kind),
            expr: idx_name.clone(),
        },
    );

    let obl_start = scope.obligations.len();
    scope.bound_vars.push((idx_name.clone(), "Int".to_string()));
    let body_res = scope.with_guard(&range_cond, |s| {
        s.lower(&args[3], &inner_env, Some(&RustType::Bool))
    });
    scope.bound_vars.pop();
    let body_val = body_res?;
    let (RustType::Bool, body_smt) = body_val.as_scalar()? else {
        return Err("`count` body must evaluate to a `bool`".to_string());
    };
    let body_smt = body_smt.to_string();

    for (_, formula) in &mut scope.obligations[obl_start..] {
        *formula = format!("(forall (({idx_name} Int)) {formula})");
    }

    let pred_fn = format!("__plimsoll_count_pred_{qid}");
    let count_fn = format!("__plimsoll_count_{qid}");
    let mut bound_params = String::new();
    let mut bound_args = String::new();
    for (n, s) in &scope.bound_vars {
        let _ = write!(bound_params, "({n} {s}) ");
        let _ = write!(bound_args, "{n} ");
    }

    let pred_decl =
        format!("(define-fun {pred_fn} ({bound_params}({idx_name} Int)) Bool {body_smt})");
    let count_decl = format!(
        "(define-fun-rec {count_fn} ({bound_params}(__lo Int) (__hi Int)) Int \
         (ite (<= __hi __lo) 0 (+ ({count_fn} {bound_args}__lo (- __hi 1)) \
         (ite ({pred_fn} {bound_args}(- __hi 1)) 1 0))))"
    );

    let call_expr = format!("({count_fn} {bound_args}{lo_smt} {hi_smt})");
    let span_expr = format!("(ite (>= {hi_smt} {lo_smt}) (- {hi_smt} {lo_smt}) 0)");
    let ax_var = format!("__ci_{qid}");
    let ax_range = format!("(and (>= {ax_var} {lo_smt}) (< {ax_var} {hi_smt}))");
    let raw_axioms = [
        format!("(>= {call_expr} 0)"),
        format!("(<= {call_expr} {span_expr})"),
        format!(
            "(= (> {call_expr} 0) (exists (({ax_var} Int)) (and {ax_range} ({pred_fn} {bound_args}{ax_var}))))"
        ),
        format!(
            "(= (= {call_expr} {span_expr}) (forall (({ax_var} Int)) (=> {ax_range} ({pred_fn} {bound_args}{ax_var}))))"
        ),
    ];

    let mut aux = scope.ctx.contract_aux.borrow_mut();
    aux.decls.push(pred_decl);
    aux.decls.push(count_decl);
    for ax in raw_axioms {
        let closed = if scope.bound_vars.is_empty() {
            ax
        } else {
            format!("(forall ({}) {ax})", bound_params.trim_end())
        };
        aux.assumptions.push(closed);
    }

    Ok(SmtVal::Scalar {
        ty: RustType::Int(usize_kind),
        expr: call_expr,
    })
}

fn validate_quant_header<'a>(
    scope: &ContractScope<'_, '_>,
    op: &str,
    args: &'a [ContractExpr],
) -> Result<&'a str, String> {
    if args.len() != 4 {
        return Err(format!(
            "`{op}` requires exactly 4 arguments `{op}(i, lo, hi, body)`, got {}",
            args.len()
        ));
    }
    let ContractExpr::Ident(var_name) = &args[0] else {
        return Err(format!(
            "first argument of `{op}(i, lo, hi, body)` must be an identifier"
        ));
    };
    if var_name == "result" || var_name.contains("::") {
        return Err(format!(
            "invalid quantifier bound variable name '{var_name}' in `{op}`"
        ));
    }
    if is_bv_mode(scope.ctx.overflow) {
        return Err(format!(
            "`{op}(...)` is not supported in bit-vector overflow mode (fail-closed)"
        ));
    }
    Ok(var_name.as_str())
}

fn lower_quant_bounds(
    scope: &mut ContractScope<'_, '_>,
    op: &str,
    lo_expr: &ContractExpr,
    hi_expr: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<(String, String, IntKind), String> {
    let usize_kind = IntKind {
        signed: false,
        bits: scope.ctx.ptr_bits,
    };
    let lo_val = scope.lower(lo_expr, env, Some(&RustType::Int(usize_kind)))?;
    let (RustType::Int(lo_kind), lo_smt) = lo_val.as_scalar()? else {
        return Err(format!("`{op}` lower bound must be an integer"));
    };
    let lo_kind = *lo_kind;
    let lo_smt = lo_smt.to_string();

    let hi_val = scope.lower(hi_expr, env, Some(&RustType::Int(lo_kind)))?;
    let (RustType::Int(hi_kind), hi_smt) = hi_val.as_scalar()? else {
        return Err(format!("`{op}` upper bound must be an integer"));
    };
    let hi_smt = hi_smt.to_string();

    let idx_kind = IntKind {
        signed: lo_kind.signed || hi_kind.signed,
        bits: scope.ctx.ptr_bits,
    };
    Ok((lo_smt, hi_smt, idx_kind))
}

#[allow(clippy::too_many_arguments)]
fn expand_static_bool_quant(
    scope: &mut ContractScope<'_, '_>,
    op: &str,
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
            expr: if op == "forall" { "true" } else { "false" }.to_string(),
        });
    }
    let idx_kind = IntKind {
        signed: lo_v < 0,
        bits: 64,
    };
    let mut terms = Vec::with_capacity(usize::try_from(span).unwrap_or(0));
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
            return Err(format!("`{op}` body must evaluate to a `bool`"));
        };
        terms.push(body_smt.to_string());
    }
    let comb = if op == "forall" { "and" } else { "or" };
    let expr = if terms.len() == 1 {
        terms.remove(0)
    } else {
        format!("({comb} {})", terms.join(" "))
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_static_count(
    scope: &mut ContractScope<'_, '_>,
    var_name: &str,
    lo_v: i128,
    hi_v: i128,
    span: i128,
    body: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
    usize_kind: IntKind,
) -> Result<SmtVal, String> {
    if span <= 0 {
        return Ok(SmtVal::Scalar {
            ty: RustType::Int(usize_kind),
            expr: "0".to_string(),
        });
    }
    let idx_kind = IntKind {
        signed: lo_v < 0,
        bits: 64,
    };
    let mut terms = Vec::with_capacity(usize::try_from(span).unwrap_or(0));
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
            return Err("`count` body must evaluate to a `bool`".to_string());
        };
        terms.push(format!("(ite {body_smt} 1 0)"));
    }
    let expr = if terms.len() == 1 {
        terms.remove(0)
    } else {
        format!("(+ {})", terms.join(" "))
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Int(usize_kind),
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
