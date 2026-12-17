//! `syn::ExprMatch` lowering into SMT-LIB2 predicates while preserving `&mut` post-state
//! environments, per-arm termination flags, and early-return path narrowing.

use std::collections::BTreeMap;

use syn::{Expr, ExprMatch, PatRange, RangeLimits};

use crate::smt::lower::LowerCtx;
use crate::smt::ops::emit_int_cmp;
use crate::smt::pat_match::match_pat;
use crate::smt::types::RustType;
use crate::smt::value::SmtVal;
use crate::spec::OverflowMode;

struct ArmOutcome {
    cond: String,
    val: SmtVal,
    terminated: bool,
    env: BTreeMap<String, SmtVal>,
}

/// Lowers a Rust `match` expression into nested SMT-LIB2 `ite` expressions while preserving
/// `&mut` post-state environments, per-arm termination flags, and early-return narrowing.
pub fn lower_match(
    ctx: &mut LowerCtx<'_>,
    m: &ExprMatch,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let scrutinees: Vec<SmtVal> = if let Expr::Tuple(tup) = &*m.expr {
        let mut vals = Vec::with_capacity(tup.elems.len());
        for elem in &tup.elems {
            vals.push(ctx.lower_rust_expr(elem, None)?);
        }
        vals
    } else {
        vec![ctx.lower_rust_expr(&m.expr, None)?]
    };

    let saved_path = ctx.path_cond.clone();
    let saved_env = ctx.env.clone();
    let early_start = ctx.early_returns.len();
    let mut not_prev = "true".to_string();
    let mut outcomes: Vec<ArmOutcome> = Vec::with_capacity(m.arms.len());

    for arm in &m.arms {
        ctx.env = saved_env.clone();
        ctx.path_cond = saved_path.clone();
        ctx.push_scope();
        let arm_res = (|| -> Result<Option<(String, String, SmtVal, bool)>, String> {
            let Some(mut pat_cond) = match_pat(ctx, &arm.pat, &scrutinees)? else {
                return Ok(None);
            };
            let pre_guard = conjoin(&not_prev, &pat_cond);
            ctx.path_cond = conjoin(&saved_path, &pre_guard);
            if let Some((_, guard_expr)) = &arm.guard {
                let gval = ctx.lower_rust_expr(guard_expr, Some(&RustType::Bool))?;
                let (_, gsmt) = gval.as_scalar()?;
                pat_cond = conjoin(&pat_cond, gsmt);
            }
            let arm_cond = conjoin(&not_prev, &pat_cond);
            ctx.path_cond = conjoin(&saved_path, &arm_cond);
            ctx.terminated = false;
            let body_val = ctx.lower_rust_expr(&arm.body, expected)?;
            Ok(Some((pat_cond, arm_cond, body_val, ctx.terminated)))
        })();
        ctx.pop_scope();
        let Some((pat_cond, arm_cond, body_val, terminated)) = arm_res? else {
            ctx.path_cond = saved_path;
            ctx.env = saved_env;
            ctx.terminated = false;
            return Err("unsupported match pattern in SMT lowering (fail-closed)".to_string());
        };
        let arm_env = ctx.env.clone();
        outcomes.push(ArmOutcome {
            cond: arm_cond,
            val: body_val,
            terminated,
            env: arm_env,
        });
        not_prev = conjoin(&not_prev, &format!("(not {pat_cond})"));
    }

    if outcomes.is_empty() {
        ctx.path_cond = saved_path;
        ctx.env = saved_env;
        ctx.terminated = false;
        return Err("empty match expression".to_string());
    }

    let mut post_path = saved_path;
    let mut live_arms = Vec::new();
    for outcome in outcomes {
        if outcome.terminated {
            post_path = conjoin(&post_path, &format!("(not {})", outcome.cond));
        } else {
            live_arms.push(outcome);
        }
    }
    for (early_guard, _, _) in &ctx.early_returns[early_start..] {
        post_path = conjoin(&post_path, &format!("(not {early_guard})"));
    }

    ctx.path_cond = post_path;
    if live_arms.is_empty() {
        ctx.env = saved_env;
        ctx.terminated = true;
        return Ok(expected.map_or(SmtVal::Unit, |t| t.default_smt_val(ctx.overflow)));
    }

    ctx.terminated = false;
    let (merged_val, merged_env) = merge_live_arms(live_arms, ctx.overflow)?;
    ctx.env = merged_env;
    Ok(merged_val)
}

fn merge_live_arms(
    live_arms: Vec<ArmOutcome>,
    overflow: OverflowMode,
) -> Result<(SmtVal, BTreeMap<String, SmtVal>), String> {
    let mut iter = live_arms.into_iter().rev();
    let Some(last) = iter.next() else {
        return Err("empty live match arms".to_string());
    };
    let mut acc_val = last.val;
    let mut acc_env = last.env;
    for arm in iter {
        acc_val = SmtVal::ite(&arm.cond, &arm.val, &acc_val, overflow)?;
        let mut next_env = BTreeMap::new();
        for (k, av) in &acc_env {
            if let Some(arm_v) = arm.env.get(k) {
                next_env.insert(k.clone(), SmtVal::ite(&arm.cond, arm_v, av, overflow)?);
            } else {
                next_env.insert(k.clone(), av.clone());
            }
        }
        acc_env = next_env;
    }
    Ok((acc_val, acc_env))
}

pub(crate) fn conjoin(a: &str, b: &str) -> String {
    if a == "true" {
        b.to_string()
    } else if b == "true" {
        a.to_string()
    } else {
        format!("(and {a} {b})")
    }
}

pub(crate) fn join_and(mut conds: Vec<String>) -> String {
    match conds.len() {
        0 => "true".to_string(),
        1 => conds.remove(0),
        _ => format!("(and {})", conds.join(" ")),
    }
}

pub(crate) fn join_syn_path(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

pub(crate) fn match_range_pat(
    ctx: &mut LowerCtx<'_>,
    pr: &PatRange,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    let (RustType::Int(kind), s_smt) = scrut.as_scalar()? else {
        return Ok(None);
    };
    let kind = *kind;
    let s_smt = s_smt.to_string();
    let mut conds = Vec::new();
    if let Some(start) = &pr.start {
        let lo = ctx.lower_rust_expr(start, Some(&RustType::Int(kind)))?;
        let (_, lo_smt) = lo.as_scalar()?;
        let cmp = emit_int_cmp(">=", kind, &s_smt, lo_smt, ctx.overflow)?;
        let (_, c) = cmp.as_scalar()?;
        conds.push(c.to_string());
    }
    if let Some(end) = &pr.end {
        let hi = ctx.lower_rust_expr(end, Some(&RustType::Int(kind)))?;
        let (_, hi_smt) = hi.as_scalar()?;
        let op = match pr.limits {
            RangeLimits::Closed(_) => "<=",
            RangeLimits::HalfOpen(_) => "<",
        };
        let cmp = emit_int_cmp(op, kind, &s_smt, hi_smt, ctx.overflow)?;
        let (_, c) = cmp.as_scalar()?;
        conds.push(c.to_string());
    }
    Ok(Some(join_and(conds)))
}
