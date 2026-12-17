//! `syn::Pat` and `syn::ExprMatch` lowering into SMT-LIB2 predicates.

use std::collections::BTreeMap;

use syn::{Expr, ExprMatch, Pat};

use crate::smt::lower::LowerCtx;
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
/// `&mut` post-state environments and per-arm termination flags.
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
                pat_cond = format!("(and {pat_cond} {gsmt})");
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

fn conjoin(a: &str, b: &str) -> String {
    if a == "true" {
        b.to_string()
    } else if b == "true" {
        a.to_string()
    } else {
        format!("(and {a} {b})")
    }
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

fn match_pat(
    ctx: &mut LowerCtx<'_>,
    pat: &Pat,
    scrutinees: &[SmtVal],
) -> Result<Option<String>, String> {
    if matches!(pat, Pat::Wild(_)) {
        return Ok(Some("true".to_string()));
    }
    if let Pat::Or(or_pat) = pat {
        let mut alts = Vec::new();
        for case in &or_pat.cases {
            let Some(c) = match_pat(ctx, case, scrutinees)? else {
                return Ok(None);
            };
            alts.push(c);
        }
        return Ok(Some(format!("(or {})", alts.join(" "))));
    }
    if let Pat::Tuple(pt) = pat {
        if pt.elems.len() != scrutinees.len() {
            return Ok(None);
        }
        let mut conds = Vec::new();
        for (sub_pat, scrut) in pt.elems.iter().zip(scrutinees.iter()) {
            let Some(c) = match_single_pat(ctx, sub_pat, scrut)? else {
                return Ok(None);
            };
            if c != "true" {
                conds.push(c);
            }
        }
        return Ok(Some(if conds.is_empty() {
            "true".to_string()
        } else {
            format!("(and {})", conds.join(" "))
        }));
    }
    if scrutinees.len() == 1 {
        return match_single_pat(ctx, pat, &scrutinees[0]);
    }
    Ok(None)
}

fn match_single_pat(
    ctx: &mut LowerCtx<'_>,
    pat: &Pat,
    scrut: &SmtVal,
) -> Result<Option<String>, String> {
    match pat {
        Pat::Wild(_) => Ok(Some("true".to_string())),
        Pat::Or(or_pat) => {
            let mut alts = Vec::new();
            for case in &or_pat.cases {
                let Some(c) = match_single_pat(ctx, case, scrut)? else {
                    return Ok(None);
                };
                alts.push(c);
            }
            Ok(Some(format!("(or {})", alts.join(" "))))
        }
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            if name == "None"
                && let SmtVal::Option { is_some, .. } = scrut
            {
                return Ok(Some(format!("(not {is_some})")));
            }
            if let Some(ev) = ctx.resolve_enum_variant(&name) {
                return Ok(Some(SmtVal::eq_smt(scrut, &ev, ctx.overflow)?));
            }
            ctx.bind_local(name, scrut.clone());
            Ok(Some("true".to_string()))
        }
        Pat::Path(pp) => {
            let joined = pp
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if joined == "None"
                && let SmtVal::Option { is_some, .. } = scrut
            {
                return Ok(Some(format!("(not {is_some})")));
            }
            if let Some(ev) = ctx.resolve_enum_variant(&joined) {
                return Ok(Some(SmtVal::eq_smt(scrut, &ev, ctx.overflow)?));
            }
            Ok(None)
        }
        Pat::TupleStruct(ts) => {
            let name = ts
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if name == "Some"
                && ts.elems.len() == 1
                && let SmtVal::Option { is_some, value, .. } = scrut
            {
                let Some(inner_c) = match_single_pat(ctx, &ts.elems[0], value)? else {
                    return Ok(None);
                };
                return Ok(Some(format!("(and {is_some} {inner_c})")));
            }
            if name == "Ok"
                && ts.elems.len() == 1
                && let SmtVal::Result { is_ok, ok, .. } = scrut
            {
                let Some(inner_c) = match_single_pat(ctx, &ts.elems[0], ok)? else {
                    return Ok(None);
                };
                return Ok(Some(format!("(and {is_ok} {inner_c})")));
            }
            if name == "Err"
                && ts.elems.len() == 1
                && let SmtVal::Result { is_ok, err, .. } = scrut
            {
                let Some(inner_c) = match_single_pat(ctx, &ts.elems[0], err)? else {
                    return Ok(None);
                };
                return Ok(Some(format!("(and (not {is_ok}) {inner_c})")));
            }
            Ok(None)
        }
        Pat::Lit(lit) => {
            let hint = match scrut {
                SmtVal::Scalar { ty, .. } => Some(ty.clone()),
                _ => None,
            };
            let lval = crate::smt::calls::lower_lit(ctx, lit, hint.as_ref())?;
            Ok(Some(SmtVal::eq_smt(scrut, &lval, ctx.overflow)?))
        }
        _ => Ok(None),
    }
}
