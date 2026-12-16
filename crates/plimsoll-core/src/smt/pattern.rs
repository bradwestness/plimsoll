//! `syn::Pat` and `syn::ExprMatch` lowering into SMT-LIB2 predicates.

use syn::{Expr, ExprMatch, Pat};

use crate::smt::lower::LowerCtx;
use crate::smt::types::RustType;
use crate::smt::value::SmtVal;

/// Lowers a Rust `match` expression into nested SMT-LIB2 `ite` expressions.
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
    let mut arm_results: Vec<(String, SmtVal)> = Vec::new();

    for arm in &m.arms {
        ctx.env = saved_env.clone();
        let Some(mut pat_cond) = match_pat(ctx, &arm.pat, &scrutinees)? else {
            return Err("unsupported match pattern in SMT lowering (fail-closed)".to_string());
        };
        if let Some((_, guard_expr)) = &arm.guard {
            let gval = ctx.lower_rust_expr(guard_expr, Some(&RustType::Bool))?;
            let (_, gsmt) = gval.as_scalar()?;
            pat_cond = format!("(and {pat_cond} {gsmt})");
        }
        let arm_cond = if not_prev == "true" {
            pat_cond.clone()
        } else {
            format!("(and {not_prev} {pat_cond})")
        };
        ctx.path_cond = if saved_path == "true" {
            arm_cond.clone()
        } else {
            format!("(and {saved_path} {arm_cond})")
        };
        ctx.terminated = false;
        let body_val = ctx.lower_rust_expr(&arm.body, expected)?;
        arm_results.push((arm_cond, body_val));
        not_prev = if not_prev == "true" {
            format!("(not {pat_cond})")
        } else {
            format!("(and {not_prev} (not {pat_cond}))")
        };
    }

    ctx.path_cond = saved_path;
    ctx.env = saved_env;
    ctx.terminated = false;

    let mut iter = arm_results.into_iter().rev();
    let Some((_, mut acc)) = iter.next() else {
        return Err("empty match expression".to_string());
    };
    for (cond, val) in iter {
        acc = SmtVal::ite(&cond, &val, &acc)?;
    }
    Ok(acc)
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
                return Ok(Some(SmtVal::eq_smt(scrut, &ev)?));
            }
            ctx.env.insert(name, scrut.clone());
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
                return Ok(Some(SmtVal::eq_smt(scrut, &ev)?));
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
            let lval = ctx.lower_lit(lit, hint.as_ref())?;
            Ok(Some(SmtVal::eq_smt(scrut, &lval)?))
        }
        _ => Ok(None),
    }
}
