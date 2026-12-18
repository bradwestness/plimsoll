//! `syn::ExprMatch` lowering into SMT-LIB2 predicates while preserving `&mut` post-state
//! environments, per-arm termination flags, and early-return path narrowing.

use std::collections::BTreeMap;

use syn::parse::{Parse, ParseStream};
use syn::{Arm, Expr, ExprMatch, Pat, PatRange, RangeLimits, Token};

use crate::smt::lower::LowerCtx;
use crate::smt::ops::emit_int_cmp;
use crate::smt::pat_match::match_pat;
use crate::smt::types::RustType;
use crate::smt::value::SmtVal;
use crate::spec::OverflowMode;

struct MatchesMacroArgs {
    expr: Expr,
    pat: Pat,
    guard: Option<(Token![if], Box<Expr>)>,
}

impl Parse for MatchesMacroArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let expr: Expr = input.parse()?;
        let _: Token![,] = input.parse()?;
        let pat = Pat::parse_multi_with_leading_vert(input)?;
        let guard = if input.peek(Token![if]) {
            let if_tok: Token![if] = input.parse()?;
            let guard_expr: Expr = input.parse()?;
            Some((if_tok, Box::new(guard_expr)))
        } else {
            None
        };
        let _ = input.parse::<Option<Token![,]>>()?;
        if !input.is_empty() {
            return Err(input.error("unexpected trailing tokens in `matches!`"));
        }
        Ok(Self { expr, pat, guard })
    }
}

/// Lowers `matches!(expr, pat [if guard])` by desugaring it to `match expr { pat [if guard] => true, _ => false }`.
pub fn lower_matches_macro(ctx: &mut LowerCtx<'_>, mac: &syn::Macro) -> Result<SmtVal, String> {
    let args: MatchesMacroArgs = mac
        .parse_body()
        .map_err(|e| format!("failed to parse `matches!` body: {e}"))?;
    let true_expr: Expr = syn::parse_str("true").map_err(|e| e.to_string())?;
    let false_expr: Expr = syn::parse_str("false").map_err(|e| e.to_string())?;
    let wild_pat: Pat = Pat::Wild(syn::PatWild {
        attrs: Vec::new(),
        underscore_token: syn::token::Underscore::default(),
    });
    let first_pat = match args.guard {
        Some((if_token, guard)) => Pat::Guard(syn::PatGuard {
            attrs: Vec::new(),
            pat: Box::new(args.pat),
            if_token,
            guard,
        }),
        None => args.pat,
    };
    let synth = ExprMatch {
        attrs: Vec::new(),
        match_token: syn::token::Match::default(),
        expr: Box::new(args.expr),
        brace_token: syn::token::Brace::default(),
        arms: vec![
            Arm {
                attrs: Vec::new(),
                pat: first_pat,
                fat_arrow_token: syn::token::FatArrow::default(),
                body: Box::new(true_expr),
                comma: Some(syn::token::Comma::default()),
            },
            Arm {
                attrs: Vec::new(),
                pat: wild_pat,
                fat_arrow_token: syn::token::FatArrow::default(),
                body: Box::new(false_expr),
                comma: None,
            },
        ],
    };
    lower_match(ctx, &synth, Some(&RustType::Bool))
}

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
            let (arm_pat, arm_guard) = match &arm.pat {
                Pat::Guard(pg) => (&*pg.pat, Some(&*pg.guard)),
                other => (other, None),
            };
            let Some(mut pat_cond) = match_pat(ctx, arm_pat, &scrutinees)? else {
                return Ok(None);
            };
            let pre_guard = conjoin(&not_prev, &pat_cond);
            ctx.path_cond = conjoin(&saved_path, &pre_guard);
            if let Some(guard_expr) = arm_guard {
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
