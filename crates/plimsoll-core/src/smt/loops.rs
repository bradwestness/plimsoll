//! Bounded `for i in lo..hi` / `for i in lo..=hi` loop lowering via exact static unrolling
//! (Mode A, up to 32 iterations) and inductive Hoare-logic loop invariants (Mode B, via
//! `// @invariant: <expr>` comments in the paired `.rs` file).

use std::collections::BTreeMap;

use syn::{Block, Expr, Pat, RangeLimits};

use crate::smt::expr::{ContractExpr, parse_contract_expr};
use crate::smt::loop_scan::{lower_range_pair, scan_modified_vars, static_rust_bound};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::push_obligation;
use crate::smt::pattern::conjoin;
use crate::smt::types::{IntKind, RustType, is_bv_mode};
use crate::smt::value::{SmtVal, validate_int_literal};

/// Maximum iteration count for automatic quantifier-free loop unrolling (without `// @invariant:`).
const MAX_UNROLL_ITERS: i128 = 32;

/// Lowers a Rust `for` loop using either exact bounded unrolling or inductive loop invariants.
pub(crate) fn lower_for_loop(
    ctx: &mut LowerCtx<'_>,
    fl: &syn::ExprForLoop,
) -> Result<SmtVal, String> {
    let var_name = extract_loop_var(&fl.pat)?;
    let (start_expr, end_expr, is_inclusive) = extract_range_bounds(&fl.expr)?;
    let line = fl.for_token.span.start().line;
    let raw_invs = ctx
        .module
        .loop_invariants
        .get(&line)
        .cloned()
        .unwrap_or_default();

    if raw_invs.is_empty() {
        lower_unrolled_loop(
            ctx,
            var_name.as_deref(),
            start_expr,
            end_expr,
            is_inclusive,
            &fl.body,
        )
    } else {
        lower_inductive_loop(
            ctx,
            var_name.as_deref(),
            start_expr,
            end_expr,
            is_inclusive,
            &fl.body,
            line,
            &raw_invs,
        )
    }
}

fn extract_loop_var(pat: &Pat) -> Result<Option<String>, String> {
    match pat {
        Pat::Wild(_) => Ok(None),
        Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
            let name = pi.ident.to_string();
            if name == "result" {
                return Err(
                    "`for` loop variable cannot be named `result` in SMT lowering (fail-closed)"
                        .to_string(),
                );
            }
            Ok(Some(name))
        }
        _ => Err(
            "unsupported pattern in `for` loop (expected identifier or `_`; fail-closed)"
                .to_string(),
        ),
    }
}

fn extract_range_bounds(expr: &Expr) -> Result<(&Expr, &Expr, bool), String> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Reference(r) => cur = &r.expr,
            _ => break,
        }
    }
    let Expr::Range(r) = cur else {
        return Err(
            "only range-based `for i in lo..hi` / `for i in lo..=hi` loops are supported in SMT lowering (fail-closed)"
                .to_string(),
        );
    };
    let (Some(start), Some(end)) = (&r.start, &r.end) else {
        return Err(
            "unbounded `for` loop ranges are not supported in SMT lowering (fail-closed)"
                .to_string(),
        );
    };
    Ok((start, end, matches!(r.limits, RangeLimits::Closed(_))))
}

fn lower_unrolled_loop(
    ctx: &mut LowerCtx<'_>,
    var_name: Option<&str>,
    start_expr: &Expr,
    end_expr: &Expr,
    is_inclusive: bool,
    body: &Block,
) -> Result<SmtVal, String> {
    let (Some((lo_v, lo_kind)), Some((hi_raw, hi_kind))) = (
        static_rust_bound(ctx, start_expr),
        static_rust_bound(ctx, end_expr),
    ) else {
        return Err(
            "symbolic `for` loop requires `// @invariant: <expr>` comments immediately before the loop or inside its opening `{` (fail-closed)"
                .to_string(),
        );
    };
    if let (Some(lk), Some(hk)) = (lo_kind, hi_kind)
        && lk != hk
    {
        return Err(format!(
            "mismatched integer types in `for` loop range ({lk:?} vs {hk:?})"
        ));
    }
    let hi_excl = if is_inclusive {
        hi_raw
            .checked_add(1)
            .ok_or_else(|| "inclusive `for` loop upper bound overflows i128".to_string())?
    } else {
        hi_raw
    };
    let span = hi_excl.saturating_sub(lo_v);
    if span > MAX_UNROLL_ITERS {
        return Err(format!(
            "`for` loop has {span} iterations (exceeds automatic unroll limit {MAX_UNROLL_ITERS}); add `// @invariant: <expr>` comments to verify inductively (fail-closed)"
        ));
    }
    if span <= 0 {
        return Ok(SmtVal::Unit);
    }
    let idx_kind = lo_kind.or(hi_kind).unwrap_or(IntKind {
        signed: lo_v < 0,
        bits: ctx.ptr_bits,
    });
    validate_int_literal(idx_kind, lo_v)?;
    validate_int_literal(idx_kind, hi_excl - 1)?;

    for iter_val in lo_v..hi_excl {
        if ctx.terminated {
            break;
        }
        ctx.push_scope();
        if let Some(name) = var_name {
            ctx.bind_local(
                name.to_string(),
                SmtVal::Scalar {
                    ty: RustType::Int(idx_kind),
                    expr: idx_kind.smt_literal(iter_val, ctx.overflow),
                },
            );
        }
        let res = ctx.lower_block(body, Some(&RustType::Unit));
        ctx.pop_scope();
        res?;
    }
    Ok(SmtVal::Unit)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn lower_inductive_loop(
    ctx: &mut LowerCtx<'_>,
    var_name: Option<&str>,
    start_expr: &Expr,
    end_expr: &Expr,
    is_inclusive: bool,
    body: &Block,
    line: usize,
    raw_invs: &[String],
) -> Result<SmtVal, String> {
    if is_bv_mode(ctx.overflow) {
        return Err(
            "inductive `for` loop invariants are not supported in bit-vector overflow mode (fail-closed)"
                .to_string(),
        );
    }
    let mut parsed_invs = Vec::with_capacity(raw_invs.len());
    for (idx, raw) in raw_invs.iter().enumerate() {
        let parsed = parse_contract_expr(raw).map_err(|e| {
            format!(
                "invalid loop invariant #{} at line {line} (`{raw}`): {e}",
                idx + 1
            )
        })?;
        parsed_invs.push(parsed);
    }

    let (idx_kind, lo_smt, hi_smt) = lower_range_pair(ctx, start_expr, end_expr)?;
    if ctx.terminated {
        return Ok(SmtVal::Unit);
    }
    let hi_excl = if is_inclusive {
        format!("(+ {hi_smt} 1)")
    } else {
        hi_smt
    };
    let eff_hi = format!("(ite (>= {hi_excl} {lo_smt}) {hi_excl} {lo_smt})");

    let modified = scan_modified_vars(body, var_name, &ctx.env, line)?;
    let outer_path = ctx.path_cond.clone();
    let orig_env = ctx.env.clone();

    // 1. Initiation (base case): outer_path => I(lo, orig_env).
    let init_env = with_loop_var(&orig_env, var_name, idx_kind, &lo_smt);
    let init_smts = lower_invariants(ctx, &parsed_invs, &init_env, &outer_path)?;
    for (idx, smt) in init_smts.into_iter().enumerate() {
        push_obligation(
            &mut ctx.obligations,
            &outer_path,
            format!("loop invariant #{} initiation (line {line})", idx + 1),
            smt,
        );
    }

    // 2. Watermark before declaring symbolic step state so initiation cannot see step assumptions.
    let loop_id = ctx.call_counter;
    ctx.call_counter += 1;
    ctx.call_assumption_starts
        .push((ctx.obligations.len(), ctx.extra_assumptions.len()));

    let i_sym = format!("__loop_{loop_id}_i");
    ctx.extra_decls.push(format!("(declare-const {i_sym} Int)"));

    let mut step_base_env = orig_env.clone();
    for v in &modified {
        let ty = orig_env[v].rust_type();
        let sym_val = ty.declare_smt_vars(
            &format!("__loop_{loop_id}_step_{v}"),
            ctx.overflow,
            &mut ctx.extra_decls,
            &mut ctx.extra_assumptions,
        );
        step_base_env.insert(v.clone(), sym_val);
    }

    let step_inv_env = with_loop_var(&step_base_env, var_name, idx_kind, &i_sym);
    let step_range = format!("(and (<= {lo_smt} {i_sym}) (< {i_sym} {eff_hi}))");
    let step_range_guard = conjoin(&outer_path, &step_range);
    let step_inv_smts = lower_invariants(ctx, &parsed_invs, &step_inv_env, &step_range_guard)?;
    let mut step_path = step_range_guard;
    for smt in &step_inv_smts {
        step_path = conjoin(&step_path, smt);
    }

    // 3. Consecution (inductive step): lower body in isolated child context.
    let mut child = LowerCtx {
        overflow: ctx.overflow,
        panic_mode: ctx.panic_mode,
        ptr_bits: ctx.ptr_bits,
        module: ctx.module,
        spec: ctx.spec,
        imported: ctx.imported,
        current_fn: ctx.current_fn.clone(),
        constants: ctx.constants.clone(),
        env: step_base_env,
        old_env: ctx.old_env.clone(),
        ret_type: ctx.ret_type.clone(),
        self_type: ctx.self_type.clone(),
        path_cond: step_path,
        obligations: Vec::new(),
        call_assumption_starts: Vec::new(),
        extra_decls: Vec::new(),
        extra_assumptions: Vec::new(),
        call_counter: ctx.call_counter,
        prior_calls: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: ctx.from_depth,
    };
    child.push_scope();
    if let Some(name) = var_name {
        child.bind_local(
            name.to_string(),
            SmtVal::Scalar {
                ty: RustType::Int(idx_kind),
                expr: i_sym.clone(),
            },
        );
    }
    let body_res = child.lower_block(body, Some(&RustType::Unit));
    child.pop_scope();
    body_res?;

    if !child.terminated {
        let next_i = format!("(+ {i_sym} 1)");
        let next_env = with_loop_var(&child.env, var_name, idx_kind, &next_i);
        let child_path = child.path_cond.clone();
        let next_smts = lower_invariants(&mut child, &parsed_invs, &next_env, &child_path)?;
        for (idx, smt) in next_smts.into_iter().enumerate() {
            push_obligation(
                &mut child.obligations,
                &child_path,
                format!("loop invariant #{} preservation (line {line})", idx + 1),
                smt,
            );
        }
    }

    let obl_base = ctx.obligations.len();
    let assump_base = ctx.extra_assumptions.len();
    ctx.call_counter = child.call_counter;
    ctx.extra_decls.append(&mut child.extra_decls);
    for (obl_end, assump_len) in child.call_assumption_starts.drain(..) {
        ctx.call_assumption_starts
            .push((obl_base + obl_end, assump_base + assump_len));
    }
    ctx.extra_assumptions.append(&mut child.extra_assumptions);
    ctx.obligations.append(&mut child.obligations);

    // 4. Watermark before exit assumptions (anti-circularity: false invariant cannot prove itself).
    ctx.call_assumption_starts
        .push((ctx.obligations.len(), ctx.extra_assumptions.len()));

    let mut not_ret_terms = Vec::new();
    for (k, (rg, rv, mut re)) in child.early_returns.into_iter().enumerate() {
        if let Some(name) = var_name {
            match orig_env.get(name) {
                Some(prev) => {
                    re.insert(name.to_string(), prev.clone());
                }
                None => {
                    re.remove(name);
                }
            }
        }
        let ret_flag = format!("__loop_{loop_id}_ret_{k}");
        ctx.extra_decls
            .push(format!("(declare-const {ret_flag} Bool)"));
        let guard = conjoin(&outer_path, &ret_flag);
        ctx.extra_assumptions.push(format!("(=> {guard} {rg})"));
        ctx.early_returns.push((guard, rv, re));
        not_ret_terms.push(format!("(not {ret_flag})"));
    }
    let no_early_ret = match not_ret_terms.len() {
        0 => "true".to_string(),
        1 => not_ret_terms.remove(0),
        _ => format!("(and {})", not_ret_terms.join(" ")),
    };

    if child.terminated && no_early_ret != "true" {
        let entered = conjoin(&outer_path, &format!("(< {lo_smt} {eff_hi})"));
        ctx.extra_assumptions
            .push(format!("(=> {entered} (not {no_early_ret}))"));
    }
    let empty_guard = conjoin(&outer_path, &format!("(<= {hi_excl} {lo_smt})"));
    for v in &modified {
        let orig_val = &orig_env[v];
        let ty = orig_val.rust_type();
        let exit_val = ty.declare_smt_vars(
            &format!("__loop_{loop_id}_exit_{v}"),
            ctx.overflow,
            &mut ctx.extra_decls,
            &mut ctx.extra_assumptions,
        );
        let eq = SmtVal::eq_smt(&exit_val, orig_val, ctx.overflow)?;
        ctx.extra_assumptions
            .push(format!("(=> {empty_guard} {eq})"));
        ctx.env.insert(v.clone(), exit_val);
    }

    let exit_guard = conjoin(&outer_path, &no_early_ret);
    let exit_env = with_loop_var(&ctx.env, var_name, idx_kind, &eff_hi);
    let exit_smts = lower_invariants(ctx, &parsed_invs, &exit_env, &exit_guard)?;
    // Push watermark after any exit-invariant sub-obligations before assuming the exit invariant.
    ctx.call_assumption_starts
        .push((ctx.obligations.len(), ctx.extra_assumptions.len()));
    for smt in exit_smts {
        if exit_guard == "true" {
            ctx.extra_assumptions.push(smt);
        } else {
            ctx.extra_assumptions
                .push(format!("(=> {exit_guard} {smt})"));
        }
    }
    if no_early_ret != "true" {
        ctx.path_cond = exit_guard;
    }
    Ok(SmtVal::Unit)
}

fn with_loop_var(
    env: &BTreeMap<String, SmtVal>,
    var_name: Option<&str>,
    idx_kind: IntKind,
    smt_expr: &str,
) -> BTreeMap<String, SmtVal> {
    let mut out = env.clone();
    if let Some(name) = var_name {
        out.insert(
            name.to_string(),
            SmtVal::Scalar {
                ty: RustType::Int(idx_kind),
                expr: smt_expr.to_string(),
            },
        );
    }
    out
}

fn lower_invariants(
    ctx: &mut LowerCtx<'_>,
    invs: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
    guard: &str,
) -> Result<Vec<String>, String> {
    let mut smts = Vec::with_capacity(invs.len());
    let mut obls = Vec::new();
    let mut cur_guard = guard.to_string();
    for inv in invs {
        let val = ctx.lower_contract(inv, env, Some(&RustType::Bool), &cur_guard, &mut obls)?;
        let (RustType::Bool, s) = val.as_scalar()? else {
            return Err("loop invariant `// @invariant:` must evaluate to a `bool`".to_string());
        };
        let s = s.to_string();
        cur_guard = conjoin(&cur_guard, &s);
        smts.push(s);
    }
    ctx.obligations.extend(obls);
    Ok(smts)
}
