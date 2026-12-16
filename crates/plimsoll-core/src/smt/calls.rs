//! Function call, method call, assignment, and macro lowering for Rust SMT verification.

use syn::{Expr, ExprAssign, ExprCall, ExprMethodCall};

use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_int_binop, emit_int_method, push_obligation};
use crate::smt::types::RustType;
use crate::smt::value::SmtVal;
use crate::spec::PanicMode;

/// Lowers `Some(...)`, `Ok(...)`, `Err(...)`, rejecting unverified function calls fail-closed.
pub fn lower_call(
    ctx: &mut LowerCtx<'_>,
    call: &ExprCall,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let Expr::Path(ep) = &*call.func else {
        return Err(
            "indirect function call not supported in SMT lowering (fail-closed)".to_string(),
        );
    };
    let name = ep
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    match name.as_str() {
        "Some" if call.args.len() == 1 => {
            let inner_hint = match expected {
                Some(RustType::Option(t)) => Some((**t).clone()),
                _ => match &ctx.ret_type {
                    RustType::Option(t) => Some((**t).clone()),
                    _ => None,
                },
            };
            let val = ctx.lower_rust_expr(&call.args[0], inner_hint.as_ref())?;
            let inner_ty = inner_hint.unwrap_or_else(|| val.rust_type());
            Ok(SmtVal::Option {
                inner_ty,
                is_some: "true".to_string(),
                value: Box::new(val),
            })
        }
        "Ok" if call.args.len() == 1 => {
            let (ok_ty, err_ty) = match expected.unwrap_or(&ctx.ret_type) {
                RustType::Result(o, e) => ((**o).clone(), (**e).clone()),
                _ => return Err("cannot infer `Result` types for `Ok(...)`".to_string()),
            };
            let ok_val = ctx.lower_rust_expr(&call.args[0], Some(&ok_ty))?;
            Ok(SmtVal::Result {
                is_ok: "true".to_string(),
                ok: Box::new(ok_val),
                err: Box::new(err_ty.default_smt_val(ctx.overflow)),
                ok_ty,
                err_ty,
            })
        }
        "Err" if call.args.len() == 1 => {
            let (ok_ty, err_ty) = match expected.unwrap_or(&ctx.ret_type) {
                RustType::Result(o, e) => ((**o).clone(), (**e).clone()),
                _ => return Err("cannot infer `Result` types for `Err(...)`".to_string()),
            };
            let err_val = ctx.lower_rust_expr(&call.args[0], Some(&err_ty))?;
            Ok(SmtVal::Result {
                is_ok: "false".to_string(),
                ok: Box::new(ok_ty.default_smt_val(ctx.overflow)),
                err: Box::new(err_val),
                ok_ty,
                err_ty,
            })
        }
        _ => Err(format!(
            "unsupported call '{name}(...)' in SMT lowering (fail-closed)"
        )),
    }
}

/// Lowers range `.contains(&x)`, integer methods, `Option` methods, and `Result` methods.
pub fn lower_method_call(
    ctx: &mut LowerCtx<'_>,
    mc: &ExprMethodCall,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let method = mc.method.to_string();
    if method == "contains"
        && mc.args.len() == 1
        && let Some(range) = unwrap_range_expr(&mc.receiver)
    {
        return lower_range_contains(ctx, range, &mc.args[0]);
    }
    let recv = ctx.lower_rust_expr(&mc.receiver, expected)?;
    match recv {
        SmtVal::Scalar {
            ty: RustType::Int(kind),
            expr: lhs,
        } => lower_int_method_call(ctx, &method, kind, &lhs, &mc.args),
        SmtVal::Option {
            inner_ty,
            is_some,
            value,
        } => match method.as_str() {
            "is_some" => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: is_some,
            }),
            "is_none" => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("(not {is_some})"),
            }),
            "unwrap" | "expect" => {
                if ctx.panic_mode == PanicMode::Forbid {
                    push_obligation(
                        &mut ctx.obligations,
                        &ctx.path_cond,
                        format!("Option::{method}() panic-freedom (must be Some)"),
                        is_some,
                    );
                }
                Ok(*value)
            }
            "unwrap_or" if mc.args.len() == 1 => {
                let def = ctx.lower_rust_expr(&mc.args[0], Some(&inner_ty))?;
                SmtVal::ite(&is_some, &value, &def)
            }
            _ => Err(format!("unsupported Option method '.{method}()'")),
        },
        SmtVal::Result {
            ok_ty, is_ok, ok, ..
        } => match method.as_str() {
            "is_ok" => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: is_ok,
            }),
            "is_err" => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("(not {is_ok})"),
            }),
            "unwrap" | "expect" => {
                if ctx.panic_mode == PanicMode::Forbid {
                    push_obligation(
                        &mut ctx.obligations,
                        &ctx.path_cond,
                        format!("Result::{method}() panic-freedom (must be Ok)"),
                        is_ok,
                    );
                }
                Ok(*ok)
            }
            "unwrap_or" if mc.args.len() == 1 => {
                let def = ctx.lower_rust_expr(&mc.args[0], Some(&ok_ty))?;
                SmtVal::ite(&is_ok, &ok, &def)
            }
            _ => Err(format!("unsupported Result method '.{method}()'")),
        },
        _ => Err(format!(
            "unsupported method call '.{method}()' (fail-closed)"
        )),
    }
}

fn unwrap_range_expr(expr: &Expr) -> Option<&syn::ExprRange> {
    match expr {
        Expr::Range(r) => Some(r),
        Expr::Paren(p) => unwrap_range_expr(&p.expr),
        Expr::Group(g) => unwrap_range_expr(&g.expr),
        _ => None,
    }
}

fn lower_range_contains(
    ctx: &mut LowerCtx<'_>,
    range: &syn::ExprRange,
    arg: &Expr,
) -> Result<SmtVal, String> {
    let val = ctx.lower_rust_expr(arg, None)?;
    let (RustType::Int(kind), v_smt) = val.as_scalar()? else {
        return Err("Range::contains() requires an integer argument".to_string());
    };
    let kind = *kind;
    let v_smt = v_smt.to_string();
    let mut parts = Vec::new();
    if let Some(start) = &range.start {
        let lo_val = ctx.lower_rust_expr(start, Some(&RustType::Int(kind)))?;
        let (_, lo) = lo_val.as_scalar()?;
        let cmp = crate::smt::ops::emit_int_cmp(">=", kind, &v_smt, lo, ctx.overflow)?;
        let (_, s) = cmp.as_scalar()?;
        parts.push(s.to_string());
    }
    if let Some(end) = &range.end {
        let hi_val = ctx.lower_rust_expr(end, Some(&RustType::Int(kind)))?;
        let (_, hi) = hi_val.as_scalar()?;
        let op = match range.limits {
            syn::RangeLimits::Closed(_) => "<=",
            syn::RangeLimits::HalfOpen(_) => "<",
        };
        let cmp = crate::smt::ops::emit_int_cmp(op, kind, &v_smt, hi, ctx.overflow)?;
        let (_, s) = cmp.as_scalar()?;
        parts.push(s.to_string());
    }
    let expr = match parts.len() {
        0 => "true".to_string(),
        1 => parts.remove(0),
        _ => format!("(and {})", parts.join(" ")),
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    })
}

fn lower_int_method_call(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    kind: crate::smt::types::IntKind,
    lhs: &str,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    if method == "unsigned_abs" && args.is_empty() && kind.signed {
        let unsigned = crate::smt::types::IntKind {
            signed: false,
            bits: kind.bits,
        };
        let expr = if crate::smt::types::is_bv_mode(ctx.overflow) {
            let zero = kind.smt_literal(0, ctx.overflow);
            format!("(ite (bvsge {lhs} {zero}) {lhs} (bvneg {lhs}))")
        } else {
            format!("(ite (>= {lhs} 0) {lhs} (- {lhs}))")
        };
        return Ok(SmtVal::Scalar {
            ty: RustType::Int(unsigned),
            expr,
        });
    }
    if method == "clamp" && args.len() == 2 {
        let lo_val = ctx.lower_rust_expr(&args[0], Some(&RustType::Int(kind)))?;
        let hi_val = ctx.lower_rust_expr(&args[1], Some(&RustType::Int(kind)))?;
        let (_, lo) = lo_val.as_scalar()?;
        let (_, hi) = hi_val.as_scalar()?;
        let lo_le_hi = crate::smt::ops::emit_int_cmp("<=", kind, lo, hi, ctx.overflow)?;
        if ctx.panic_mode == PanicMode::Forbid {
            let (_, check_smt) = lo_le_hi.as_scalar()?;
            push_obligation(
                &mut ctx.obligations,
                &ctx.path_cond,
                "Ord::clamp() panic-freedom (min <= max)",
                check_smt.to_string(),
            );
        }
        let lt_lo = crate::smt::ops::emit_int_cmp("<", kind, lhs, lo, ctx.overflow)?;
        let gt_hi = crate::smt::ops::emit_int_cmp(">", kind, lhs, hi, ctx.overflow)?;
        let (_, lt_smt) = lt_lo.as_scalar()?;
        let (_, gt_smt) = gt_hi.as_scalar()?;
        return Ok(SmtVal::Scalar {
            ty: RustType::Int(kind),
            expr: format!("(ite {lt_smt} {lo} (ite {gt_smt} {hi} {lhs}))"),
        });
    }
    if args.len() == 1 {
        let rhs_val = ctx.lower_rust_expr(&args[0], Some(&RustType::Int(kind)))?;
        let (_, rhs) = rhs_val.as_scalar()?;
        return emit_int_method(method, kind, lhs, rhs, ctx.overflow);
    }
    Err(format!(
        "unsupported integer method '.{method}()' (fail-closed)"
    ))
}

/// Lowers a compound struct field update (`self.count += delta`, `-=`, `*=`).
pub fn lower_compound_assign(
    ctx: &mut LowerCtx<'_>,
    op: &str,
    left: &Expr,
    right: &Expr,
) -> Result<SmtVal, String> {
    if let Expr::Field(f) = left
        && let Expr::Path(p) = &*f.base
        && let Some(var_ident) = p.path.get_ident()
    {
        let var_name = var_ident.to_string();
        let fname = match &f.member {
            syn::Member::Named(id) => id.to_string(),
            syn::Member::Unnamed(idx) => idx.index.to_string(),
        };
        let lhs_val = match ctx.env.get(&var_name) {
            Some(SmtVal::Struct { fields, .. }) => fields
                .get(&fname)
                .cloned()
                .ok_or_else(|| format!("unknown field '.{fname}'"))?,
            _ => return Err("compound assignment on non-struct target".to_string()),
        };
        let (RustType::Int(kind), l_smt) = lhs_val.as_scalar()? else {
            return Err("compound assignment on non-integer field".to_string());
        };
        let kind = *kind;
        let l_smt = l_smt.to_string();
        let rhs_val = ctx.lower_rust_expr(right, Some(&RustType::Int(kind)))?;
        let (_, r_smt) = rhs_val.as_scalar()?;
        let updated = emit_int_binop(
            op,
            kind,
            &l_smt,
            r_smt,
            ctx.overflow,
            &ctx.path_cond,
            &mut ctx.obligations,
        )?;
        if let Some(SmtVal::Struct { fields, .. }) = ctx.env.get_mut(&var_name) {
            fields.insert(fname, updated);
            return Ok(SmtVal::Unit);
        }
    }
    Err("unsupported compound assignment target in SMT lowering (fail-closed)".to_string())
}

/// Lowers a struct field mutation (`self.count = ...`).
pub fn lower_assign(ctx: &mut LowerCtx<'_>, assign: &ExprAssign) -> Result<SmtVal, String> {
    if let Expr::Field(f) = &*assign.left
        && let Expr::Path(p) = &*f.base
        && let Some(var_ident) = p.path.get_ident()
    {
        let var_name = var_ident.to_string();
        let fname = match &f.member {
            syn::Member::Named(id) => id.to_string(),
            syn::Member::Unnamed(idx) => idx.index.to_string(),
        };
        let hint = ctx.env.get(&var_name).and_then(|v| match v {
            SmtVal::Struct { fields, .. } => fields.get(&fname).map(SmtVal::rust_type),
            _ => None,
        });
        let new_val = ctx.lower_rust_expr(&assign.right, hint.as_ref())?;
        if let Some(SmtVal::Struct { fields, .. }) = ctx.env.get_mut(&var_name) {
            fields.insert(fname, new_val);
            return Ok(SmtVal::Unit);
        }
    }
    Err("unsupported assignment target in SMT lowering (fail-closed)".to_string())
}

/// Lowers panic/assertion macros into path-sensitive panic-freedom obligations.
pub fn lower_macro(ctx: &mut LowerCtx<'_>, mac: &syn::Macro) -> Result<(), String> {
    let name = mac
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    match name.as_str() {
        "panic" | "unreachable" | "todo" | "unimplemented" => {
            if ctx.panic_mode == PanicMode::Forbid {
                push_obligation(
                    &mut ctx.obligations,
                    &ctx.path_cond,
                    format!("panic-freedom: `{name}!` must be unreachable"),
                    "false".to_string(),
                );
            }
            ctx.terminated = true;
            Ok(())
        }
        "assert" => {
            let cond_expr: Expr = mac
                .parse_body()
                .map_err(|e| format!("failed to parse `assert!` body: {e}"))?;
            let val = ctx.lower_rust_expr(&cond_expr, Some(&RustType::Bool))?;
            let (_, smt) = val.as_scalar()?;
            if ctx.panic_mode == PanicMode::Forbid {
                push_obligation(
                    &mut ctx.obligations,
                    &ctx.path_cond,
                    "panic-freedom: `assert!` must hold",
                    smt.to_string(),
                );
            }
            Ok(())
        }
        _ => Err(format!(
            "unsupported macro `{name}!` in verified core (fail-closed)"
        )),
    }
}
