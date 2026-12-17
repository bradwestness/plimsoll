//! Function call, method call, assignment, and macro lowering for Rust SMT verification.

use syn::{Expr, ExprAssign, ExprCall, ExprLit, ExprMethodCall, Lit};

use crate::smt::int_methods::{is_int_method, lower_int_method_dispatch, lower_range_contains};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_int_binop, push_obligation};
use crate::smt::types::{
    IntKind, RustType, infer_int_kind, is_bv_mode, smt_is_ascii_expr, smt_string_literal,
};
use crate::smt::value::SmtVal;
use crate::spec::PanicMode;

/// Lowers a Rust literal expression (`bool`, integer, or `&str`).
pub fn lower_lit(
    ctx: &LowerCtx<'_>,
    lit: &ExprLit,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    match &lit.lit {
        Lit::Bool(b) => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: if b.value { "true" } else { "false" }.to_string(),
        }),
        Lit::Int(i) => {
            let val: i128 = i
                .base10_parse()
                .map_err(|e| format!("invalid integer literal: {e}"))?;
            let kind = infer_int_kind(i.suffix(), expected);
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: kind.smt_literal(val, ctx.overflow),
            })
        }
        Lit::Str(s) => Ok(SmtVal::Scalar {
            ty: RustType::Str,
            expr: smt_string_literal(&s.value())?,
        }),
        _ => Err("unsupported literal kind in SMT lowering (fail-closed)".to_string()),
    }
}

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
                _ => None,
            };
            let val = ctx.lower_rust_expr(&call.args[0], inner_hint.as_ref())?;
            if let Some(ref exp_inner) = inner_hint
                && val.rust_type() != *exp_inner
            {
                return Err(format!(
                    "mismatched `Some(...)` payload type (expected {exp_inner:?}, got {:?})",
                    val.rust_type()
                ));
            }
            let inner_ty = val.rust_type();
            Ok(SmtVal::Option {
                inner_ty,
                is_some: "true".to_string(),
                value: Box::new(val),
            })
        }
        "Ok" if call.args.len() == 1 => {
            let Some(RustType::Result(o, e)) = expected else {
                return Err("cannot infer `Result` types for `Ok(...)`".to_string());
            };
            let ok_ty = (**o).clone();
            let err_ty = (**e).clone();
            let ok_val = ctx.lower_rust_expr(&call.args[0], Some(&ok_ty))?;
            if ok_val.rust_type() != ok_ty {
                return Err(format!(
                    "mismatched `Ok(...)` payload type (expected {ok_ty:?}, got {:?})",
                    ok_val.rust_type()
                ));
            }
            Ok(SmtVal::Result {
                is_ok: "true".to_string(),
                ok: Box::new(ok_val),
                err: Box::new(err_ty.default_smt_val(ctx.overflow)),
                ok_ty,
                err_ty,
            })
        }
        "Err" if call.args.len() == 1 => {
            let Some(RustType::Result(o, e)) = expected else {
                return Err("cannot infer `Result` types for `Err(...)`".to_string());
            };
            let ok_ty = (**o).clone();
            let err_ty = (**e).clone();
            let err_val = ctx.lower_rust_expr(&call.args[0], Some(&err_ty))?;
            if err_val.rust_type() != err_ty {
                return Err(format!(
                    "mismatched `Err(...)` payload type (expected {err_ty:?}, got {:?})",
                    err_val.rust_type()
                ));
            }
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
    if is_int_method(&method) {
        return lower_int_method_dispatch(ctx, &method, &mc.receiver, &mc.args, expected);
    }
    let recv = ctx.lower_rust_expr(&mc.receiver, None)?;
    match recv {
        SmtVal::Scalar {
            ty: RustType::Str,
            expr: lhs,
        } => lower_str_method_call(ctx, &method, &lhs, &mc.args),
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
                if def.rust_type() != inner_ty {
                    return Err(format!(
                        "mismatched default type in Option::unwrap_or() (expected {inner_ty:?}, got {:?})",
                        def.rust_type()
                    ));
                }
                SmtVal::ite(&is_some, &value, &def, ctx.overflow)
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
                if def.rust_type() != ok_ty {
                    return Err(format!(
                        "mismatched default type in Result::unwrap_or() (expected {ok_ty:?}, got {:?})",
                        def.rust_type()
                    ));
                }
                SmtVal::ite(&is_ok, &ok, &def, ctx.overflow)
            }
            _ => Err(format!("unsupported Result method '.{method}()'")),
        },
        _ => Err(format!(
            "unsupported method call '.{method}()' (fail-closed)"
        )),
    }
}

fn lower_str_method_call(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    lhs: &str,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    match method {
        "is_empty" if args.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(= {lhs} \"\")"),
        }),
        "is_ascii" if args.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: smt_is_ascii_expr(lhs),
        }),
        "len" if args.is_empty() => {
            if is_bv_mode(ctx.overflow) {
                return Err(
                    "str::len() is not supported in bit-vector overflow mode (fail-closed)"
                        .to_string(),
                );
            }
            push_obligation(
                &mut ctx.obligations,
                &ctx.path_cond,
                "str::len() UTF-8 byte-length soundness (requires is_ascii)",
                smt_is_ascii_expr(lhs),
            );
            Ok(SmtVal::Scalar {
                ty: RustType::Int(IntKind {
                    signed: false,
                    bits: ctx.ptr_bits,
                }),
                expr: format!("(str.len {lhs})"),
            })
        }
        "starts_with" | "ends_with" | "contains" if args.len() == 1 => {
            let pat_smt = lower_str_pattern_arg(ctx, &args[0])?;
            let expr = match method {
                "starts_with" => format!("(str.prefixof {pat_smt} {lhs})"),
                "ends_with" => format!("(str.suffixof {pat_smt} {lhs})"),
                _ => format!("(str.contains {lhs} {pat_smt})"),
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            })
        }
        _ => Err(format!(
            "unsupported str method '.{method}()' in SMT lowering (fail-closed)"
        )),
    }
}

fn lower_str_pattern_arg(ctx: &mut LowerCtx<'_>, arg: &Expr) -> Result<String, String> {
    if let Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Char(ch),
        ..
    }) = arg
    {
        let mut buf = [0u8; 4];
        return smt_string_literal(ch.value().encode_utf8(&mut buf));
    }
    let val = ctx.lower_rust_expr(arg, Some(&RustType::Str))?;
    let (RustType::Str, smt) = val.as_scalar()? else {
        return Err("str predicate pattern must be a `&str` or `char` literal".to_string());
    };
    Ok(smt.to_string())
}

fn unwrap_range_expr(expr: &Expr) -> Option<&syn::ExprRange> {
    match expr {
        Expr::Range(r) => Some(r),
        Expr::Paren(p) => unwrap_range_expr(&p.expr),
        Expr::Group(g) => unwrap_range_expr(&g.expr),
        _ => None,
    }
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
        let (RustType::Int(r_kind), r_smt) = rhs_val.as_scalar()? else {
            return Err("compound assignment requires an integer right-hand side".to_string());
        };
        if *r_kind != kind {
            return Err(format!(
                "mismatched integer types in compound assignment ({kind:?} vs {r_kind:?})"
            ));
        }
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
