//! Function call, method call, assignment, and macro lowering for Rust SMT verification.

use std::collections::BTreeMap;

use syn::{Expr, ExprCall, ExprLit, ExprMethodCall, Lit};

use crate::smt::from_conv::lower_from_conversion;
use crate::smt::int_methods::{is_int_method, lower_int_method_dispatch, lower_range_contains};
use crate::smt::lower::LowerCtx;
use crate::smt::modular::lower_verified_fn_call;
use crate::smt::ops::push_obligation;
use crate::smt::payload::{VariantPayloadType, construct_payload_variant, resolve_payload_variant};
use crate::smt::slices::{
    U8_KIND, lower_bytes_method_call, lower_str_method_call, smt_bytes_literal,
};
use crate::smt::types::{RustType, infer_int_kind, is_bv_mode, smt_string_literal};
use crate::smt::value::{SmtVal, same_rust_type, validate_int_literal};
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
            let kind = infer_int_kind(i.suffix(), expected, ctx.ptr_bits);
            if !i.suffix().is_empty() || expected.is_some() || is_bv_mode(ctx.overflow) {
                validate_int_literal(kind, val)?;
            }
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: kind.smt_literal(val, ctx.overflow),
            })
        }
        Lit::Str(s) => Ok(SmtVal::Scalar {
            ty: RustType::Str,
            expr: smt_string_literal(&s.value())?,
        }),
        Lit::ByteStr(bs) => Ok(SmtVal::Scalar {
            ty: RustType::Bytes,
            expr: smt_bytes_literal(&bs.value()),
        }),
        Lit::Byte(b) => Ok(SmtVal::Scalar {
            ty: RustType::Int(U8_KIND),
            expr: U8_KIND.smt_literal(i128::from(b.value()), ctx.overflow),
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
    let joined = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    let resolved_path = if joined == "Self" {
        ctx.self_type.clone().unwrap_or(joined)
    } else if let Some(rest) = joined.strip_prefix("Self::") {
        ctx.self_type
            .as_deref()
            .map_or_else(|| joined.clone(), |st| format!("{st}::{rest}"))
    } else {
        joined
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
                && !same_rust_type(&val.rust_type(), exp_inner)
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
            if !same_rust_type(&ok_val.rust_type(), &ok_ty) {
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
            if !same_rust_type(&err_val.rust_type(), &err_ty) {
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
        "from" if call.args.len() == 1 => {
            lower_explicit_from_call(ctx, &resolved_path, &call.args[0], expected)
        }
        _ => lower_custom_call(ctx, &resolved_path, &name, &call.args),
    }
}

fn lower_explicit_from_call(
    ctx: &mut LowerCtx<'_>,
    resolved_path: &str,
    arg: &Expr,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let target_ty = if let Some(prefix) = resolved_path.strip_suffix("::from") {
        if prefix == "From" || prefix.ends_with("::From") {
            expected
                .cloned()
                .ok_or_else(|| "cannot infer target type for `From::from(...)`".to_string())?
        } else {
            RustType::parse(prefix, ctx.module, ctx.pointer_width())?
        }
    } else {
        expected
            .cloned()
            .ok_or_else(|| "cannot infer target type for `from(...)`".to_string())?
    };
    let src_val = ctx.lower_rust_expr(arg, None)?;
    let src_ty = src_val.rust_type();
    let guard = ctx.path_cond.clone();
    lower_from_conversion(ctx, src_val, &src_ty, &target_ty, &guard)
}

fn lower_custom_call(
    ctx: &mut LowerCtx<'_>,
    resolved_path: &str,
    last_name: &str,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    let ptr_width = ctx.pointer_width();
    if let Some((enum_name, variants, idx)) =
        resolve_payload_variant(ctx.module, ptr_width, resolved_path)?
    {
        let variant = &variants[idx];
        let VariantPayloadType::Tuple(tys) = &variant.payload else {
            return Err(format!(
                "enum variant '{resolved_path}' is not a tuple variant (fail-closed)"
            ));
        };
        if args.len() != tys.len() {
            return Err(format!(
                "wrong number of arguments for '{resolved_path}(...)' (expected {}, got {})",
                tys.len(),
                args.len()
            ));
        }
        let mut active = BTreeMap::new();
        for (i, (arg_expr, fty)) in args.iter().zip(tys.iter()).enumerate() {
            let val = ctx.lower_rust_expr(arg_expr, Some(fty))?;
            if !same_rust_type(&val.rust_type(), fty) {
                return Err(format!(
                    "mismatched payload argument #{i} for '{resolved_path}' (expected {fty:?}, got {:?})",
                    val.rust_type()
                ));
            }
            active.insert(i.to_string(), val);
        }
        return Ok(construct_payload_variant(
            &enum_name,
            &variants,
            idx,
            active,
            ctx.overflow,
        ));
    }

    let struct_key = if ctx.module.structs.contains_key(resolved_path) {
        Some(resolved_path)
    } else if ctx.module.structs.contains_key(last_name) {
        Some(last_name)
    } else {
        None
    };
    if let Some(sname) = struct_key {
        let RustType::Struct { name, fields } = RustType::parse(sname, ctx.module, ptr_width)?
        else {
            return Err(format!("expected struct '{sname}'"));
        };
        if args.len() != fields.len() {
            return Err(format!(
                "wrong number of arguments for tuple struct '{name}' (expected {}, got {})",
                fields.len(),
                args.len()
            ));
        }
        let mut fvals = BTreeMap::new();
        for ((fname, fty), arg_expr) in fields.iter().zip(args.iter()) {
            let val = ctx.lower_rust_expr(arg_expr, Some(fty))?;
            if !same_rust_type(&val.rust_type(), fty) {
                return Err(format!(
                    "mismatched field '{fname}' in '{name}(...)' (expected {fty:?}, got {:?})",
                    val.rust_type()
                ));
            }
            fvals.insert(fname.clone(), val);
        }
        return Ok(SmtVal::Struct {
            name,
            fields: fvals,
        });
    }

    if let Some(val) = lower_verified_fn_call(ctx, resolved_path, last_name, args)? {
        return Ok(val);
    }

    Err(format!(
        "unsupported call '{resolved_path}(...)' in SMT lowering (fail-closed)"
    ))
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
    if method == "into" && mc.args.is_empty() {
        let dst_ty = expected
            .ok_or_else(|| "cannot infer target type for `.into()` (fail-closed)".to_string())?;
        let src_ty = recv.rust_type();
        let guard = ctx.path_cond.clone();
        return lower_from_conversion(ctx, recv, &src_ty, dst_ty, &guard);
    }
    match recv {
        SmtVal::Scalar {
            ty: RustType::Str,
            expr: lhs,
        } => lower_str_method_call(ctx, &method, &lhs, &mc.args),
        SmtVal::Scalar {
            ty: RustType::Bytes,
            expr: lhs,
        } => lower_bytes_method_call(ctx, &method, &lhs, &mc.args),
        SmtVal::Scalar {
            ty: RustType::Seq { elem, .. },
            expr: lhs,
        } => crate::smt::seq::lower_seq_method_call(ctx, &method, &elem, &lhs, &mc.args),
        SmtVal::Option {
            inner_ty,
            is_some,
            value,
        } => lower_option_method(ctx, &method, &inner_ty, is_some, *value, &mc.args),
        SmtVal::Result {
            ok_ty, is_ok, ok, ..
        } => lower_result_method(ctx, &method, &ok_ty, is_ok, *ok, &mc.args),
        _ => Err(format!(
            "unsupported method call '.{method}()' (fail-closed)"
        )),
    }
}

fn lower_option_method(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    inner_ty: &RustType,
    is_some: String,
    value: SmtVal,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    match method {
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
            Ok(value)
        }
        "unwrap_or" if args.len() == 1 => {
            let def = ctx.lower_rust_expr(&args[0], Some(inner_ty))?;
            if !same_rust_type(&def.rust_type(), inner_ty) {
                return Err(format!(
                    "mismatched default type in Option::unwrap_or() (expected {inner_ty:?}, got {:?})",
                    def.rust_type()
                ));
            }
            SmtVal::ite(&is_some, &value, &def, ctx.overflow)
        }
        _ => Err(format!("unsupported Option method '.{method}()'")),
    }
}

fn lower_result_method(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    ok_ty: &RustType,
    is_ok: String,
    ok: SmtVal,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    match method {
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
            Ok(ok)
        }
        "unwrap_or" if args.len() == 1 => {
            let def = ctx.lower_rust_expr(&args[0], Some(ok_ty))?;
            if !same_rust_type(&def.rust_type(), ok_ty) {
                return Err(format!(
                    "mismatched default type in Result::unwrap_or() (expected {ok_ty:?}, got {:?})",
                    def.rust_type()
                ));
            }
            SmtVal::ite(&is_ok, &ok, &def, ctx.overflow)
        }
        _ => Err(format!("unsupported Result method '.{method}()'")),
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
            "unsupported macro `{name}!` in verified module (fail-closed)"
        )),
    }
}
