//! Lowering of VerifiedMark [`ContractExpr`] expressions into [`SmtVal`].

use std::collections::BTreeMap;

use crate::smt::expr::{BinOp, ContractExpr, UnaryOp};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_int_binop, emit_int_cmp};
use crate::smt::types::{RustType, infer_int_kind, is_bv_mode};
use crate::smt::value::SmtVal;
use crate::spec::OverflowMode;

/// Lowers a parsed VerifiedMark [`ContractExpr`] into an [`SmtVal`].
pub fn lower_contract(
    ctx: &LowerCtx<'_>,
    expr: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    match expr {
        ContractExpr::Bool(b) => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: if *b { "true" } else { "false" }.to_string(),
        }),
        ContractExpr::Int(v) => {
            let kind = infer_int_kind("", expected);
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: kind.smt_literal(*v, ctx.overflow),
            })
        }
        ContractExpr::Ident(name) => lower_contract_ident(ctx, name, env, expected),
        ContractExpr::Field { base, field } => {
            let bval = lower_contract(ctx, base, env, None)?;
            match bval {
                SmtVal::Struct { fields, .. } => fields
                    .get(field)
                    .cloned()
                    .ok_or_else(|| format!("unknown field '.{field}' in contract")),
                _ => Err(format!("field '.{field}' on non-struct in contract")),
            }
        }
        ContractExpr::Call { name, args } => lower_contract_call(ctx, name, args, env, expected),
        ContractExpr::Unary { op, expr } => {
            let inner = lower_contract(ctx, expr, env, expected)?;
            let (ty, smt) = inner.as_scalar()?;
            match op {
                UnaryOp::Not => Ok(SmtVal::Scalar {
                    ty: RustType::Bool,
                    expr: format!("(not {smt})"),
                }),
                UnaryOp::Neg => match ty {
                    RustType::Int(kind) => Ok(SmtVal::Scalar {
                        ty: RustType::Int(*kind),
                        expr: if is_bv_mode(ctx.overflow) {
                            format!("(bvneg {smt})")
                        } else {
                            format!("(- {smt})")
                        },
                    }),
                    _ => Err("unary `-` on non-integer in contract".to_string()),
                },
            }
        }
        ContractExpr::IsVariant {
            expr,
            negated,
            variant,
        } => {
            let target = lower_contract(ctx, expr, env, None)?;
            let raw = match (&target, variant.as_str()) {
                (SmtVal::Option { is_some, .. }, "Some") => is_some.clone(),
                (SmtVal::Option { is_some, .. }, "None") => format!("(not {is_some})"),
                (SmtVal::Result { is_ok, .. }, "Ok") => is_ok.clone(),
                (SmtVal::Result { is_ok, .. }, "Err") => format!("(not {is_ok})"),
                _ => {
                    let ev = ctx
                        .resolve_enum_variant(variant)
                        .ok_or_else(|| format!("unknown variant '{variant}' in 'is' check"))?;
                    SmtVal::eq_smt(&target, &ev)?
                }
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: if *negated {
                    format!("(not {raw})")
                } else {
                    raw
                },
            })
        }
        ContractExpr::IfThenElse {
            cond,
            then_expr,
            else_expr,
        } => {
            let c = lower_contract(ctx, cond, env, Some(&RustType::Bool))?;
            let (_, c_smt) = c.as_scalar()?;
            let t = lower_contract(ctx, then_expr, env, expected)?;
            let e = lower_contract(ctx, else_expr, env, expected)?;
            SmtVal::ite(c_smt, &t, &e)
        }
        ContractExpr::Binary { op, lhs, rhs } => {
            lower_contract_binop(ctx, *op, lhs, rhs, env, expected)
        }
    }
}

fn lower_contract_ident(
    ctx: &LowerCtx<'_>,
    name: &str,
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if name == "None" {
        let inner = match expected {
            Some(RustType::Option(t)) => (**t).clone(),
            _ => match &ctx.ret_type {
                RustType::Option(t) => (**t).clone(),
                _ => return Err("cannot infer type of `None` in contract".to_string()),
            },
        };
        return Ok(SmtVal::Option {
            is_some: "false".to_string(),
            value: Box::new(inner.default_smt_val(ctx.overflow)),
            inner_ty: inner,
        });
    }
    if let Some(v) = env.get(name) {
        return Ok(v.clone());
    }
    if let Some(&cval) = ctx.constants.get(name) {
        let kind = infer_int_kind("", expected);
        return Ok(SmtVal::Scalar {
            ty: RustType::Int(kind),
            expr: kind.smt_literal(cval, ctx.overflow),
        });
    }
    if let Some(ev) = ctx.resolve_enum_variant(name) {
        return Ok(ev);
    }
    Err(format!(
        "unknown identifier '{name}' in contract expression"
    ))
}

fn lower_contract_call(
    ctx: &LowerCtx<'_>,
    name: &str,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    match name {
        "old" if args.len() == 1 => lower_contract(ctx, &args[0], &ctx.old_env, expected),
        "Some" if args.len() == 1 => {
            let inner_hint = match expected {
                Some(RustType::Option(t)) => Some((**t).clone()),
                _ => match &ctx.ret_type {
                    RustType::Option(t) => Some((**t).clone()),
                    _ => None,
                },
            };
            let val = lower_contract(ctx, &args[0], env, inner_hint.as_ref())?;
            let inner_ty = inner_hint.unwrap_or_else(|| val.rust_type());
            Ok(SmtVal::Option {
                inner_ty,
                is_some: "true".to_string(),
                value: Box::new(val),
            })
        }
        "Ok" if args.len() == 1 => {
            let (ok_ty, err_ty) = match expected.unwrap_or(&ctx.ret_type) {
                RustType::Result(o, e) => ((**o).clone(), (**e).clone()),
                _ => return Err("cannot infer `Result` type for `Ok(...)` in contract".to_string()),
            };
            let ok = lower_contract(ctx, &args[0], env, Some(&ok_ty))?;
            Ok(SmtVal::Result {
                is_ok: "true".to_string(),
                ok: Box::new(ok),
                err: Box::new(err_ty.default_smt_val(ctx.overflow)),
                ok_ty,
                err_ty,
            })
        }
        "Err" if args.len() == 1 => {
            let (ok_ty, err_ty) = match expected.unwrap_or(&ctx.ret_type) {
                RustType::Result(o, e) => ((**o).clone(), (**e).clone()),
                _ => {
                    return Err("cannot infer `Result` type for `Err(...)` in contract".to_string());
                }
            };
            let err = lower_contract(ctx, &args[0], env, Some(&err_ty))?;
            Ok(SmtVal::Result {
                is_ok: "false".to_string(),
                ok: Box::new(ok_ty.default_smt_val(ctx.overflow)),
                err: Box::new(err),
                ok_ty,
                err_ty,
            })
        }
        "unwrap" if args.len() == 1 => match lower_contract(ctx, &args[0], env, None)? {
            SmtVal::Option { value, .. } => Ok(*value),
            SmtVal::Result { ok, .. } => Ok(*ok),
            _ => Err("`unwrap(...)` requires Option or Result in contract".to_string()),
        },
        "unwrap_or" if args.len() == 2 => match lower_contract(ctx, &args[0], env, None)? {
            SmtVal::Option {
                inner_ty,
                is_some,
                value,
            } => {
                let def = lower_contract(ctx, &args[1], env, Some(&inner_ty))?;
                SmtVal::ite(&is_some, &value, &def)
            }
            SmtVal::Result {
                ok_ty, is_ok, ok, ..
            } => {
                let def = lower_contract(ctx, &args[1], env, Some(&ok_ty))?;
                SmtVal::ite(&is_ok, &ok, &def)
            }
            _ => Err("`unwrap_or(...)` requires Option or Result in contract".to_string()),
        },
        _ => Err(format!("unsupported contract function '{name}'")),
    }
}

fn lower_contract_binop(
    ctx: &LowerCtx<'_>,
    op: BinOp,
    lhs: &ContractExpr,
    rhs: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if matches!(op, BinOp::And | BinOp::Or | BinOp::Implies) {
        let l = lower_contract(ctx, lhs, env, Some(&RustType::Bool))?;
        let r = lower_contract(ctx, rhs, env, Some(&RustType::Bool))?;
        let (_, ls) = l.as_scalar()?;
        let (_, rs) = r.as_scalar()?;
        let smt_op = match op {
            BinOp::And => "and",
            BinOp::Or => "or",
            _ => "=>",
        };
        return Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("({smt_op} {ls} {rs})"),
        });
    }
    let l = lower_contract(ctx, lhs, env, expected)?;
    let rhs_hint = Some(l.rust_type());
    let r = lower_contract(ctx, rhs, env, rhs_hint.as_ref())?;
    match op {
        BinOp::Eq => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: SmtVal::eq_smt(&l, &r)?,
        }),
        BinOp::Ne => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(not {})", SmtVal::eq_smt(&l, &r)?),
        }),
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let (RustType::Int(kind), ls) = l.as_scalar()? else {
                return Err("ordering on non-integer in contract".to_string());
            };
            let (_, rs) = r.as_scalar()?;
            let s = match op {
                BinOp::Lt => "<",
                BinOp::Le => "<=",
                BinOp::Gt => ">",
                _ => ">=",
            };
            emit_int_cmp(s, *kind, ls, rs, ctx.overflow)
        }
        _ => {
            let (RustType::Int(kind), ls) = l.as_scalar()? else {
                return Err("arithmetic on non-integer in contract".to_string());
            };
            let (_, rs) = r.as_scalar()?;
            let s = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Rem => "%",
                BinOp::BitAnd => "&",
                BinOp::BitOr => "|",
                BinOp::BitXor => "^",
                BinOp::Shl => "<<",
                BinOp::Shr => ">>",
                _ => unreachable!(),
            };
            let mut ignored = Vec::new();
            let mode = if is_bv_mode(ctx.overflow) {
                ctx.overflow
            } else {
                OverflowMode::Unbounded
            };
            emit_int_binop(s, *kind, ls, rs, mode, "true", &mut ignored)
        }
    }
}
