//! Unary and binary Rust `syn::Expr` lowering with bidirectional integer type inference.

use std::collections::BTreeMap;

use syn::{BinOp as SynBinOp, Expr, Lit, UnOp};

use crate::smt::int_wrap::emit_plain_shift;
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_int_binop, emit_int_cmp, push_obligation};
use crate::smt::pattern::conjoin;
use crate::smt::structs;
use crate::smt::types::{RustType, SmtVal, infer_int_kind, is_bv_mode};
use crate::smt::value::validate_int_literal;
use crate::spec::OverflowMode;

/// Lowers a Rust unary operator expression (`!`, `-`).
pub(crate) fn lower_unary(
    ctx: &mut LowerCtx<'_>,
    u: &syn::ExprUnary,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if matches!(u.op, UnOp::Deref(_)) {
        return ctx.lower_rust_expr(&u.expr, expected);
    }
    if matches!(u.op, UnOp::Neg(_))
        && let Some(neg_lit) = try_lower_negated_int_lit(ctx, &u.expr, expected)?
    {
        return Ok(neg_lit);
    }
    let inner = ctx.lower_rust_expr(&u.expr, expected)?;
    let (ty, smt) = inner.as_scalar()?;
    match u.op {
        UnOp::Not(_) => match ty {
            RustType::Bool => Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("(not {smt})"),
            }),
            RustType::Int(kind) if is_bv_mode(ctx.overflow) => Ok(SmtVal::Scalar {
                ty: RustType::Int(*kind),
                expr: format!("(bvnot {smt})"),
            }),
            _ => Err("bitwise `!` on integer requires `- Overflow: bv`".to_string()),
        },
        UnOp::Neg(_) => match ty {
            RustType::Int(kind) if kind.signed => {
                if is_bv_mode(ctx.overflow) {
                    Ok(SmtVal::Scalar {
                        ty: RustType::Int(*kind),
                        expr: format!("(bvneg {smt})"),
                    })
                } else {
                    let expr = format!("(- {smt})");
                    if ctx.overflow == OverflowMode::Checked {
                        push_obligation(
                            &mut ctx.obligations,
                            &ctx.path_cond,
                            "checked unary negation overflow",
                            kind.int_range_assertion(&expr),
                        );
                    }
                    Ok(SmtVal::Scalar {
                        ty: RustType::Int(*kind),
                        expr,
                    })
                }
            }
            _ => Err("unary `-` requires signed integer".to_string()),
        },
        _ => Err("unsupported unary operator (fail-closed)".to_string()),
    }
}

fn compound_assign_op(op: &SynBinOp) -> Option<&'static str> {
    match op {
        SynBinOp::AddAssign(_) => Some("+"),
        SynBinOp::SubAssign(_) => Some("-"),
        SynBinOp::MulAssign(_) => Some("*"),
        SynBinOp::DivAssign(_) => Some("/"),
        SynBinOp::RemAssign(_) => Some("%"),
        SynBinOp::BitAndAssign(_) => Some("&"),
        SynBinOp::BitOrAssign(_) => Some("|"),
        SynBinOp::BitXorAssign(_) => Some("^"),
        _ => None,
    }
}

/// Lowers a Rust binary operator expression with short-circuit path narrowing, bidirectional
/// type inference for unsuffixed literals/constants, and strict operand `IntKind` matching.
pub(crate) fn lower_binary(
    ctx: &mut LowerCtx<'_>,
    b: &syn::ExprBinary,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if let Some(op) = compound_assign_op(&b.op) {
        return structs::lower_compound_assign(ctx, op, &b.left, &b.right);
    }
    if matches!(b.op, SynBinOp::And(_) | SynBinOp::Or(_)) {
        return lower_logical_binary(ctx, b);
    }
    let operand_expected = if matches!(
        b.op,
        SynBinOp::Eq(_)
            | SynBinOp::Ne(_)
            | SynBinOp::Lt(_)
            | SynBinOp::Le(_)
            | SynBinOp::Gt(_)
            | SynBinOp::Ge(_)
    ) {
        None
    } else {
        expected.filter(|t| matches!(t, RustType::Int(_)))
    };
    if matches!(b.op, SynBinOp::Shl(_) | SynBinOp::Shr(_)) {
        return lower_shift_binary(ctx, b, operand_expected);
    }
    let (lhs, rhs) = lower_binary_operands(ctx, &b.left, &b.right, operand_expected)?;
    match b.op {
        SynBinOp::Eq(_) | SynBinOp::Ne(_) => {
            if lhs.rust_type() != rhs.rust_type() {
                return Err(format!(
                    "mismatched operand types in equality ({:?} vs {:?})",
                    lhs.rust_type(),
                    rhs.rust_type()
                ));
            }
            let eq = SmtVal::eq_smt(&lhs, &rhs, ctx.overflow)?;
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: if matches!(b.op, SynBinOp::Ne(_)) {
                    format!("(not {eq})")
                } else {
                    eq
                },
            })
        }
        SynBinOp::Lt(_) | SynBinOp::Le(_) | SynBinOp::Gt(_) | SynBinOp::Ge(_) => {
            let (RustType::Int(l_kind), l_smt) = lhs.as_scalar()? else {
                return Err("ordering comparison on non-integer".to_string());
            };
            let (RustType::Int(r_kind), r_smt) = rhs.as_scalar()? else {
                return Err("ordering comparison on non-integer".to_string());
            };
            if l_kind != r_kind {
                return Err(format!(
                    "mismatched integer operand types in comparison ({l_kind:?} vs {r_kind:?})"
                ));
            }
            let op = match b.op {
                SynBinOp::Lt(_) => "<",
                SynBinOp::Le(_) => "<=",
                SynBinOp::Gt(_) => ">",
                _ => ">=",
            };
            emit_int_cmp(op, *l_kind, l_smt, r_smt, ctx.overflow)
        }
        _ => {
            let (RustType::Int(l_kind), l_smt) = lhs.as_scalar()? else {
                return Err("arithmetic/bitwise op on non-integer".to_string());
            };
            let (RustType::Int(r_kind), r_smt) = rhs.as_scalar()? else {
                return Err("arithmetic/bitwise op on non-integer".to_string());
            };
            if l_kind != r_kind {
                return Err(format!(
                    "mismatched integer operand types in binary op ({l_kind:?} vs {r_kind:?})"
                ));
            }
            let op = match b.op {
                SynBinOp::Add(_) => "+",
                SynBinOp::Sub(_) => "-",
                SynBinOp::Mul(_) => "*",
                SynBinOp::Div(_) => "/",
                SynBinOp::Rem(_) => "%",
                SynBinOp::BitAnd(_) => "&",
                SynBinOp::BitOr(_) => "|",
                SynBinOp::BitXor(_) => "^",
                _ => return Err("unsupported binary operator (fail-closed)".to_string()),
            };
            emit_int_binop(
                op,
                *l_kind,
                l_smt,
                r_smt,
                ctx.overflow,
                &ctx.path_cond,
                &mut ctx.obligations,
            )
        }
    }
}

fn lower_shift_binary(
    ctx: &mut LowerCtx<'_>,
    b: &syn::ExprBinary,
    operand_expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let lhs = ctx.lower_rust_expr(&b.left, operand_expected)?;
    let rhs = if is_untyped_rust_expr(&b.right, &ctx.env, &ctx.constants) {
        let rhs_hint = lhs.rust_type();
        ctx.lower_rust_expr(&b.right, Some(&rhs_hint))?
    } else {
        ctx.lower_rust_expr(&b.right, None)?
    };
    let (RustType::Int(l_kind), l_smt) = lhs.as_scalar()? else {
        return Err("shift op on non-integer".to_string());
    };
    let (RustType::Int(r_kind), r_smt) = rhs.as_scalar()? else {
        return Err("shift count must be an integer".to_string());
    };
    let op_str = if matches!(b.op, SynBinOp::Shl(_)) {
        "<<"
    } else {
        ">>"
    };
    Ok(emit_plain_shift(
        op_str,
        *l_kind,
        *r_kind,
        l_smt,
        r_smt,
        ctx.overflow,
        &ctx.path_cond,
        &mut ctx.obligations,
    ))
}

fn try_lower_negated_int_lit(
    ctx: &LowerCtx<'_>,
    expr: &Expr,
    expected: Option<&RustType>,
) -> Result<Option<SmtVal>, String> {
    let mut cur = expr;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            _ => break,
        }
    }
    let Expr::Lit(syn::ExprLit {
        lit: Lit::Int(i), ..
    }) = cur
    else {
        return Ok(None);
    };
    let val: i128 = format!("-{}", i.base10_digits())
        .parse()
        .map_err(|e| format!("invalid negated integer literal: {e}"))?;
    let kind = infer_int_kind(i.suffix(), expected, ctx.ptr_bits);
    if !kind.signed {
        return Err("unary `-` requires signed integer".to_string());
    }
    if !i.suffix().is_empty() || expected.is_some() || is_bv_mode(ctx.overflow) {
        validate_int_literal(kind, val)?;
    }
    Ok(Some(SmtVal::Scalar {
        ty: RustType::Int(kind),
        expr: kind.smt_literal(val, ctx.overflow),
    }))
}

fn lower_logical_binary(ctx: &mut LowerCtx<'_>, b: &syn::ExprBinary) -> Result<SmtVal, String> {
    let is_and = matches!(b.op, SynBinOp::And(_));
    let lhs = ctx.lower_rust_expr(&b.left, Some(&RustType::Bool))?;
    if ctx.terminated {
        return Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: "false".to_string(),
        });
    }
    let (RustType::Bool, l_smt) = lhs.as_scalar()? else {
        return Err("logical operator requires `bool` operands".to_string());
    };
    let l_smt = l_smt.to_string();
    let rhs_cond = if is_and {
        l_smt.clone()
    } else {
        format!("(not {l_smt})")
    };

    let saved_path = ctx.path_cond.clone();
    let saved_env = ctx.env.clone();
    let rhs_entry_path = ctx.and_path(&rhs_cond);
    ctx.path_cond.clone_from(&rhs_entry_path);
    ctx.terminated = false;

    let rhs = ctx.lower_rust_expr(&b.right, Some(&RustType::Bool))?;
    let rhs_term = ctx.terminated;
    let rhs_post_path = ctx.path_cond.clone();
    let rhs_env = ctx.env.clone();

    ctx.terminated = false;
    if rhs_term {
        ctx.env = saved_env;
        ctx.path_cond = conjoin(&saved_path, &format!("(not {rhs_cond})"));
        return Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: if is_and { "false" } else { "true" }.to_string(),
        });
    }

    let (RustType::Bool, r_smt) = rhs.as_scalar()? else {
        return Err("logical operator requires `bool` operands".to_string());
    };
    let r_smt = r_smt.to_string();

    ctx.path_cond = if rhs_post_path == rhs_entry_path {
        saved_path
    } else {
        conjoin(&saved_path, &format!("(=> {rhs_cond} {rhs_post_path})"))
    };

    let mut merged_env = BTreeMap::new();
    for (k, sv) in &saved_env {
        if let Some(rv) = rhs_env.get(k) {
            let merged = if rv == sv {
                sv.clone()
            } else {
                SmtVal::ite(&rhs_cond, rv, sv, ctx.overflow)?
            };
            merged_env.insert(k.clone(), merged);
        } else {
            merged_env.insert(k.clone(), sv.clone());
        }
    }
    ctx.env = merged_env;

    let op = if is_and { "and" } else { "or" };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr: format!("({op} {l_smt} {r_smt})"),
    })
}

fn lower_binary_operands(
    ctx: &mut LowerCtx<'_>,
    left: &Expr,
    right: &Expr,
    operand_expected: Option<&RustType>,
) -> Result<(SmtVal, SmtVal), String> {
    if operand_expected.is_none()
        && is_untyped_rust_expr(left, &ctx.env, &ctx.constants)
        && !is_untyped_rust_expr(right, &ctx.env, &ctx.constants)
    {
        let r = ctx.lower_rust_expr(right, None)?;
        let lhs_hint = r.rust_type();
        let l = ctx.lower_rust_expr(left, Some(&lhs_hint))?;
        Ok((l, r))
    } else {
        let l = ctx.lower_rust_expr(left, operand_expected)?;
        let rhs_hint = l.rust_type();
        let r = ctx.lower_rust_expr(right, Some(&rhs_hint))?;
        Ok((l, r))
    }
}

/// Returns `true` when `expr` has no concrete Rust type of its own and should inherit a type
/// hint from the opposite operand of a binary expression (e.g. unsuffixed int literals, `None`,
/// or untyped spec constants).
pub(crate) fn is_untyped_rust_expr(
    expr: &Expr,
    env: &BTreeMap<String, SmtVal>,
    constants: &BTreeMap<String, i128>,
) -> bool {
    match expr {
        Expr::Paren(p) => is_untyped_rust_expr(&p.expr, env, constants),
        Expr::Group(g) => is_untyped_rust_expr(&g.expr, env, constants),
        Expr::Reference(r) => is_untyped_rust_expr(&r.expr, env, constants),
        Expr::Lit(l) => matches!(&l.lit, Lit::Int(i) if i.suffix().is_empty()),
        Expr::Unary(u) if matches!(u.op, UnOp::Neg(_) | UnOp::Not(_)) => {
            is_untyped_rust_expr(&u.expr, env, constants)
        }
        Expr::Binary(b)
            if matches!(
                b.op,
                SynBinOp::Add(_)
                    | SynBinOp::Sub(_)
                    | SynBinOp::Mul(_)
                    | SynBinOp::Div(_)
                    | SynBinOp::Rem(_)
                    | SynBinOp::BitAnd(_)
                    | SynBinOp::BitOr(_)
                    | SynBinOp::BitXor(_)
                    | SynBinOp::Shl(_)
                    | SynBinOp::Shr(_)
            ) =>
        {
            is_untyped_rust_expr(&b.left, env, constants)
                && is_untyped_rust_expr(&b.right, env, constants)
        }
        Expr::Path(p) => {
            let joined = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            joined == "None" || (!env.contains_key(&joined) && constants.contains_key(&joined))
        }
        Expr::Call(c) if c.args.len() == 1 => {
            let Expr::Path(ep) = &*c.func else {
                return false;
            };
            let name = ep
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            matches!(name.as_str(), "Ok" | "Err")
                || (name == "Some" && is_untyped_rust_expr(&c.args[0], env, constants))
        }
        _ => false,
    }
}
