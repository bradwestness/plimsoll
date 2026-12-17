//! Unary and binary Rust `syn::Expr` lowering with bidirectional integer type inference.

use std::collections::BTreeMap;

use syn::{BinOp as SynBinOp, Expr, Lit, UnOp};

use crate::smt::calls;
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_int_binop, emit_int_cmp, push_obligation};
use crate::smt::types::{RustType, SmtVal, is_bv_mode};
use crate::spec::OverflowMode;

/// Lowers a Rust unary operator expression (`!`, `-`).
pub(crate) fn lower_unary(
    ctx: &mut LowerCtx<'_>,
    u: &syn::ExprUnary,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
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

/// Lowers a Rust binary operator expression with short-circuit path narrowing, bidirectional
/// type inference for unsuffixed literals/constants, and strict operand `IntKind` matching.
pub(crate) fn lower_binary(
    ctx: &mut LowerCtx<'_>,
    b: &syn::ExprBinary,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if let Some(op) = match b.op {
        SynBinOp::AddAssign(_) => Some("+"),
        SynBinOp::SubAssign(_) => Some("-"),
        SynBinOp::MulAssign(_) => Some("*"),
        _ => None,
    } {
        return calls::lower_compound_assign(ctx, op, &b.left, &b.right);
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
                SynBinOp::Shl(_) => "<<",
                SynBinOp::Shr(_) => ">>",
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

fn lower_logical_binary(ctx: &mut LowerCtx<'_>, b: &syn::ExprBinary) -> Result<SmtVal, String> {
    let lhs = ctx.lower_rust_expr(&b.left, Some(&RustType::Bool))?;
    let (_, l_smt) = lhs.as_scalar()?;
    let l_smt = l_smt.to_string();
    let saved = ctx.path_cond.clone();
    ctx.path_cond = if matches!(b.op, SynBinOp::And(_)) {
        ctx.and_path(&l_smt)
    } else {
        ctx.and_path(&format!("(not {l_smt})"))
    };
    let rhs = ctx.lower_rust_expr(&b.right, Some(&RustType::Bool))?;
    ctx.path_cond = saved;
    let (_, r_smt) = rhs.as_scalar()?;
    let op = if matches!(b.op, SynBinOp::And(_)) {
        "and"
    } else {
        "or"
    };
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
