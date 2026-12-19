//! Integer method call and `Range::contains` lowering with bidirectional `IntKind` inference.

use syn::Expr;

use crate::smt::int_wrap::{
    emit_checked_neg, emit_checked_shift, emit_wrapping_neg, emit_wrapping_shift,
};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::{emit_int_cmp, emit_int_method, push_obligation};
use crate::smt::rust_ops::is_untyped_rust_expr;
use crate::smt::types::{IntKind, RustType, SmtVal, is_bv_mode};
use crate::spec::PanicMode;

/// Returns `true` when `method` is a supported integer method call lowered with bidirectional
/// `IntKind` inference.
pub(crate) fn is_int_method(method: &str) -> bool {
    matches!(
        method,
        "unsigned_abs"
            | "is_ascii_uppercase"
            | "is_ascii_lowercase"
            | "is_ascii_digit"
            | "is_ascii_alphabetic"
            | "is_ascii_alphanumeric"
            | "clamp"
            | "checked_add"
            | "checked_sub"
            | "checked_mul"
            | "checked_div"
            | "checked_rem"
            | "checked_neg"
            | "checked_shl"
            | "checked_shr"
            | "saturating_add"
            | "saturating_sub"
            | "saturating_mul"
            | "wrapping_add"
            | "wrapping_sub"
            | "wrapping_mul"
            | "wrapping_neg"
            | "wrapping_shl"
            | "wrapping_shr"
            | "abs_diff"
    )
}

/// Lowers `(lo..hi).contains(&x)` / `(lo..=hi).contains(&x)` with bidirectional `IntKind`
/// inference across the argument and range bounds and strict matching of all operand kinds.
pub(crate) fn lower_range_contains(
    ctx: &mut LowerCtx<'_>,
    range: &syn::ExprRange,
    arg: &Expr,
) -> Result<SmtVal, String> {
    let (val, lowered_start, lowered_end) = lower_range_arg_with_inference(ctx, range, arg)?;
    let (RustType::Int(kind), v_smt) = val.as_scalar()? else {
        return Err("Range::contains() requires an integer argument".to_string());
    };
    let kind = *kind;
    let v_smt = v_smt.to_string();
    let mut parts = Vec::new();
    if let Some(start) = &range.start {
        let lo = lower_range_bound(ctx, start, lowered_start, kind)?;
        let cmp = emit_int_cmp(">=", kind, &v_smt, &lo, ctx.overflow)?;
        let (_, s) = cmp.as_scalar()?;
        parts.push(s.to_string());
    }
    if let Some(end) = &range.end {
        let hi = lower_range_bound(ctx, end, lowered_end, kind)?;
        let op = match range.limits {
            syn::RangeLimits::Closed(_) => "<=",
            syn::RangeLimits::HalfOpen(_) => "<",
        };
        let cmp = emit_int_cmp(op, kind, &v_smt, &hi, ctx.overflow)?;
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

fn lower_range_arg_with_inference(
    ctx: &mut LowerCtx<'_>,
    range: &syn::ExprRange,
    arg: &Expr,
) -> Result<(SmtVal, Option<SmtVal>, Option<SmtVal>), String> {
    if !is_untyped_rust_expr(arg, &ctx.env, &ctx.constants) {
        return Ok((ctx.lower_rust_expr(arg, None)?, None, None));
    }
    if let Some(start) = &range.start
        && !is_untyped_rust_expr(start, &ctx.env, &ctx.constants)
    {
        let sv = ctx.lower_rust_expr(start, None)?;
        let (RustType::Int(k), _) = sv.as_scalar()? else {
            return Err("Range::contains() requires integer bounds".to_string());
        };
        let k = *k;
        let av = ctx.lower_rust_expr(arg, Some(&RustType::Int(k)))?;
        return Ok((av, Some(sv), None));
    }
    if let Some(end) = &range.end
        && !is_untyped_rust_expr(end, &ctx.env, &ctx.constants)
    {
        let ev = ctx.lower_rust_expr(end, None)?;
        let (RustType::Int(k), _) = ev.as_scalar()? else {
            return Err("Range::contains() requires integer bounds".to_string());
        };
        let k = *k;
        let av = ctx.lower_rust_expr(arg, Some(&RustType::Int(k)))?;
        return Ok((av, None, Some(ev)));
    }
    Ok((ctx.lower_rust_expr(arg, None)?, None, None))
}

fn lower_range_bound(
    ctx: &mut LowerCtx<'_>,
    expr: &Expr,
    prelowered: Option<SmtVal>,
    kind: IntKind,
) -> Result<String, String> {
    let val = match prelowered {
        Some(v) => v,
        None => ctx.lower_rust_expr(expr, Some(&RustType::Int(kind)))?,
    };
    let (RustType::Int(b_kind), smt) = val.as_scalar()? else {
        return Err("Range::contains() requires integer bounds".to_string());
    };
    if *b_kind != kind {
        return Err(format!(
            "mismatched integer types in Range::contains() ({kind:?} vs {b_kind:?})"
        ));
    }
    Ok(smt.to_string())
}

/// Lowers integer methods (`unsigned_abs`, `clamp`, `checked_*`, `saturating_*`, `wrapping_*`,
/// `abs_diff`) with sound receiver/argument `IntKind` inference and strict type matching.
pub(crate) fn lower_int_method_dispatch(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if method == "unsigned_abs" {
        return lower_unsigned_abs(ctx, receiver, args, expected);
    }
    if matches!(
        method,
        "is_ascii_uppercase"
            | "is_ascii_lowercase"
            | "is_ascii_digit"
            | "is_ascii_alphabetic"
            | "is_ascii_alphanumeric"
    ) {
        return lower_u8_ascii_pred(ctx, receiver, args, method);
    }

    let expected_hint = match method {
        "checked_add" | "checked_sub" | "checked_mul" | "checked_div" | "checked_rem"
        | "checked_neg" | "checked_shl" | "checked_shr" => match expected {
            Some(RustType::Option(inner)) if matches!(**inner, RustType::Int(_)) => {
                Some((**inner).clone())
            }
            _ => None,
        },
        "saturating_add" | "saturating_sub" | "saturating_mul" | "wrapping_add"
        | "wrapping_sub" | "wrapping_mul" | "wrapping_neg" | "wrapping_shl" | "wrapping_shr"
        | "clamp" => expected.filter(|t| matches!(t, RustType::Int(_))).cloned(),
        _ => None,
    };

    if matches!(method, "checked_neg" | "wrapping_neg") {
        return lower_unary_int_method(ctx, receiver, args, expected_hint.as_ref(), method);
    }
    if matches!(
        method,
        "checked_shl" | "checked_shr" | "wrapping_shl" | "wrapping_shr"
    ) {
        return lower_shift_int_method(ctx, receiver, args, expected_hint.as_ref(), method);
    }
    if method == "clamp" {
        return lower_clamp(ctx, receiver, args, expected_hint.as_ref());
    }

    if args.len() == 1 {
        let (kind, lhs, arg_smts) =
            lower_int_recv_and_args(ctx, receiver, args, expected_hint.as_ref(), method)?;
        let res = emit_int_method(method, kind, &lhs, &arg_smts[0], ctx.overflow)?;
        if method == "abs_diff"
            && let Some(RustType::Int(exp_k)) = expected
            && res.rust_type() != RustType::Int(*exp_k)
        {
            return Err(format!(
                "mismatched integer type in '.abs_diff()' (expected {exp_k:?}, got {:?})",
                res.rust_type()
            ));
        }
        return Ok(res);
    }

    Err(format!(
        "unsupported integer method '.{method}()' (fail-closed)"
    ))
}

fn lower_unary_int_method(
    ctx: &mut LowerCtx<'_>,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    expected_hint: Option<&RustType>,
    method: &str,
) -> Result<SmtVal, String> {
    if !args.is_empty() {
        return Err(format!("'.{method}()' takes no arguments"));
    }
    let recv = ctx.lower_rust_expr(receiver, expected_hint)?;
    let (RustType::Int(kind), lhs) = recv.as_scalar()? else {
        return Err(format!(
            "unsupported method call '.{method}()' on non-integer (fail-closed)"
        ));
    };
    let kind = *kind;
    if let Some(RustType::Int(exp_k)) = expected_hint
        && *exp_k != kind
    {
        return Err(format!(
            "mismatched integer type in '.{method}()' (expected {exp_k:?}, got {kind:?})"
        ));
    }
    match method {
        "wrapping_neg" => Ok(emit_wrapping_neg(kind, lhs, ctx.overflow)),
        "checked_neg" => Ok(emit_checked_neg(kind, lhs, ctx.overflow)),
        _ => Err(format!("unsupported integer method '.{method}()'")),
    }
}

fn lower_shift_int_method(
    ctx: &mut LowerCtx<'_>,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    expected_hint: Option<&RustType>,
    method: &str,
) -> Result<SmtVal, String> {
    if args.len() != 1 {
        return Err(format!("'.{method}()' requires exactly 1 u32 argument"));
    }
    let recv = ctx.lower_rust_expr(receiver, expected_hint)?;
    let (RustType::Int(kind), lhs) = recv.as_scalar()? else {
        return Err(format!(
            "unsupported method call '.{method}()' on non-integer (fail-closed)"
        ));
    };
    let kind = *kind;
    if let Some(RustType::Int(exp_k)) = expected_hint
        && *exp_k != kind
    {
        return Err(format!(
            "mismatched integer type in '.{method}()' (expected {exp_k:?}, got {kind:?})"
        ));
    }
    let lhs = lhs.to_string();
    let u32_kind = IntKind {
        signed: false,
        bits: 32,
    };
    let rhs_val = ctx.lower_rust_expr(&args[0], Some(&RustType::Int(u32_kind)))?;
    let (RustType::Int(r_kind), rhs) = rhs_val.as_scalar()? else {
        return Err(format!("'.{method}()' shift count must be u32"));
    };
    if *r_kind != u32_kind {
        return Err(format!(
            "'.{method}()' shift count must be u32, got {r_kind:?}"
        ));
    }
    let op = if method.ends_with("shl") { "<<" } else { ">>" };
    if method.starts_with("wrapping_") {
        Ok(emit_wrapping_shift(op, kind, &lhs, rhs, ctx.overflow))
    } else {
        Ok(emit_checked_shift(op, kind, &lhs, rhs, ctx.overflow))
    }
}

fn lower_unsigned_abs(
    ctx: &mut LowerCtx<'_>,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if !args.is_empty() {
        return Err("unsupported integer method '.unsigned_abs()' (fail-closed)".to_string());
    }
    let recv_hint = match expected {
        Some(RustType::Int(k)) if !k.signed => Some(RustType::Int(IntKind {
            signed: true,
            bits: k.bits,
        })),
        _ => None,
    };
    let recv = ctx.lower_rust_expr(receiver, recv_hint.as_ref())?;
    let (RustType::Int(kind), lhs) = recv.as_scalar()? else {
        return Err("unsupported method call '.unsigned_abs()' (fail-closed)".to_string());
    };
    if !kind.signed {
        return Err("'.unsigned_abs()' requires a signed integer receiver".to_string());
    }
    let unsigned = IntKind {
        signed: false,
        bits: kind.bits,
    };
    if let Some(RustType::Int(exp_k)) = expected
        && *exp_k != unsigned
    {
        return Err(format!(
            "mismatched integer type in '.unsigned_abs()' (expected {exp_k:?}, got {unsigned:?})"
        ));
    }
    let expr = if is_bv_mode(ctx.overflow) {
        let zero = kind.smt_literal(0, ctx.overflow);
        format!("(ite (bvsge {lhs} {zero}) {lhs} (bvneg {lhs}))")
    } else {
        format!("(ite (>= {lhs} 0) {lhs} (- {lhs}))")
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Int(unsigned),
        expr,
    })
}

fn lower_clamp(
    ctx: &mut LowerCtx<'_>,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    expected_hint: Option<&RustType>,
) -> Result<SmtVal, String> {
    if args.len() != 2 {
        return Err("unsupported integer method '.clamp()' (fail-closed)".to_string());
    }
    let (kind, lhs, arg_smts) =
        lower_int_recv_and_args(ctx, receiver, args, expected_hint, "clamp")?;
    let lo = &arg_smts[0];
    let hi = &arg_smts[1];
    let lo_le_hi = emit_int_cmp("<=", kind, lo, hi, ctx.overflow)?;
    if ctx.panic_mode == PanicMode::Forbid {
        let (_, check_smt) = lo_le_hi.as_scalar()?;
        push_obligation(
            &mut ctx.obligations,
            &ctx.path_cond,
            "Ord::clamp() panic-freedom (min <= max)",
            check_smt.to_string(),
        );
    }
    let lt_lo = emit_int_cmp("<", kind, &lhs, lo, ctx.overflow)?;
    let gt_hi = emit_int_cmp(">", kind, &lhs, hi, ctx.overflow)?;
    let (_, lt_smt) = lt_lo.as_scalar()?;
    let (_, gt_smt) = gt_hi.as_scalar()?;
    Ok(SmtVal::Scalar {
        ty: RustType::Int(kind),
        expr: format!("(ite {lt_smt} {lo} (ite {gt_smt} {hi} {lhs}))"),
    })
}

fn lower_int_recv_and_args(
    ctx: &mut LowerCtx<'_>,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    expected_hint: Option<&RustType>,
    method: &str,
) -> Result<(IntKind, String, Vec<String>), String> {
    let recv_untyped = is_untyped_rust_expr(receiver, &ctx.env, &ctx.constants);
    let typed_arg_idx = if recv_untyped {
        args.iter()
            .position(|a| !is_untyped_rust_expr(a, &ctx.env, &ctx.constants))
    } else {
        None
    };
    let mut lowered_args: Vec<Option<SmtVal>> = vec![None; args.len()];
    let recv_hint: Option<RustType> = if let Some(idx) = typed_arg_idx {
        let aval = ctx.lower_rust_expr(&args[idx], None)?;
        let (RustType::Int(k), _) = aval.as_scalar()? else {
            return Err(format!(
                "integer method '.{method}()' requires integer arguments"
            ));
        };
        let k = *k;
        lowered_args[idx] = Some(aval);
        Some(RustType::Int(k))
    } else {
        expected_hint.cloned()
    };
    let recv = ctx.lower_rust_expr(receiver, recv_hint.as_ref())?;
    let (RustType::Int(kind), lhs) = recv.as_scalar()? else {
        return Err(format!(
            "unsupported method call '.{method}()' on non-integer (fail-closed)"
        ));
    };
    let kind = *kind;
    if let Some(RustType::Int(exp_k)) = expected_hint
        && *exp_k != kind
    {
        return Err(format!(
            "mismatched integer type in '.{method}()' (expected {exp_k:?}, got {kind:?})"
        ));
    }
    let lhs = lhs.to_string();
    let mut arg_smts = Vec::with_capacity(args.len());
    for (idx, arg) in args.iter().enumerate() {
        let aval = match lowered_args[idx].take() {
            Some(v) => v,
            None => ctx.lower_rust_expr(arg, Some(&RustType::Int(kind)))?,
        };
        let (RustType::Int(akind), asmt) = aval.as_scalar()? else {
            return Err(format!(
                "integer method '.{method}()' requires integer arguments"
            ));
        };
        if *akind != kind {
            return Err(format!(
                "mismatched integer types in '.{method}()' ({kind:?} vs {akind:?})"
            ));
        }
        arg_smts.push(asmt.to_string());
    }
    Ok((kind, lhs, arg_smts))
}

fn lower_u8_ascii_pred(
    ctx: &mut LowerCtx<'_>,
    receiver: &Expr,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    method: &str,
) -> Result<SmtVal, String> {
    if !args.is_empty() {
        return Err(format!("'.{method}()' takes no arguments"));
    }
    let u8_kind = IntKind {
        signed: false,
        bits: 8,
    };
    let rv = ctx.lower_rust_expr(receiver, Some(&RustType::Int(u8_kind)))?;
    let (RustType::Int(k), r_smt) = rv.as_scalar()? else {
        return Err(format!("'.{method}()' requires a u8 receiver"));
    };
    if *k != u8_kind {
        return Err(format!("'.{method}()' requires a u8 receiver, got {k:?}"));
    }
    let range = |lo: i128, hi: i128| -> Result<String, String> {
        let lo_lit = u8_kind.smt_literal(lo, ctx.overflow);
        let hi_lit = u8_kind.smt_literal(hi, ctx.overflow);
        let ge = emit_int_cmp(">=", u8_kind, r_smt, &lo_lit, ctx.overflow)?;
        let le = emit_int_cmp("<=", u8_kind, r_smt, &hi_lit, ctx.overflow)?;
        Ok(format!("(and {} {})", ge.as_scalar()?.1, le.as_scalar()?.1))
    };
    let expr = match method {
        "is_ascii_uppercase" => range(65, 90)?,
        "is_ascii_lowercase" => range(97, 122)?,
        "is_ascii_digit" => range(48, 57)?,
        "is_ascii_alphabetic" => format!("(or {} {})", range(65, 90)?, range(97, 122)?),
        "is_ascii_alphanumeric" => format!(
            "(or {} {} {})",
            range(48, 57)?,
            range(65, 90)?,
            range(97, 122)?
        ),
        _ => return Err(format!("unsupported ASCII predicate '.{method}()'")),
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    })
}
