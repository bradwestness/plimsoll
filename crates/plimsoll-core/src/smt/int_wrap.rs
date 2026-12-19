//! Exact SMT-LIB2 emitters for Rust wrapping arithmetic, checked div/rem/neg/shift,
//! and plain shift-bounds obligations (`profiles/rust.md` §2.1).

use crate::smt::ops::push_obligation;
use crate::smt::types::{IntKind, RustType, SmtVal, is_bv_mode};
use crate::spec::OverflowMode;

fn modulus_str(bits: u32) -> &'static str {
    match bits {
        8 => "256",
        16 => "65536",
        32 => "4294967296",
        128 => "340282366920938463463374607431768211456",
        _ => "18446744073709551616",
    }
}

fn half_modulus_str(bits: u32) -> &'static str {
    match bits {
        8 => "128",
        16 => "32768",
        32 => "2147483648",
        128 => "170141183460469231731687303715884105728",
        _ => "9223372036854775808",
    }
}

/// Wraps an SMT `Int` expression modulo `2^N` into `kind`'s exact two's-complement range.
pub(crate) fn wrap_int_expr(expr: &str, kind: IntKind) -> String {
    let m = modulus_str(kind.bits);
    if kind.signed {
        let h = half_modulus_str(kind.bits);
        format!("(let ((__w (mod {expr} {m}))) (ite (>= __w {h}) (- __w {m}) __w))")
    } else {
        format!("(mod {expr} {m})")
    }
}

/// Emits exact two's-complement `2^k` lookup for `k in 0..bits` in SMT-LIB2 `Int` theory.
fn pow2_ite_var(var: &str, bits: u32) -> String {
    let mut expr = format!("{}", 1u128 << (bits - 1));
    for k in (0..bits - 1).rev() {
        let p = 1u128 << k;
        expr = format!("(ite (= {var} {k}) {p} {expr})");
    }
    expr
}

/// Computes exact Rust `lhs << shift` or `lhs >> shift` in `Int` mode given `0 <= shift < bits`.
fn emit_int_shift_val(op: &str, kind: IntKind, lhs: &str, shift_expr: &str) -> String {
    let pow2 = pow2_ite_var("__sh", kind.bits);
    if op == "<<" {
        let raw = format!("(let ((__sh {shift_expr})) (* {lhs} {pow2}))");
        wrap_int_expr(&raw, kind)
    } else {
        format!("(let ((__sh {shift_expr})) (div {lhs} {pow2}))")
    }
}

fn resize_bv_unsigned(expr: &str, from_bits: u32, to_bits: u32) -> String {
    match from_bits.cmp(&to_bits) {
        std::cmp::Ordering::Equal => expr.to_string(),
        std::cmp::Ordering::Greater => format!("((_ extract {} 0) {expr})", to_bits - 1),
        std::cmp::Ordering::Less => format!("((_ zero_extend {}) {expr})", to_bits - from_bits),
    }
}

fn bv_shift_op(op: &str, signed: bool) -> &'static str {
    if op == "<<" {
        "bvshl"
    } else if signed {
        "bvashr"
    } else {
        "bvlshr"
    }
}

fn bv_shift_bounds_cond(r_kind: IntKind, rhs: &str, lhs_bits: u32) -> String {
    let r_bits = r_kind.bits;
    let zero = format!("(_ bv0 {r_bits})");
    if r_kind.signed {
        let max_signed = if r_bits >= 128 {
            i128::MAX
        } else {
            (1i128 << (r_bits - 1)) - 1
        };
        if i128::from(lhs_bits) > max_signed {
            format!("(bvsge {rhs} {zero})")
        } else {
            let lim = format!("(_ bv{lhs_bits} {r_bits})");
            format!("(and (bvsge {rhs} {zero}) (bvslt {rhs} {lim}))")
        }
    } else {
        let max_unsigned = if r_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << r_bits) - 1
        };
        if u128::from(lhs_bits) > max_unsigned {
            "true".to_string()
        } else {
            let lim = format!("(_ bv{lhs_bits} {r_bits})");
            format!("(bvult {rhs} {lim})")
        }
    }
}

/// Emits plain Rust `<<` / `>>` with mandatory `0 <= rhs < bit_width` obligation in both
/// `checked` / `unbounded` (`Int`) and `bv` modes (`profiles/rust.md` §2.1 #2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_plain_shift(
    op: &str,
    l_kind: IntKind,
    r_kind: IntKind,
    lhs: &str,
    rhs: &str,
    overflow: OverflowMode,
    path_cond: &str,
    obligations: &mut Vec<(String, String)>,
) -> SmtVal {
    let width = l_kind.bits;
    if is_bv_mode(overflow) {
        let bounds = bv_shift_bounds_cond(r_kind, rhs, width);
        push_obligation(
            obligations,
            path_cond,
            format!("shift count out of range (0..{width}) on '{op}'"),
            bounds,
        );
        let shift_bv = resize_bv_unsigned(rhs, r_kind.bits, width);
        let smt_op = bv_shift_op(op, l_kind.signed);
        return SmtVal::Scalar {
            ty: RustType::Int(l_kind),
            expr: format!("({smt_op} {lhs} {shift_bv})"),
        };
    }

    push_obligation(
        obligations,
        path_cond,
        format!("shift count out of range (0..{width}) on '{op}'"),
        format!("(and (>= {rhs} 0) (< {rhs} {width}))"),
    );
    let expr = emit_int_shift_val(op, l_kind, lhs, rhs);
    SmtVal::Scalar {
        ty: RustType::Int(l_kind),
        expr,
    }
}

/// Emits `.wrapping_neg()` in both `checked`/`unbounded` (`Int`) and `bv` modes.
pub(crate) fn emit_wrapping_neg(kind: IntKind, lhs: &str, overflow: OverflowMode) -> SmtVal {
    let expr = if is_bv_mode(overflow) {
        format!("(bvneg {lhs})")
    } else {
        wrap_int_expr(&format!("(- {lhs})"), kind)
    };
    SmtVal::Scalar {
        ty: RustType::Int(kind),
        expr,
    }
}

/// Emits `.checked_neg()` in both `checked`/`unbounded` (`Int`) and `bv` modes.
pub(crate) fn emit_checked_neg(kind: IntKind, lhs: &str, overflow: OverflowMode) -> SmtVal {
    if is_bv_mode(overflow) {
        let width = kind.bits;
        let is_some = if kind.signed {
            let min_bv = format!("(_ bv{} {width})", 1u128 << (width - 1));
            format!("(not (= {lhs} {min_bv}))")
        } else {
            let zero = format!("(_ bv0 {width})");
            format!("(= {lhs} {zero})")
        };
        return SmtVal::Option {
            inner_ty: RustType::Int(kind),
            is_some,
            value: Box::new(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: format!("(bvneg {lhs})"),
            }),
        };
    }

    let (is_some, val_expr) = if kind.signed {
        (
            format!("(not (= {lhs} {}))", kind.smt_min()),
            format!("(- {lhs})"),
        )
    } else {
        (format!("(= {lhs} 0)"), "0".to_string())
    };
    SmtVal::Option {
        inner_ty: RustType::Int(kind),
        is_some,
        value: Box::new(SmtVal::Scalar {
            ty: RustType::Int(kind),
            expr: val_expr,
        }),
    }
}

/// Emits `.wrapping_shl(rhs: u32)` / `.wrapping_shr(rhs: u32)` masking `rhs` by `bit_width - 1`.
pub(crate) fn emit_wrapping_shift(
    op: &str,
    kind: IntKind,
    lhs: &str,
    rhs_u32: &str,
    overflow: OverflowMode,
) -> SmtVal {
    let width = kind.bits;
    let expr = if is_bv_mode(overflow) {
        let mask_u32 = format!("(bvand {rhs_u32} (_ bv{} 32))", width - 1);
        let shift_bv = resize_bv_unsigned(&mask_u32, 32, width);
        let smt_op = bv_shift_op(op, kind.signed);
        format!("({smt_op} {lhs} {shift_bv})")
    } else {
        let masked = format!("(mod {rhs_u32} {width})");
        emit_int_shift_val(op, kind, lhs, &masked)
    };
    SmtVal::Scalar {
        ty: RustType::Int(kind),
        expr,
    }
}

/// Emits `.checked_shl(rhs: u32)` / `.checked_shr(rhs: u32)` returning `Some` iff `0 <= rhs < width`.
pub(crate) fn emit_checked_shift(
    op: &str,
    kind: IntKind,
    lhs: &str,
    rhs_u32: &str,
    overflow: OverflowMode,
) -> SmtVal {
    let width = kind.bits;
    let is_some = if is_bv_mode(overflow) {
        format!("(bvult {rhs_u32} (_ bv{width} 32))")
    } else {
        format!("(and (>= {rhs_u32} 0) (< {rhs_u32} {width}))")
    };
    let val = emit_wrapping_shift(op, kind, lhs, rhs_u32, overflow);
    SmtVal::Option {
        inner_ty: RustType::Int(kind),
        is_some,
        value: Box::new(val),
    }
}

/// Emits `.checked_div(rhs)` / `.checked_rem(rhs)` in both `Int` and `bv` modes.
pub(crate) fn emit_checked_div_rem(
    op: &str,
    kind: IntKind,
    lhs: &str,
    rhs: &str,
    overflow: OverflowMode,
) -> SmtVal {
    if is_bv_mode(overflow) {
        let width = kind.bits;
        let zero = kind.smt_literal(0, overflow);
        let non_zero = format!("(not (= {rhs} {zero}))");
        let is_some = if kind.signed {
            let min_bv = format!("(_ bv{} {width})", 1u128 << (width - 1));
            let neg_one = kind.smt_literal(-1, overflow);
            format!("(and {non_zero} (not (and (= {lhs} {min_bv}) (= {rhs} {neg_one}))))")
        } else {
            non_zero
        };
        let smt_op = match (kind.signed, op) {
            (true, "/") => "bvsdiv",
            (true, "%") => "bvsrem",
            (false, "/") => "bvudiv",
            _ => "bvurem",
        };
        return SmtVal::Option {
            inner_ty: RustType::Int(kind),
            is_some,
            value: Box::new(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: format!("({smt_op} {lhs} {rhs})"),
            }),
        };
    }

    let non_zero = format!("(not (= {rhs} 0))");
    let is_some = if kind.signed {
        format!(
            "(and {non_zero} (not (and (= {lhs} {}) (= {rhs} (- 1)))))",
            kind.smt_min()
        )
    } else {
        non_zero
    };
    let safe_rhs = format!("(ite (= {rhs} 0) 1 {rhs})");
    let val_expr = if kind.signed {
        let q = format!(
            "(let ((__d {safe_rhs})) (ite (>= {lhs} 0) \
               (ite (> __d 0) (div {lhs} __d) (- (div {lhs} (- __d)))) \
               (ite (> __d 0) (- (div (- {lhs}) __d)) (div (- {lhs}) (- __d)))))"
        );
        if op == "/" {
            q
        } else {
            format!("(- {lhs} (* {q} {safe_rhs}))")
        }
    } else {
        let smt_op = if op == "/" { "div" } else { "mod" };
        format!("({smt_op} {lhs} {safe_rhs})")
    };
    SmtVal::Option {
        inner_ty: RustType::Int(kind),
        is_some,
        value: Box::new(SmtVal::Scalar {
            ty: RustType::Int(kind),
            expr: val_expr,
        }),
    }
}
