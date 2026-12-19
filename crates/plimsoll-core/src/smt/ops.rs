//! Pure SMT-LIB2 arithmetic, comparison, bitwise, and Rust method emitters.

use crate::smt::expr::BinOp;
use crate::smt::int_wrap::{emit_checked_div_rem, emit_plain_shift, wrap_int_expr};
use crate::smt::types::{IntKind, RustType, SmtVal, is_bv_mode};
use crate::spec::OverflowMode;

/// Adds a path-guarded obligation to `obligations`.
pub fn push_obligation(
    obligations: &mut Vec<(String, String)>,
    path_cond: &str,
    label: impl Into<String>,
    cond: String,
) {
    let guarded = if path_cond == "true" {
        cond
    } else {
        format!("(=> {path_cond} {cond})")
    };
    obligations.push((label.into(), guarded));
}

/// Lowers a scalar comparison (`<`, `<=`, `>`, `>=`) respecting signedness and BV vs Int mode.
pub fn emit_int_cmp(
    op: &str,
    kind: IntKind,
    lhs: &str,
    rhs: &str,
    overflow: OverflowMode,
) -> Result<SmtVal, String> {
    let smt_op = if is_bv_mode(overflow) {
        match (kind.signed, op) {
            (true, "<") => "bvslt",
            (true, "<=") => "bvsle",
            (true, ">") => "bvsgt",
            (true, ">=") => "bvsge",
            (false, "<") => "bvult",
            (false, "<=") => "bvule",
            (false, ">") => "bvugt",
            (false, ">=") => "bvuge",
            _ => return Err(format!("unsupported comparison operator '{op}'")),
        }
    } else {
        match op {
            "<" | "<=" | ">" | ">=" => op,
            _ => return Err(format!("unsupported comparison operator '{op}'")),
        }
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr: format!("({smt_op} {lhs} {rhs})"),
    })
}

/// Lowers plain Rust binary integer operations (`+`, `-`, `*`, `/`, `%`, `&`, `|`, `^`, `<<`, `>>`)
/// while recording path-sensitive overflow, div-by-zero, and shift-bounds obligations.
#[allow(clippy::too_many_lines)]
pub fn emit_int_binop(
    op: &str,
    kind: IntKind,
    lhs: &str,
    rhs: &str,
    overflow: OverflowMode,
    path_cond: &str,
    obligations: &mut Vec<(String, String)>,
) -> Result<SmtVal, String> {
    if is_bv_mode(overflow) {
        return emit_bv_binop(op, kind, lhs, rhs, overflow, path_cond, obligations);
    }

    match op {
        "+" | "-" | "*" => {
            let expr = format!("({op} {lhs} {rhs})");
            if overflow == OverflowMode::Checked {
                push_obligation(
                    obligations,
                    path_cond,
                    format!("checked integer overflow on '{op}'"),
                    kind.int_range_assertion(&expr),
                );
            }
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr,
            })
        }
        "/" | "%" => {
            push_obligation(
                obligations,
                path_cond,
                format!("division/remainder by zero on '{op}'"),
                format!("(not (= {rhs} 0))"),
            );
            if kind.signed {
                push_obligation(
                    obligations,
                    path_cond,
                    format!("signed MIN {op} -1 overflow"),
                    format!("(not (and (= {lhs} {}) (= {rhs} (- 1))))", kind.smt_min()),
                );
            }
            let expr = if !kind.signed {
                let smt_op = if op == "/" { "div" } else { "mod" };
                format!("({smt_op} {lhs} {rhs})")
            } else if op == "/" {
                // Exact Rust truncated-toward-zero signed division.
                format!(
                    "(ite (>= {lhs} 0) \
                       (ite (> {rhs} 0) (div {lhs} {rhs}) (- (div {lhs} (- {rhs})))) \
                       (ite (> {rhs} 0) (- (div (- {lhs}) {rhs})) (div (- {lhs}) (- {rhs}))))"
                )
            } else {
                // Exact Rust truncated-toward-zero signed remainder: lhs - (lhs / rhs) * rhs.
                let q = format!(
                    "(ite (>= {lhs} 0) \
                       (ite (> {rhs} 0) (div {lhs} {rhs}) (- (div {lhs} (- {rhs})))) \
                       (ite (> {rhs} 0) (- (div (- {lhs}) {rhs})) (div (- {lhs}) (- {rhs}))))"
                );
                format!("(- {lhs} (* {q} {rhs}))")
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr,
            })
        }
        "<<" | ">>" => Ok(emit_plain_shift(
            op,
            kind,
            kind,
            lhs,
            rhs,
            overflow,
            path_cond,
            obligations,
        )),
        "&" | "|" | "^" => Err(format!(
            "bitwise operator '{op}' requires '- Overflow: bv' under '## Limits' (fail-closed)"
        )),
        _ => Err(format!("unsupported integer operator '{op}'")),
    }
}

fn emit_bv_binop(
    op: &str,
    kind: IntKind,
    lhs: &str,
    rhs: &str,
    overflow: OverflowMode,
    path_cond: &str,
    obligations: &mut Vec<(String, String)>,
) -> Result<SmtVal, String> {
    let width = kind.bv_width(overflow);
    let zero = kind.smt_literal(0, overflow);
    let expr = match op {
        "+" => format!("(bvadd {lhs} {rhs})"),
        "-" => format!("(bvsub {lhs} {rhs})"),
        "*" => format!("(bvmul {lhs} {rhs})"),
        "&" => format!("(bvand {lhs} {rhs})"),
        "|" => format!("(bvor {lhs} {rhs})"),
        "^" => format!("(bvxor {lhs} {rhs})"),
        "<<" | ">>" => {
            let max_shift = kind.smt_literal(i128::from(width), overflow);
            push_obligation(
                obligations,
                path_cond,
                format!("shift count out of range (0..{width}) on '{op}'"),
                format!("(bvult {rhs} {max_shift})"),
            );
            let smt_op = if op == "<<" {
                "bvshl"
            } else if kind.signed {
                "bvashr"
            } else {
                "bvlshr"
            };
            format!("({smt_op} {lhs} {rhs})")
        }
        "/" | "%" => {
            push_obligation(
                obligations,
                path_cond,
                format!("division/remainder by zero on '{op}'"),
                format!("(not (= {rhs} {zero}))"),
            );
            if kind.signed {
                let min_bv = format!("(_ bv{} {width})", 1u128 << (width - 1));
                let neg_one = kind.smt_literal(-1, overflow);
                push_obligation(
                    obligations,
                    path_cond,
                    format!("signed MIN {op} -1 overflow"),
                    format!("(not (and (= {lhs} {min_bv}) (= {rhs} {neg_one})))"),
                );
            }
            let smt_op = match (kind.signed, op) {
                (true, "/") => "bvsdiv",
                (true, "%") => "bvsrem",
                (false, "/") => "bvudiv",
                (false, "%") => "bvurem",
                _ => unreachable!(),
            };
            format!("({smt_op} {lhs} {rhs})")
        }
        _ => return Err(format!("unsupported bit-vector operator '{op}'")),
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Int(kind),
        expr,
    })
}

/// Lowers a contract integer comparison or arithmetic/bitwise binary operation with BV/signedness checks.
pub(crate) fn emit_contract_int_binop(
    op: BinOp,
    l: &SmtVal,
    r: &SmtVal,
    overflow: OverflowMode,
) -> Result<SmtVal, String> {
    let is_cmp = matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge);
    let err_msg = if is_cmp {
        "ordering on non-integer in contract"
    } else {
        "arithmetic on non-integer in contract"
    };
    let (RustType::Int(l_kind), ls) = l.as_scalar()? else {
        return Err(err_msg.to_string());
    };
    let (RustType::Int(r_kind), rs) = r.as_scalar()? else {
        return Err(err_msg.to_string());
    };
    if is_bv_mode(overflow) && l_kind != r_kind {
        return Err(format!(
            "mismatched integer operand types in contract ({l_kind:?} vs {r_kind:?})"
        ));
    }
    if is_cmp {
        let s = match op {
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            _ => ">=",
        };
        return emit_int_cmp(s, *l_kind, ls, rs, overflow);
    }
    if matches!(op, BinOp::Div | BinOp::Rem) && l_kind.signed != r_kind.signed {
        return Err(format!(
            "mismatched integer signedness in contract division/remainder ({l_kind:?} vs {r_kind:?})"
        ));
    }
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
    let mode = if is_bv_mode(overflow) {
        overflow
    } else {
        OverflowMode::Unbounded
    };
    emit_int_binop(s, *l_kind, ls, rs, mode, "true", &mut ignored)
}

/// Lowers Rust explicit integer methods (`.checked_*`, `.saturating_*`, `.wrapping_*`, `.abs_diff`).
pub fn emit_int_method(
    method: &str,
    kind: IntKind,
    lhs: &str,
    rhs: &str,
    overflow: OverflowMode,
) -> Result<SmtVal, String> {
    if is_bv_mode(overflow) {
        return match method {
            "wrapping_add" => Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: format!("(bvadd {lhs} {rhs})"),
            }),
            "wrapping_sub" => Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: format!("(bvsub {lhs} {rhs})"),
            }),
            "wrapping_mul" => Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: format!("(bvmul {lhs} {rhs})"),
            }),
            "checked_div" => Ok(emit_checked_div_rem("/", kind, lhs, rhs, overflow)),
            "checked_rem" => Ok(emit_checked_div_rem("%", kind, lhs, rhs, overflow)),
            _ => Err(format!(
                "method '.{method}()' is not yet supported in bit-vector mode (fail-closed)"
            )),
        };
    }

    match method {
        "checked_add" | "checked_sub" | "checked_mul" => {
            let op = match method {
                "checked_add" => "+",
                "checked_sub" => "-",
                _ => "*",
            };
            let raw = format!("({op} {lhs} {rhs})");
            let in_range = kind.int_range_assertion(&raw);
            Ok(SmtVal::Option {
                inner_ty: RustType::Int(kind),
                is_some: in_range,
                value: Box::new(SmtVal::Scalar {
                    ty: RustType::Int(kind),
                    expr: raw,
                }),
            })
        }
        "saturating_add" | "saturating_sub" | "saturating_mul" => {
            let op = match method {
                "saturating_add" => "+",
                "saturating_sub" => "-",
                _ => "*",
            };
            let raw = format!("({op} {lhs} {rhs})");
            let min = kind.smt_min();
            let max = kind.smt_max();
            let clamped = format!("(ite (< {raw} {min}) {min} (ite (> {raw} {max}) {max} {raw}))");
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: clamped,
            })
        }
        "checked_div" => Ok(emit_checked_div_rem("/", kind, lhs, rhs, overflow)),
        "checked_rem" => Ok(emit_checked_div_rem("%", kind, lhs, rhs, overflow)),
        "wrapping_add" | "wrapping_sub" | "wrapping_mul" => {
            let op = match method {
                "wrapping_add" => "+",
                "wrapping_sub" => "-",
                _ => "*",
            };
            let raw = format!("({op} {lhs} {rhs})");
            Ok(SmtVal::Scalar {
                ty: RustType::Int(kind),
                expr: wrap_int_expr(&raw, kind),
            })
        }
        "abs_diff" => {
            let unsigned = IntKind {
                signed: false,
                bits: kind.bits,
            };
            let expr = format!("(ite (>= {lhs} {rhs}) (- {lhs} {rhs}) (- {rhs} {lhs}))");
            Ok(SmtVal::Scalar {
                ty: RustType::Int(unsigned),
                expr,
            })
        }
        _ => Err(format!(
            "unsupported integer method '.{method}()' (fail-closed)"
        )),
    }
}

/// Guards `prop` by `guard` unless `guard == "true"`.
pub(crate) fn guard_assumption(guard: &str, prop: &str) -> String {
    if guard == "true" {
        prop.to_string()
    } else {
        format!("(=> {guard} {prop})")
    }
}

/// Conjoins two SMT-LIB2 boolean guards, simplifying `"true"`.
pub(crate) fn conjoin_guard(a: &str, b: &str) -> String {
    if a == "true" {
        b.to_string()
    } else if b == "true" {
        a.to_string()
    } else {
        format!("(and {a} {b})")
    }
}

/// Emits pure-function congruence axioms between the current call and any earlier calls
/// to the same `canonical_id`.
pub(crate) fn emit_congruence_axioms(
    prior_calls: &[(String, Vec<SmtVal>, SmtVal)],
    canonical_id: &str,
    args: &[SmtVal],
    ret_val: &SmtVal,
    overflow: OverflowMode,
    extra_assumptions: &mut Vec<String>,
) {
    for (prev_id, prev_args, prev_ret) in prior_calls {
        if prev_id != canonical_id || prev_args.len() != args.len() {
            continue;
        }
        let Ok(ret_eq) = SmtVal::eq_smt(ret_val, prev_ret, overflow) else {
            continue;
        };
        let mut arg_eqs = Vec::with_capacity(args.len());
        let mut ok = true;
        for (a, b) in args.iter().zip(prev_args.iter()) {
            if let Ok(eq) = SmtVal::eq_smt(a, b, overflow) {
                arg_eqs.push(eq);
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let axiom = if arg_eqs.is_empty() {
            ret_eq
        } else if arg_eqs.len() == 1 {
            format!("(=> {} {ret_eq})", arg_eqs[0])
        } else {
            format!("(=> (and {}) {ret_eq})", arg_eqs.join(" "))
        };
        extra_assumptions.push(axiom);
    }
}
