//! SMT-LIB2 `(Seq (_ BitVec 8))` lowering for `&[u8]` / `Vec<u8>` byte slices.

use std::collections::BTreeMap;

use syn::Expr;
use syn::punctuated::Punctuated;

use crate::smt::contract_lower::ContractScope;
use crate::smt::expr::{ContractExpr, UnaryOp};
use crate::smt::lower::LowerCtx;
use crate::smt::ops::push_obligation;
use crate::smt::types::{IntKind, RustType, is_bv_mode, smt_is_ascii_expr, smt_string_literal};
use crate::smt::value::{SmtVal, validate_int_literal};
use crate::spec::{OverflowMode, PanicMode};

/// SMT-LIB2 expression for the empty byte slice `b""` / `&[]`.
pub const EMPTY_BYTES_SMT: &str = "(as seq.empty (Seq (_ BitVec 8)))";

/// Fixed `u8` integer kind.
pub const U8_KIND: IntKind = IntKind {
    signed: false,
    bits: 8,
};

/// Encodes a concrete byte slice as an SMT-LIB2 `(Seq (_ BitVec 8))` literal.
pub fn smt_bytes_literal(bytes: &[u8]) -> String {
    match bytes.len() {
        0 => EMPTY_BYTES_SMT.to_string(),
        1 => format!("(seq.unit #x{:02x})", bytes[0]),
        _ => {
            let units: Vec<String> = bytes
                .iter()
                .map(|b| format!("(seq.unit #x{b:02x})"))
                .collect();
            format!("(seq.++ {})", units.join(" "))
        }
    }
}

/// Converts a `u8` scalar `SmtVal` into a `(_ BitVec 8)` SMT-LIB2 expression.
pub fn smt_u8_to_bv8(val: &SmtVal, overflow: OverflowMode) -> Result<String, String> {
    let (RustType::Int(kind), smt) = val.as_scalar()? else {
        return Err("expected `u8` byte element in byte-slice expression".to_string());
    };
    if kind.signed || kind.bits != 8 {
        return Err(format!(
            "byte-slice element must be `u8`, got {kind:?} (fail-closed)"
        ));
    }
    match overflow {
        OverflowMode::Bv => Ok(smt.to_string()),
        OverflowMode::Checked | OverflowMode::Unbounded => Ok(format!("((_ int2bv 8) {smt})")),
    }
}

/// Wraps a `(_ BitVec 8)` SMT-LIB2 expression as a `u8` `SmtVal`.
pub fn smt_bv8_to_u8(bv8_expr: &str, overflow: OverflowMode) -> SmtVal {
    let expr = match overflow {
        OverflowMode::Bv => bv8_expr.to_string(),
        OverflowMode::Checked | OverflowMode::Unbounded => format!("(bv2int {bv8_expr})"),
    };
    SmtVal::Scalar {
        ty: RustType::Int(U8_KIND),
        expr,
    }
}

/// Builds a `(Seq (_ BitVec 8))` SMT-LIB2 expression from lowered `u8` element `SmtVal`s.
pub fn smt_bytes_from_u8_vals(vals: &[SmtVal], overflow: OverflowMode) -> Result<String, String> {
    match vals.len() {
        0 => Ok(EMPTY_BYTES_SMT.to_string()),
        1 => {
            let bv = smt_u8_to_bv8(&vals[0], overflow)?;
            Ok(format!("(seq.unit {bv})"))
        }
        _ => {
            let mut units = Vec::with_capacity(vals.len());
            for v in vals {
                let bv = smt_u8_to_bv8(v, overflow)?;
                units.push(format!("(seq.unit {bv})"));
            }
            Ok(format!("(seq.++ {})", units.join(" ")))
        }
    }
}

/// Lowers a Rust array literal (`[0x4f, 0x4b]` / `&[0x4f, 0x4b]` / `&[]`) as `RustType::Bytes`.
pub fn lower_bytes_array_expr(
    ctx: &mut LowerCtx<'_>,
    elems: &Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    let mut vals = Vec::with_capacity(elems.len());
    for elem in elems {
        let v = ctx.lower_rust_expr(elem, Some(&RustType::Int(U8_KIND)))?;
        vals.push(v);
    }
    let expr = smt_bytes_from_u8_vals(&vals, ctx.overflow)?;
    Ok(SmtVal::Scalar {
        ty: RustType::Bytes,
        expr,
    })
}

/// Lowers `&[u8]` / `Vec<u8>` methods: `len`, `is_empty`, `starts_with`, `ends_with`, `contains`, `as_slice`.
pub fn lower_bytes_method_call(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    lhs: &str,
    args: &Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    match method {
        "is_empty" if args.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(= {lhs} {EMPTY_BYTES_SMT})"),
        }),
        "as_slice" if args.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bytes,
            expr: lhs.to_string(),
        }),
        "len" if args.is_empty() => {
            if is_bv_mode(ctx.overflow) {
                return Err(
                    "slice::len() is not supported in bit-vector overflow mode (fail-closed)"
                        .to_string(),
                );
            }
            Ok(SmtVal::Scalar {
                ty: RustType::Int(IntKind {
                    signed: false,
                    bits: ctx.ptr_bits,
                }),
                expr: format!("(seq.len {lhs})"),
            })
        }
        "starts_with" | "ends_with" if args.len() == 1 => {
            let pat = ctx.lower_rust_expr(&args[0], Some(&RustType::Bytes))?;
            let (RustType::Bytes, pat_smt) = pat.as_scalar()? else {
                return Err(format!(
                    "slice::{method}() requires a `&[u8]` pattern argument (fail-closed)"
                ));
            };
            let expr = if method == "starts_with" {
                format!("(seq.prefixof {pat_smt} {lhs})")
            } else {
                format!("(seq.suffixof {pat_smt} {lhs})")
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            })
        }
        "contains" if args.len() == 1 => {
            let elem = ctx.lower_rust_expr(&args[0], Some(&RustType::Int(U8_KIND)))?;
            let bv8 = smt_u8_to_bv8(&elem, ctx.overflow)?;
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr: format!("(seq.contains {lhs} (seq.unit {bv8}))"),
            })
        }
        _ => Err(format!(
            "unsupported byte-slice method '.{method}()' in SMT lowering (fail-closed)"
        )),
    }
}

/// Lowers `bytes[idx]` indexing (with panic-freedom bounds proof) and `bytes[..]` identity slicing.
pub fn lower_bytes_index(
    ctx: &mut LowerCtx<'_>,
    base_expr: &Expr,
    idx_expr: &Expr,
) -> Result<SmtVal, String> {
    let base = ctx.lower_rust_expr(base_expr, Some(&RustType::Bytes))?;
    let (RustType::Bytes, b_smt) = base.as_scalar()? else {
        return Err("indexing is only supported on `&[u8]` byte slices (fail-closed)".to_string());
    };
    let b_smt = b_smt.to_string();

    if let Expr::Range(r) = idx_expr
        && r.start.is_none()
        && r.end.is_none()
    {
        return Ok(SmtVal::Scalar {
            ty: RustType::Bytes,
            expr: b_smt,
        });
    }

    if is_bv_mode(ctx.overflow) {
        return Err(
            "byte-slice indexing is not supported in bit-vector overflow mode (fail-closed)"
                .to_string(),
        );
    }

    let usize_kind = IntKind {
        signed: false,
        bits: ctx.ptr_bits,
    };
    let idx = ctx.lower_rust_expr(idx_expr, Some(&RustType::Int(usize_kind)))?;
    let (RustType::Int(_), idx_smt) = idx.as_scalar()? else {
        return Err("slice index must be an integer".to_string());
    };
    if ctx.panic_mode == PanicMode::Forbid {
        push_obligation(
            &mut ctx.obligations,
            &ctx.path_cond,
            "slice index out of bounds (0 <= idx < len)",
            format!("(and (>= {idx_smt} 0) (< {idx_smt} (seq.len {b_smt})))"),
        );
    }
    Ok(smt_bv8_to_u8(
        &format!("(seq.nth {b_smt} {idx_smt})"),
        ctx.overflow,
    ))
}

/// Returns an SMT-LIB2 `Bool` expression asserting every character in `s_smt` is printable ASCII (`0x20..=0x7E`).
pub fn smt_is_ascii_printable_expr(s_smt: &str) -> String {
    format!("(str.in_re {s_smt} (re.* (re.range \"\\u{{20}}\" \"\\u{{7e}}\")))")
}

/// Returns an SMT-LIB2 `Bool` expression asserting every character in `s_smt` is ASCII alphanumeric (`[A-Za-z0-9]`).
pub fn smt_is_ascii_alphanumeric_expr(s_smt: &str) -> String {
    format!(
        "(str.in_re {s_smt} (re.* (re.union (re.range \"0\" \"9\") (re.range \"A\" \"Z\") (re.range \"a\" \"z\"))))"
    )
}

/// Returns an SMT-LIB2 `Bool` expression asserting `s_smt` contains at least one ASCII control character (`0x00..=0x1F` or `0x7F`).
pub fn smt_has_control_chars_expr(s_smt: &str) -> String {
    format!(
        "(str.in_re {s_smt} (re.++ re.all (re.union (re.range \"\\u{{0}}\" \"\\u{{1f}}\") (str.to_re \"\\u{{7f}}\")) re.all))"
    )
}

/// Returns sound tautological ASCII regex implications derived from top-level assumptions
/// (`is_ascii_alphanumeric` -> `is_ascii_printable` -> `is_ascii` and `not has_control_chars`).
///
/// Helps older Z3 4.8.x releases discharge regex-subset obligations by unit propagation
/// without triggering exponential Kleene-star intersection.
pub(crate) fn ascii_predicate_implications(assumptions: &[String]) -> Vec<String> {
    const PREFIX: &str = "(str.in_re ";
    const PRINTABLE_SUFFIX: &str = " (re.* (re.range \"\\u{20}\" \"\\u{7e}\")))";
    const ALNUM_SUFFIX: &str =
        " (re.* (re.union (re.range \"0\" \"9\") (re.range \"A\" \"Z\") (re.range \"a\" \"z\"))))";

    fn extract_balanced<'a>(expr: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
        let inner = expr
            .trim()
            .strip_prefix(prefix)?
            .strip_suffix(suffix)?
            .trim();
        if inner.is_empty() {
            return None;
        }
        let mut depth = 0i32;
        let mut in_str = false;
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if in_str {
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                    } else {
                        in_str = false;
                    }
                }
            } else if ch == '"' {
                in_str = true;
            } else if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
        }
        (!in_str && depth == 0).then_some(inner)
    }

    let mut derived = std::collections::BTreeSet::new();
    for raw in assumptions {
        let printable_target = if let Some(s) = extract_balanced(raw, PREFIX, ALNUM_SUFFIX) {
            derived.insert(smt_is_ascii_printable_expr(s));
            Some(s)
        } else {
            extract_balanced(raw, PREFIX, PRINTABLE_SUFFIX)
        };
        if let Some(s) = printable_target {
            derived.insert(smt_is_ascii_expr(s));
            derived.insert(format!("(not {})", smt_has_control_chars_expr(s)));
        }
    }
    derived.into_iter().collect()
}

/// Lowers `&str` / `String` std methods (`is_empty`, `is_ascii`, `len`, `starts_with`, `ends_with`, `contains`).
pub fn lower_str_method_call(
    ctx: &mut LowerCtx<'_>,
    method: &str,
    lhs: &str,
    args: &Punctuated<Expr, syn::Token![,]>,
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

/// Lowers a contract byte element (`u8`), rejecting out-of-range literals/constants fail-closed
/// and proving `0 <= b <= 255` for dynamic `Int`-mode expressions before `int2bv 8`.
pub(crate) fn lower_contract_u8_byte(
    scope: &mut ContractScope<'_, '_>,
    expr: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    if let Some(v) = static_contract_int(scope, expr, env)? {
        validate_int_literal(U8_KIND, v)?;
        return Ok(SmtVal::Scalar {
            ty: RustType::Int(U8_KIND),
            expr: U8_KIND.smt_literal(v, scope.ctx.overflow),
        });
    }
    let val = scope.lower(expr, env, Some(&RustType::Int(U8_KIND)))?;
    check_dynamic_u8_range(scope, &val)?;
    Ok(val)
}

/// Evaluates a compile-time integer constant expression in a contract (literal, negated literal, or `## Constants`).
pub(crate) fn static_contract_int(
    scope: &ContractScope<'_, '_>,
    expr: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<Option<i128>, String> {
    match expr {
        ContractExpr::Int(v) => Ok(Some(*v)),
        ContractExpr::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            if let ContractExpr::Int(v) = &**inner {
                let neg = v
                    .checked_neg()
                    .ok_or_else(|| format!("integer literal -{v} overflows i128"))?;
                Ok(Some(neg))
            } else {
                Ok(None)
            }
        }
        ContractExpr::Ident(name) if !env.contains_key(name) => {
            Ok(scope.ctx.constants.get(name).copied())
        }
        _ => Ok(None),
    }
}

/// Checks that a lowered scalar is `u8` and emits a `0 <= b <= 255` soundness obligation in `Checked` mode.
pub(crate) fn check_dynamic_u8_range(
    scope: &mut ContractScope<'_, '_>,
    val: &SmtVal,
) -> Result<(), String> {
    let (RustType::Int(kind), smt) = val.as_scalar()? else {
        return Err("expected `u8` byte element in byte-slice expression".to_string());
    };
    if *kind != U8_KIND {
        return Err(format!(
            "byte-slice element must be `u8`, got {kind:?} (fail-closed)"
        ));
    }
    if scope.ctx.overflow == OverflowMode::Checked {
        push_obligation(
            scope.obligations,
            &scope.guard,
            "byte-slice element in u8 range (0..=255)",
            U8_KIND.int_range_assertion(smt),
        );
    }
    Ok(())
}
