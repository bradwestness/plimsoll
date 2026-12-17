//! Parsing and desugaring of `for` loop headers (ranges `lo..hi` / `lo..=hi` and slice/array
//! iterators `for x in s`, `for x in s.iter()`, and `for (i, x) in s.iter().enumerate()`).

use syn::{Expr, Pat, RangeLimits};

use crate::smt::lower::LowerCtx;
use crate::smt::slices::{U8_KIND, smt_bv8_to_u8};
use crate::smt::types::{RustType, is_bv_mode};
use crate::smt::value::SmtVal;
use crate::spec::OverflowMode;

/// Element binding produced by slice/array iteration (`for x in s` or `for (i, x) in s.iter().enumerate()`).
pub(crate) struct ElemBinding {
    /// Bound element variable name (if not `_`).
    pub(crate) name: Option<String>,
    /// SMT-LIB2 expression of the underlying `(Seq ...)` / `(Seq (_ BitVec 8))` collection.
    pub(crate) seq_smt: String,
    /// `true` when iterating over `RustType::Bytes` (elements decoded via `smt_bv8_to_u8`).
    pub(crate) is_bytes: bool,
    /// Element Rust type (`RustType::Int(U8_KIND)` for `Bytes`).
    pub(crate) elem_ty: RustType,
}

impl ElemBinding {
    /// Returns the element [`SmtVal`] at index `idx_smt` (guaranteed in bounds by the loop).
    pub(crate) fn value_at(&self, idx_smt: &str, overflow: OverflowMode) -> SmtVal {
        let nth = format!("(seq.nth {} {idx_smt})", self.seq_smt);
        if self.is_bytes {
            smt_bv8_to_u8(&nth, overflow)
        } else {
            SmtVal::Scalar {
                ty: self.elem_ty.clone(),
                expr: nth,
            }
        }
    }
}

/// Iteration source of a parsed `for` loop.
pub(crate) enum LoopSource<'a> {
    /// Numeric range `start..end` or `start..=end`.
    Range {
        start: &'a Expr,
        end: &'a Expr,
        is_inclusive: bool,
    },
    /// Slice or fixed-size array desugared onto `0..len`.
    Slice {
        fixed_len: Option<usize>,
        elem: ElemBinding,
    },
}

/// Parsed `for` loop header (optional index variable plus range or slice source).
pub(crate) struct LoopHeader<'a> {
    pub(crate) idx_var: Option<String>,
    pub(crate) source: LoopSource<'a>,
}

/// Parses a `for` loop header supporting `lo..hi`, `lo..=hi`, `s`, `s.iter()`, `s.into_iter()`,
/// and `s.iter().enumerate()` / `s.into_iter().enumerate()`.
///
/// Returns `Ok(None)` if lowering the slice expression unconditionally terminated `ctx`.
pub(crate) fn parse_for_header<'a>(
    ctx: &mut LowerCtx<'_>,
    pat: &Pat,
    expr: &'a Expr,
) -> Result<Option<LoopHeader<'a>>, String> {
    let cur = unwrap_wrappers(expr)?;
    if let Expr::Range(r) = cur {
        let idx_var = extract_loop_var(pat)?;
        let (Some(start), Some(end)) = (&r.start, &r.end) else {
            return Err(
                "unbounded `for` loop ranges are not supported in SMT lowering (fail-closed)"
                    .to_string(),
            );
        };
        return Ok(Some(LoopHeader {
            idx_var,
            source: LoopSource::Range {
                start,
                end,
                is_inclusive: matches!(r.limits, RangeLimits::Closed(_)),
            },
        }));
    }
    if let Expr::MethodCall(mc) = cur
        && mc.method == "enumerate"
        && mc.args.is_empty()
    {
        let inner = unwrap_wrappers(&mc.receiver)?;
        let seq_expr = peel_iter_call(inner).ok_or_else(|| {
            "`.enumerate()` in `for` loops is only supported on `slice.iter()` / `slice.into_iter()` (fail-closed)"
                .to_string()
        })?;
        let Pat::Tuple(pt) = pat else {
            return Err(
                "`for` loop over `.enumerate()` requires a 2-tuple pattern `(i, x)` (fail-closed)"
                    .to_string(),
            );
        };
        if pt.elems.len() != 2 {
            return Err(
                "`for` loop over `.enumerate()` requires a 2-tuple pattern `(i, x)` (fail-closed)"
                    .to_string(),
            );
        }
        let idx_var = extract_loop_var(&pt.elems[0])?;
        let elem_name = extract_elem_var(&pt.elems[1])?;
        if idx_var.is_some() && idx_var == elem_name {
            return Err(
                "duplicate loop variable in `for (i, x)` pattern (fail-closed)".to_string(),
            );
        }
        let Some((fixed_len, elem)) = lower_iterable_seq(ctx, seq_expr, elem_name)? else {
            return Ok(None);
        };
        return Ok(Some(LoopHeader {
            idx_var,
            source: LoopSource::Slice { fixed_len, elem },
        }));
    }
    if let Expr::MethodCall(mc) = cur
        && mc.method == "iter_mut"
    {
        return Err(
            "mutable iterator `.iter_mut()` is not supported in SMT lowering (fail-closed)"
                .to_string(),
        );
    }
    let seq_expr = peel_iter_call(cur).unwrap_or(cur);
    let elem_name = extract_elem_var(pat)?;
    let Some((fixed_len, elem)) = lower_iterable_seq(ctx, seq_expr, elem_name)? else {
        return Ok(None);
    };
    Ok(Some(LoopHeader {
        idx_var: None,
        source: LoopSource::Slice { fixed_len, elem },
    }))
}

fn unwrap_wrappers(mut expr: &Expr) -> Result<&Expr, String> {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => {
                if r.mutability.is_some() {
                    return Err(
                        "mutable reference `&mut` in `for` loop iterator is not supported (fail-closed)"
                            .to_string(),
                    );
                }
                expr = &r.expr;
            }
            _ => return Ok(expr),
        }
    }
}

fn peel_iter_call(expr: &Expr) -> Option<&Expr> {
    let Expr::MethodCall(mc) = expr else {
        return None;
    };
    ((mc.method == "iter" || mc.method == "into_iter") && mc.args.is_empty())
        .then_some(&*mc.receiver)
}

fn extract_loop_var(pat: &Pat) -> Result<Option<String>, String> {
    match pat {
        Pat::Wild(_) => Ok(None),
        Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
            let name = pi.ident.to_string();
            if name == "result" {
                return Err(
                    "`for` loop variable cannot be named `result` in SMT lowering (fail-closed)"
                        .to_string(),
                );
            }
            Ok(Some(name))
        }
        _ => Err(
            "unsupported pattern in `for` loop (expected identifier or `_`; fail-closed)"
                .to_string(),
        ),
    }
}

fn extract_elem_var(pat: &Pat) -> Result<Option<String>, String> {
    match pat {
        Pat::Reference(pr) => {
            if pr.mutability.is_some() {
                return Err(
                    "mutable reference `&mut` pattern in `for` loop is not supported (fail-closed)"
                        .to_string(),
                );
            }
            extract_loop_var(&pr.pat)
        }
        other => extract_loop_var(other),
    }
}

fn lower_iterable_seq(
    ctx: &mut LowerCtx<'_>,
    seq_expr: &Expr,
    elem_name: Option<String>,
) -> Result<Option<(Option<usize>, ElemBinding)>, String> {
    if let Expr::Reference(r) = seq_expr
        && r.mutability.is_some()
    {
        return Err(
            "mutable reference `&mut` in `for` loop iterator is not supported (fail-closed)"
                .to_string(),
        );
    }
    if is_bv_mode(ctx.overflow) {
        return Err(
            "slice/array `for` loop iteration is not supported in bit-vector overflow mode (fail-closed)"
                .to_string(),
        );
    }
    let _ = unwrap_wrappers(seq_expr)?;
    let val = ctx.lower_rust_expr(seq_expr, None)?;
    if ctx.terminated {
        return Ok(None);
    }
    let (ty, smt) = val.as_scalar().map_err(|_| {
        "only range-based `for i in lo..hi` / `lo..=hi` and slice/array `for x in s` / `for (i, x) in s.iter().enumerate()` loops are supported in SMT lowering (fail-closed)"
            .to_string()
    })?;
    let (fixed_len, is_bytes, elem_ty) = match ty {
        RustType::Bytes => (None, true, RustType::Int(U8_KIND)),
        RustType::Seq { elem, fixed_len } => (*fixed_len, false, (**elem).clone()),
        _ => {
            return Err(
                "only range-based `for i in lo..hi` / `lo..=hi` and slice/array `for x in s` / `for (i, x) in s.iter().enumerate()` loops are supported in SMT lowering (fail-closed)"
                    .to_string(),
            );
        }
    };
    Ok(Some((
        fixed_len,
        ElemBinding {
            name: elem_name,
            seq_smt: smt.to_string(),
            is_bytes,
            elem_ty,
        },
    )))
}
