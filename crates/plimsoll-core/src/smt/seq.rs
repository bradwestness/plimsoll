//! SMT-LIB2 `(Seq T)` lowering for fixed-size arrays (`[T; N]`), slices (`&[T]`),
//! owned vectors (`Vec<T>`), and the `forall(i, lo, hi, body)` contract quantifier.
//!
//! Byte slices (`&[u8]`, `Vec<u8>`, `bytes`) continue to use [`crate::smt::slices`]
//! (`(Seq (_ BitVec 8))`) for backwards compatibility; fixed-size byte arrays (`[u8; N]`)
//! and non-byte scalar sequences use `RustType::Seq`.

use std::collections::{BTreeMap, BTreeSet};

use syn::Expr;
use syn::punctuated::Punctuated;

use crate::analyzer::ParsedModule;
use crate::smt::contract_lower::ContractScope;
use crate::smt::expr::ContractExpr;
use crate::smt::lower::LowerCtx;
use crate::smt::ops::push_obligation;
use crate::smt::rust_ops::is_untyped_rust_expr;
use crate::smt::slices::{U8_KIND, lower_bytes_array_expr, smt_bv8_to_u8, smt_bytes_from_u8_vals};
use crate::smt::types::{IntKind, RustType, is_bv_mode};
use crate::smt::value::{SmtVal, same_rust_type};
use crate::spec::{OverflowMode, PanicMode, PointerWidth};

/// Maximum static iteration span for quantifier-free `forall` expansion and fixed-array range bounds.
pub(crate) const MAX_STATIC_FORALL_SPAN: i128 = 16;

/// Parses `Vec<T>`, `[T; N]`, and `[T]` for scalar (`bool` / integer) element types.
///
/// Assumes `[u8]` / `Vec<u8>` have already been handled as `RustType::Bytes`.
pub(crate) fn parse_seq_type(
    compact: &str,
    module: &ParsedModule,
    ptr_width: PointerWidth,
    visited: &mut BTreeSet<String>,
) -> Result<Option<RustType>, String> {
    if let Some(inner) = compact
        .strip_prefix("Vec<")
        .and_then(|s| s.strip_suffix('>'))
    {
        let elem = parse_scalar_elem(inner, compact, module, ptr_width, visited)?;
        return Ok(Some(RustType::Seq {
            elem: Box::new(elem),
            fixed_len: None,
        }));
    }
    if let Some(inner) = compact.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Some((elem_str, len_str)) = inner.rsplit_once(';')
            && !len_str.contains(['[', ']'])
        {
            let elem = parse_scalar_elem(elem_str, compact, module, ptr_width, visited)?;
            let len = parse_array_len(len_str, compact, module)?;
            return Ok(Some(RustType::Seq {
                elem: Box::new(elem),
                fixed_len: Some(len),
            }));
        }
        let elem = parse_scalar_elem(inner, compact, module, ptr_width, visited)?;
        return Ok(Some(RustType::Seq {
            elem: Box::new(elem),
            fixed_len: None,
        }));
    }
    Ok(None)
}

fn parse_scalar_elem(
    raw_elem: &str,
    whole_type: &str,
    module: &ParsedModule,
    ptr_width: PointerWidth,
    visited: &mut BTreeSet<String>,
) -> Result<RustType, String> {
    let elem = RustType::parse_with_visited(raw_elem, module, ptr_width, visited)?;
    if matches!(elem, RustType::Bool | RustType::Int(_)) {
        Ok(elem)
    } else {
        Err(format!(
            "unsupported non-scalar sequence element type in '{whole_type}' (only bool and integer elements are supported; fail-closed)"
        ))
    }
}

fn parse_array_len(
    len_str: &str,
    whole_type: &str,
    module: &ParsedModule,
) -> Result<usize, String> {
    let cleaned = len_str.replace('_', "");
    if let Ok(n) = cleaned.parse::<usize>() {
        return Ok(n);
    }
    if let Some(&cval) = module.consts.get(len_str) {
        return usize::try_from(cval).map_err(|_| {
            format!("array length constant '{len_str}' = {cval} in '{whole_type}' must be a non-negative usize")
        });
    }
    Err(format!(
        "unsupported array length '{len_str}' in '{whole_type}' (expected literal integer or module const; fail-closed)"
    ))
}

/// Returns the SMT-LIB2 element sort for a scalar sequence element.
pub(crate) fn seq_elem_smt_sort(elem: &RustType, overflow: OverflowMode) -> String {
    match elem {
        RustType::Bool => "Bool".to_string(),
        RustType::Int(kind) => kind.smt_sort(overflow),
        _ => "Int".to_string(),
    }
}

/// Returns the empty SMT-LIB2 sequence literal for `elem`.
pub(crate) fn empty_seq_smt(elem: &RustType, overflow: OverflowMode) -> String {
    let sort = seq_elem_smt_sort(elem, overflow);
    format!("(as seq.empty (Seq {sort}))")
}

/// Declares an SMT-LIB2 `(Seq <sort>)` constant with optional fixed-length equality and element bounds.
pub(crate) fn declare_seq_var(
    elem: &RustType,
    fixed_len: Option<usize>,
    prefix: &str,
    overflow: OverflowMode,
    decls: &mut Vec<String>,
    assumptions: &mut Vec<String>,
) -> SmtVal {
    let sort = seq_elem_smt_sort(elem, overflow);
    decls.push(format!("(declare-const {prefix} (Seq {sort}))"));
    if let Some(n) = fixed_len {
        assumptions.push(format!("(= (seq.len {prefix}) {n})"));
    }
    if overflow == OverflowMode::Checked
        && let RustType::Int(kind) = elem
    {
        if let Some(n) = fixed_len
            && (n as u128) <= MAX_STATIC_FORALL_SPAN.unsigned_abs()
        {
            for idx in 0..n {
                assumptions.push(kind.int_range_assertion(&format!("(seq.nth {prefix} {idx})")));
            }
        } else {
            let range = kind.int_range_assertion(&format!("(seq.nth {prefix} __elem_i)"));
            assumptions.push(format!(
                "(forall ((__elem_i Int)) (=> (and (>= __elem_i 0) (< __elem_i (seq.len {prefix}))) {range}))"
            ));
        }
    }
    SmtVal::Scalar {
        ty: RustType::Seq {
            elem: Box::new(elem.clone()),
            fixed_len,
        },
        expr: prefix.to_string(),
    }
}

/// Returns a deterministic default SMT-LIB2 value for a sequence type.
pub(crate) fn default_seq_val(
    elem: &RustType,
    fixed_len: Option<usize>,
    overflow: OverflowMode,
) -> SmtVal {
    SmtVal::Scalar {
        ty: RustType::Seq {
            elem: Box::new(elem.clone()),
            fixed_len,
        },
        expr: empty_seq_smt(elem, overflow),
    }
}

/// Lowers a Rust array literal (`[e0, e1, ...]`) to either `RustType::Seq` or `RustType::Bytes`.
pub(crate) fn lower_array_expr(
    ctx: &mut LowerCtx<'_>,
    elems: &Punctuated<Expr, syn::Token![,]>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    if let Some(RustType::Seq { elem, fixed_len }) = expected {
        if let Some(n) = fixed_len
            && elems.len() != *n
        {
            return Err(format!(
                "array literal has {} element(s), expected {n}",
                elems.len()
            ));
        }
        return build_seq_literal(ctx, elems, elem);
    }
    if expected.is_none()
        && let Some(first) = elems.first()
        && !is_untyped_rust_expr(first, &ctx.env, &ctx.constants)
    {
        let probed = ctx.lower_rust_expr(first, None)?;
        let ty = probed.rust_type();
        let is_non_u8_scalar = matches!(ty, RustType::Bool)
            || matches!(ty, RustType::Int(k) if k.signed || k.bits != 8);
        if is_non_u8_scalar {
            let mut smts = Vec::with_capacity(elems.len());
            let (_, first_smt) = probed.as_scalar()?;
            smts.push(first_smt.to_string());
            for elem_expr in elems.iter().skip(1) {
                let v = ctx.lower_rust_expr(elem_expr, Some(&ty))?;
                if !same_rust_type(&v.rust_type(), &ty) {
                    return Err(format!(
                        "mismatched element type in array literal (expected {ty:?}, got {:?})",
                        v.rust_type()
                    ));
                }
                let (_, s) = v.as_scalar()?;
                smts.push(s.to_string());
            }
            return Ok(bind_seq_literal(ctx, &smts, &ty));
        }
        if ty == RustType::Int(U8_KIND) {
            let mut vals = Vec::with_capacity(elems.len());
            vals.push(probed);
            for elem_expr in elems.iter().skip(1) {
                vals.push(ctx.lower_rust_expr(elem_expr, Some(&RustType::Int(U8_KIND)))?);
            }
            return Ok(SmtVal::Scalar {
                ty: RustType::Bytes,
                expr: smt_bytes_from_u8_vals(&vals, ctx.overflow)?,
            });
        }
        return Err(format!(
            "unsupported element type {ty:?} in array literal (fail-closed)"
        ));
    }
    lower_bytes_array_expr(ctx, elems)
}

fn build_seq_literal(
    ctx: &mut LowerCtx<'_>,
    elems: &Punctuated<Expr, syn::Token![,]>,
    elem_ty: &RustType,
) -> Result<SmtVal, String> {
    let mut smts = Vec::with_capacity(elems.len());
    for elem_expr in elems {
        let v = ctx.lower_rust_expr(elem_expr, Some(elem_ty))?;
        if !same_rust_type(&v.rust_type(), elem_ty) {
            return Err(format!(
                "mismatched element type in array literal (expected {elem_ty:?}, got {:?})",
                v.rust_type()
            ));
        }
        let (_, s) = v.as_scalar()?;
        smts.push(s.to_string());
    }
    Ok(bind_seq_literal(ctx, &smts, elem_ty))
}

fn bind_seq_literal(ctx: &mut LowerCtx<'_>, exprs: &[String], elem_ty: &RustType) -> SmtVal {
    let seq_expr = smt_seq_from_exprs(exprs, elem_ty, ctx.overflow);
    let ty = RustType::Seq {
        elem: Box::new(elem_ty.clone()),
        fixed_len: Some(exprs.len()),
    };
    if exprs.is_empty() {
        return SmtVal::Scalar { ty, expr: seq_expr };
    }
    let id = ctx.call_counter;
    ctx.call_counter += 1;
    let sym = format!("__arr_{id}");
    let sort = seq_elem_smt_sort(elem_ty, ctx.overflow);
    ctx.extra_decls
        .push(format!("(declare-const {sym} (Seq {sort}))"));
    ctx.extra_assumptions.push(format!("(= {sym} {seq_expr})"));
    ctx.extra_assumptions
        .push(format!("(= (seq.len {sym}) {})", exprs.len()));
    for (idx, elem_smt) in exprs.iter().enumerate() {
        ctx.extra_assumptions
            .push(format!("(= (seq.nth {sym} {idx}) {elem_smt})"));
    }
    SmtVal::Scalar { ty, expr: sym }
}

fn smt_seq_from_exprs(exprs: &[String], elem_ty: &RustType, overflow: OverflowMode) -> String {
    let mut iter = exprs.iter().rev();
    let Some(last) = iter.next() else {
        return empty_seq_smt(elem_ty, overflow);
    };
    let mut acc = format!("(seq.unit {last})");
    for elem in iter {
        acc = format!("(seq.++ (seq.unit {elem}) {acc})");
    }
    acc
}

/// Lowers `base[idx]` for both `RustType::Bytes` and `RustType::Seq`.
pub(crate) fn lower_index_expr(
    ctx: &mut LowerCtx<'_>,
    base_expr: &Expr,
    idx_expr: &Expr,
) -> Result<SmtVal, String> {
    let base = ctx.lower_rust_expr(base_expr, None)?;
    let (ty, b_smt) = base.as_scalar()?;
    let (is_bytes, elem, b_smt) = match ty {
        RustType::Bytes => (true, RustType::Int(U8_KIND), b_smt.to_string()),
        RustType::Seq { elem, .. } => (false, (**elem).clone(), b_smt.to_string()),
        _ => {
            return Err(
                "indexing is only supported on byte slices, scalar slices, and fixed arrays (fail-closed)"
                    .to_string(),
            );
        }
    };
    if let Expr::Range(r) = idx_expr
        && r.start.is_none()
        && r.end.is_none()
    {
        let slice_ty = if is_bytes {
            RustType::Bytes
        } else {
            RustType::Seq {
                elem: Box::new(elem),
                fixed_len: None,
            }
        };
        return Ok(SmtVal::Scalar {
            ty: slice_ty,
            expr: b_smt,
        });
    }
    if is_bv_mode(ctx.overflow) {
        return Err(
            "slice/array indexing is not supported in bit-vector overflow mode (fail-closed)"
                .to_string(),
        );
    }
    let usize_kind = IntKind {
        signed: false,
        bits: ctx.ptr_bits,
    };
    let idx = ctx.lower_rust_expr(idx_expr, Some(&RustType::Int(usize_kind)))?;
    let (RustType::Int(_), idx_smt) = idx.as_scalar()? else {
        return Err("slice/array index must be an integer".to_string());
    };
    if ctx.panic_mode == PanicMode::Forbid {
        push_obligation(
            &mut ctx.obligations,
            &ctx.path_cond,
            "slice/array index out of bounds (0 <= idx < len)",
            format!("(and (>= {idx_smt} 0) (< {idx_smt} (seq.len {b_smt})))"),
        );
    }
    let nth = format!("(seq.nth {b_smt} {idx_smt})");
    if is_bytes {
        Ok(smt_bv8_to_u8(&nth, ctx.overflow))
    } else {
        Ok(SmtVal::Scalar {
            ty: elem,
            expr: nth,
        })
    }
}

/// Lowers `RustType::Seq` methods (`.len()`, `.is_empty()`, `.as_slice()`).
pub(crate) fn lower_seq_method_call(
    ctx: &LowerCtx<'_>,
    method: &str,
    elem: &RustType,
    lhs: &str,
    args: &Punctuated<Expr, syn::Token![,]>,
) -> Result<SmtVal, String> {
    match method {
        "is_empty" if args.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(= {lhs} {})", empty_seq_smt(elem, ctx.overflow)),
        }),
        "as_slice" if args.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Seq {
                elem: Box::new(elem.clone()),
                fixed_len: None,
            },
            expr: lhs.to_string(),
        }),
        "len" if args.is_empty() => {
            if is_bv_mode(ctx.overflow) {
                return Err(
                    "slice/array::len() is not supported in bit-vector overflow mode (fail-closed)"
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
        _ => Err(format!(
            "unsupported slice/array method '.{method}()' in SMT lowering (fail-closed)"
        )),
    }
}

/// Lowers contract primitives (`len`, `is_empty`, `load`, `load_u8`) on `RustType::Seq`.
pub(crate) fn lower_seq_contract_call(
    scope: &mut ContractScope<'_, '_>,
    name: &str,
    elem: &RustType,
    s_smt: &str,
    rest: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    match name {
        "is_empty" if rest.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(= {s_smt} {})", empty_seq_smt(elem, scope.ctx.overflow)),
        }),
        "len" if rest.is_empty() => {
            if is_bv_mode(scope.ctx.overflow) {
                return Err(
                    "`len(seq)` is not supported in bit-vector overflow mode (fail-closed)"
                        .to_string(),
                );
            }
            Ok(SmtVal::Scalar {
                ty: RustType::Int(IntKind {
                    signed: false,
                    bits: scope.ctx.ptr_bits,
                }),
                expr: format!("(seq.len {s_smt})"),
            })
        }
        "load" | "load_u8" if rest.len() == 1 => {
            if name == "load_u8" && !matches!(elem, RustType::Int(k) if *k == U8_KIND) {
                return Err(format!(
                    "`load_u8(seq, i)` requires a `u8` sequence element, got {elem:?} (use `load(seq, i)`)"
                ));
            }
            if is_bv_mode(scope.ctx.overflow) {
                return Err(format!(
                    "`{name}(seq, i)` is not supported in bit-vector overflow mode (fail-closed)"
                ));
            }
            let usize_kind = IntKind {
                signed: false,
                bits: scope.ctx.ptr_bits,
            };
            let idx = scope.lower(&rest[0], env, Some(&RustType::Int(usize_kind)))?;
            let (RustType::Int(_), i_smt) = idx.as_scalar()? else {
                return Err(format!("`{name}(seq, i)` requires an integer index"));
            };
            push_obligation(
                scope.obligations,
                &scope.guard,
                format!("contract {name}(seq, i) bounds check (0 <= i < len)"),
                format!("(and (>= {i_smt} 0) (< {i_smt} (seq.len {s_smt})))"),
            );
            Ok(SmtVal::Scalar {
                ty: elem.clone(),
                expr: format!("(seq.nth {s_smt} {i_smt})"),
            })
        }
        _ => Err(format!(
            "unsupported or wrong-arity sequence contract predicate '{name}'"
        )),
    }
}
