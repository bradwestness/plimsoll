//! Intra-module, cross-module, and lossless primitive integer `From::from` / `.into()` / `?` lowering.

use std::collections::BTreeMap;

use crate::analyzer::exports::FromImpl;
use crate::limits::can_tighten_pointer_width;
use crate::manifest::compose::pointer_width_code;
use crate::smt::lower::LowerCtx;
use crate::smt::registry::ImportedScope;
use crate::smt::structs::rust_type_key;
use crate::smt::types::{IntKind, RustType, SmtVal, is_bv_mode};
use crate::smt::value::same_rust_type;
use crate::spec::{OverflowMode, PanicMode};

const MAX_FROM_DEPTH: usize = 8;

/// Converts `src_val` (of `src_ty`) into `dst_ty` using identity `From<T> for T`, lossless
/// primitive integer widening, a local `impl From<Src> for Dst`, or a verified pure
/// cross-module `impl From<Src> for Dst`.
pub fn lower_from_conversion(
    ctx: &mut LowerCtx<'_>,
    src_val: SmtVal,
    src_ty: &RustType,
    dst_ty: &RustType,
    guard: &str,
) -> Result<SmtVal, String> {
    if same_rust_type(src_ty, dst_ty) {
        return Ok(src_val);
    }
    if let (RustType::Int(src_k), RustType::Int(dst_k)) = (src_ty, dst_ty)
        && is_lossless_int_from(*src_k, *dst_k)
    {
        return lower_lossless_int_from(&src_val, *src_k, *dst_k, ctx.overflow);
    }
    if ctx.from_depth >= MAX_FROM_DEPTH {
        return Err(
            "maximum `From::from` conversion depth exceeded (possible cycle; fail-closed)"
                .to_string(),
        );
    }

    let src_key = rust_type_key(src_ty);
    let dst_key = rust_type_key(dst_ty);

    if let Some(fi) = ctx
        .module
        .from_impls
        .get(&(src_key.clone(), dst_key.clone()))
        .cloned()
    {
        return lower_from_body_in_ctx(ctx, &fi, src_val, &src_key, dst_ty, guard);
    }

    if let Some((entry, fi)) = ctx.imported.resolve_from(&src_key, &dst_key)? {
        if entry.spec.limits.overflow != ctx.overflow {
            return Err(format!(
                "cannot use cross-module `impl From<{src_key}> for {dst_key}>` with incompatible overflow mode (fail-closed)"
            ));
        }
        if !can_tighten_pointer_width(
            pointer_width_code(ctx.spec.limits.pointer_width),
            pointer_width_code(entry.spec.limits.pointer_width),
        ) {
            return Err(format!(
                "cannot use cross-module `impl From<{src_key}> for {dst_key}>` with incompatible pointer width (fail-closed)"
            ));
        }
        if ctx.panic_mode == PanicMode::Forbid && entry.spec.limits.panic != PanicMode::Forbid {
            return Err(format!(
                "cannot use cross-module `impl From<{src_key}> for {dst_key}>` with `- Panic: allow` from `- Panic: forbid` caller (fail-closed)"
            ));
        }
        let fi = fi.clone();
        let entry_spec = entry.spec.clone();
        let entry_module = entry.module.clone();
        let entry_consts = entry.constants.clone();
        return lower_cross_module_from_body(
            ctx,
            &entry_spec,
            &entry_module,
            &entry_consts,
            &fi,
            src_val,
            &src_key,
            dst_ty,
            guard,
        );
    }

    Err(format!(
        "no verified `impl From<{src_key}> for {dst_key}>` found in module or imported verified specs (fail-closed)"
    ))
}

fn lower_from_body_in_ctx(
    ctx: &mut LowerCtx<'_>,
    fi: &FromImpl,
    src_val: SmtVal,
    src_key: &str,
    dst_ty: &RustType,
    guard: &str,
) -> Result<SmtVal, String> {
    let mut child_env = BTreeMap::new();
    child_env.insert(fi.param_name.clone(), src_val);
    let mut child = LowerCtx {
        overflow: ctx.overflow,
        panic_mode: ctx.panic_mode,
        ptr_bits: ctx.ptr_bits,
        module: ctx.module,
        spec: ctx.spec,
        imported: ctx.imported,
        current_fn: ctx.current_fn.clone(),
        constants: ctx.constants.clone(),
        old_env: child_env.clone(),
        env: child_env,
        ret_type: dst_ty.clone(),
        self_type: Some(fi.target_ty.clone()),
        path_cond: guard.to_string(),
        obligations: Vec::new(),
        call_assumption_starts: Vec::new(),
        extra_decls: Vec::new(),
        extra_assumptions: Vec::new(),
        call_counter: ctx.call_counter,
        prior_calls: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: ctx.from_depth + 1,
        contract_aux: std::cell::RefCell::default(),
    };
    finish_from_child(ctx, &mut child, fi, src_key, dst_ty)
}

#[allow(clippy::too_many_arguments)]
fn lower_cross_module_from_body(
    ctx: &mut LowerCtx<'_>,
    entry_spec: &crate::spec::SpecDocument,
    entry_module: &crate::analyzer::ParsedModule,
    entry_consts: &BTreeMap<String, i128>,
    fi: &FromImpl,
    src_val: SmtVal,
    src_key: &str,
    dst_ty: &RustType,
    guard: &str,
) -> Result<SmtVal, String> {
    let empty_imported = ImportedScope::default();
    let mut child_env = BTreeMap::new();
    child_env.insert(fi.param_name.clone(), src_val);
    let mut child = LowerCtx {
        overflow: ctx.overflow,
        panic_mode: ctx.panic_mode,
        ptr_bits: ctx.ptr_bits,
        module: entry_module,
        spec: entry_spec,
        imported: &empty_imported,
        current_fn: format!("{}::from", fi.target_ty),
        constants: entry_consts.clone(),
        old_env: child_env.clone(),
        env: child_env,
        ret_type: dst_ty.clone(),
        self_type: Some(fi.target_ty.clone()),
        path_cond: guard.to_string(),
        obligations: Vec::new(),
        call_assumption_starts: Vec::new(),
        extra_decls: Vec::new(),
        extra_assumptions: Vec::new(),
        call_counter: ctx.call_counter,
        prior_calls: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: ctx.from_depth + 1,
        contract_aux: std::cell::RefCell::default(),
    };
    finish_from_child(ctx, &mut child, fi, src_key, dst_ty)
}

fn finish_from_child(
    ctx: &mut LowerCtx<'_>,
    child: &mut LowerCtx<'_>,
    fi: &FromImpl,
    src_key: &str,
    dst_ty: &RustType,
) -> Result<SmtVal, String> {
    let tail = child.lower_block(&fi.block, Some(dst_ty))?;
    let (res_val, _) = child.finalize_returns(tail)?;

    let obl_base = ctx.obligations.len();
    let assump_base = ctx.extra_assumptions.len();
    ctx.call_counter = child.call_counter;
    ctx.extra_decls.append(&mut child.extra_decls);
    for (obl_end, assump_len) in child.call_assumption_starts.drain(..) {
        ctx.call_assumption_starts
            .push((obl_base + obl_end, assump_base + assump_len));
    }
    ctx.extra_assumptions.append(&mut child.extra_assumptions);
    ctx.obligations.append(&mut child.obligations);

    if !same_rust_type(&res_val.rust_type(), dst_ty) {
        return Err(format!(
            "`From<{src_key}>::from` returned {:?}, expected {dst_ty:?}",
            res_val.rust_type()
        ));
    }
    Ok(res_val)
}

fn is_lossless_int_from(src: IntKind, dst: IntKind) -> bool {
    src.bits < dst.bits && (src.signed == dst.signed || (!src.signed && dst.signed))
}

fn lower_lossless_int_from(
    src_val: &SmtVal,
    src_k: IntKind,
    dst_k: IntKind,
    overflow: OverflowMode,
) -> Result<SmtVal, String> {
    let (_, smt) = src_val.as_scalar()?;
    let expr = if is_bv_mode(overflow) {
        let src_w = src_k.bv_width(overflow);
        let dst_w = dst_k.bv_width(overflow);
        if dst_w > src_w {
            let ext = if src_k.signed {
                "sign_extend"
            } else {
                "zero_extend"
            };
            format!("((_ {ext} {}) {smt})", dst_w - src_w)
        } else {
            smt.to_string()
        }
    } else {
        smt.to_string()
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Int(dst_k),
        expr,
    })
}

/// Parses a decimal or `0x`/`-0x` hex integer constant from `## Constants`.
pub(crate) fn parse_int_constant(raw: &str) -> Result<i128, String> {
    let s = raw.trim().replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).map_err(|_| format!("invalid hex constant '{raw}'"))
    } else if let Some(hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        let v =
            i128::from_str_radix(hex, 16).map_err(|_| format!("invalid hex constant '{raw}'"))?;
        Ok(-v)
    } else {
        s.parse::<i128>()
            .map_err(|_| format!("non-integer constant '{raw}'"))
    }
}
