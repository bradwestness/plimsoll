//! Struct literals, `..base` struct field updates, payload enum struct-variant constructors,
//! nested field assignments, and `?` early-return lowering with `From::from`.

use std::collections::{BTreeMap, BTreeSet};

use syn::{Expr, ExprAssign, ExprStruct, ExprTry};

use crate::smt::lower::LowerCtx;
use crate::smt::ops::emit_int_binop;
use crate::smt::payload::{VariantPayloadType, construct_payload_variant, resolve_payload_variant};
use crate::smt::types::RustType;
use crate::smt::value::{SmtVal, same_rust_type};

const MAX_FROM_DEPTH: usize = 8;

/// Lowers `MyStruct { a: 1, b, ..base }` and `MyEnum::StructVariant { x: 1, y: 2 }`.
pub fn lower_struct_expr(
    ctx: &mut LowerCtx<'_>,
    es: &ExprStruct,
    _expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let raw_joined = es
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    let joined = if raw_joined == "Self" {
        ctx.self_type
            .clone()
            .ok_or_else(|| "`Self { ... }` used outside an inherent impl block".to_string())?
    } else if let Some(rest) = raw_joined.strip_prefix("Self::") {
        let st = ctx
            .self_type
            .as_deref()
            .ok_or_else(|| "`Self::Variant { ... }` used outside an impl block".to_string())?;
        format!("{st}::{rest}")
    } else {
        raw_joined
    };

    let ptr_width = ctx.pointer_width();
    if let Some((enum_name, variants, idx)) =
        resolve_payload_variant(ctx.module, ptr_width, &joined)?
    {
        return lower_enum_struct_variant(ctx, es, &joined, &enum_name, &variants, idx);
    }

    let struct_name = if ctx.module.structs.contains_key(&joined) {
        joined.clone()
    } else {
        es.path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .filter(|last| ctx.module.structs.contains_key(last))
            .ok_or_else(|| format!("unknown struct '{joined}' in SMT lowering (fail-closed)"))?
    };
    let struct_ty = RustType::parse(&struct_name, ctx.module, ptr_width)?;
    let RustType::Struct {
        name,
        fields: declared,
    } = &struct_ty
    else {
        return Err(format!("expected struct type '{struct_name}'"));
    };
    let declared_map: BTreeMap<&str, &RustType> =
        declared.iter().map(|(k, t)| (k.as_str(), t)).collect();

    let mut field_vals = if let Some(rest_expr) = &es.rest {
        let rest_val = ctx.lower_rust_expr(rest_expr, Some(&struct_ty))?;
        match rest_val {
            SmtVal::Struct {
                name: rname,
                fields: rfields,
            } if rname == *name => rfields,
            _ => {
                return Err(format!(
                    "struct update `..base` for '{name}' must evaluate to '{name}'"
                ));
            }
        }
    } else {
        BTreeMap::new()
    };

    let mut seen = BTreeSet::new();
    for fv in &es.fields {
        let fname = member_to_string(&fv.member);
        let Some(&fty) = declared_map.get(fname.as_str()) else {
            return Err(format!("unknown field '{fname}' on struct '{name}'"));
        };
        if !seen.insert(fname.clone()) {
            return Err(format!("duplicate field '{fname}' on struct '{name}'"));
        }
        let val = ctx.lower_rust_expr(&fv.expr, Some(fty))?;
        if !same_rust_type(&val.rust_type(), fty) {
            return Err(format!(
                "mismatched type for field '{fname}' of '{name}' (expected {fty:?}, got {:?})",
                val.rust_type()
            ));
        }
        field_vals.insert(fname, val);
    }

    if es.rest.is_none() && field_vals.len() != declared.len() {
        return Err(format!("missing field(s) in struct literal '{name}'"));
    }

    Ok(SmtVal::Struct {
        name: name.clone(),
        fields: field_vals,
    })
}

fn lower_enum_struct_variant(
    ctx: &mut LowerCtx<'_>,
    es: &ExprStruct,
    joined: &str,
    enum_name: &str,
    variants: &[crate::smt::payload::PayloadVariant],
    idx: usize,
) -> Result<SmtVal, String> {
    if es.rest.is_some() {
        return Err(format!(
            "struct update `..base` is not valid on enum variant '{joined}'"
        ));
    }
    let variant = &variants[idx];
    let VariantPayloadType::Struct(declared) = &variant.payload else {
        return Err(format!(
            "enum variant '{joined}' is not a struct variant (fail-closed)"
        ));
    };
    let declared_map: BTreeMap<&str, &RustType> =
        declared.iter().map(|(k, t)| (k.as_str(), t)).collect();
    let mut active = BTreeMap::new();
    for fv in &es.fields {
        let fname = member_to_string(&fv.member);
        let Some(&fty) = declared_map.get(fname.as_str()) else {
            return Err(format!("unknown field '{fname}' on variant '{joined}'"));
        };
        if active.contains_key(&fname) {
            return Err(format!("duplicate field '{fname}' on variant '{joined}'"));
        }
        let val = ctx.lower_rust_expr(&fv.expr, Some(fty))?;
        if !same_rust_type(&val.rust_type(), fty) {
            return Err(format!(
                "mismatched type for field '{fname}' of '{joined}' (expected {fty:?}, got {:?})",
                val.rust_type()
            ));
        }
        active.insert(fname, val);
    }
    if active.len() != declared.len() {
        return Err(format!(
            "missing field(s) in enum variant literal '{joined}'"
        ));
    }
    Ok(construct_payload_variant(
        enum_name,
        variants,
        idx,
        active,
        ctx.overflow,
    ))
}

/// Lowers Rust's `?` operator on `Option<T>` and `Result<T, E>` (with `From::from` error conversion).
pub fn lower_try_expr(ctx: &mut LowerCtx<'_>, try_expr: &ExprTry) -> Result<SmtVal, String> {
    let inner = ctx.lower_rust_expr(&try_expr.expr, None)?;
    match inner {
        SmtVal::Option { is_some, value, .. } => {
            let RustType::Option(ret_inner) = ctx.ret_type.clone() else {
                return Err(
                    "`?` on `Option` requires enclosing function to return `Option<...>`"
                        .to_string(),
                );
            };
            let err_guard = ctx.and_path(&format!("(not {is_some})"));
            let none_ret = SmtVal::Option {
                is_some: "false".to_string(),
                value: Box::new(ret_inner.default_smt_val(ctx.overflow)),
                inner_ty: *ret_inner,
            };
            ctx.early_returns
                .push((err_guard, none_ret, ctx.unwound_env()));
            ctx.path_cond = ctx.and_path(&is_some);
            Ok(*value)
        }
        SmtVal::Result {
            is_ok,
            ok,
            err,
            err_ty,
            ..
        } => {
            let RustType::Result(ret_ok, ret_err) = ctx.ret_type.clone() else {
                return Err(
                    "`?` on `Result` requires enclosing function to return `Result<..., ...>`"
                        .to_string(),
                );
            };
            let err_guard = ctx.and_path(&format!("(not {is_ok})"));
            let converted_err = lower_from_conversion(ctx, *err, &err_ty, &ret_err, &err_guard)?;
            let err_ret = SmtVal::Result {
                is_ok: "false".to_string(),
                ok: Box::new(ret_ok.default_smt_val(ctx.overflow)),
                err: Box::new(converted_err),
                ok_ty: *ret_ok,
                err_ty: *ret_err,
            };
            ctx.early_returns
                .push((err_guard, err_ret, ctx.unwound_env()));
            ctx.path_cond = ctx.and_path(&is_ok);
            Ok(*ok)
        }
        _ => Err(
            "`?` operator is only supported on `Option<T>` and `Result<T, E>` (fail-closed)"
                .to_string(),
        ),
    }
}

/// Converts `src_val` (of `src_ty`) into `dst_ty` using identity `From<T> for T` or a verified
/// `impl From<Src> for Dst` declared in the current module.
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
    let Some(fi) = ctx
        .module
        .from_impls
        .get(&(src_key.clone(), dst_key.clone()))
    else {
        return Err(format!(
            "no verified `impl From<{src_key}> for {dst_key}>` found in module (fail-closed)"
        ));
    };

    let mut child_env = BTreeMap::new();
    child_env.insert(fi.param_name.clone(), src_val);
    let mut child = LowerCtx {
        overflow: ctx.overflow,
        panic_mode: ctx.panic_mode,
        ptr_bits: ctx.ptr_bits,
        module: ctx.module,
        constants: ctx.constants.clone(),
        old_env: child_env.clone(),
        env: child_env,
        ret_type: dst_ty.clone(),
        self_type: Some(fi.target_ty.clone()),
        path_cond: guard.to_string(),
        obligations: Vec::new(),
        early_returns: Vec::new(),
        shadow_stack: Vec::new(),
        terminated: false,
        from_depth: ctx.from_depth + 1,
    };

    let tail = child.lower_block(&fi.block, Some(dst_ty))?;
    let (res_val, _) = child.finalize_returns(tail)?;
    ctx.obligations.extend(child.obligations);

    if !same_rust_type(&res_val.rust_type(), dst_ty) {
        return Err(format!(
            "`From<{src_key}>::from` returned {:?}, expected {dst_ty:?}",
            res_val.rust_type()
        ));
    }
    Ok(res_val)
}

/// Lowers direct or nested struct field assignments (`self.a.b = v`) and local reassignments (`x = v`).
pub fn lower_assign(ctx: &mut LowerCtx<'_>, assign: &ExprAssign) -> Result<SmtVal, String> {
    let Some((root, path)) = extract_field_chain(&assign.left) else {
        return Err(
            "unsupported assignment target in SMT lowering (expected variable or struct field path)"
                .to_string(),
        );
    };
    let target_ty = {
        let existing = ctx
            .env
            .get(&root)
            .ok_or_else(|| format!("unknown assignment target '{root}'"))?;
        read_field_chain(existing, &path)?.rust_type()
    };
    let rhs = ctx.lower_rust_expr(&assign.right, Some(&target_ty))?;
    if ctx.terminated {
        return Ok(SmtVal::Unit);
    }
    if !same_rust_type(&rhs.rust_type(), &target_ty) {
        return Err(format!(
            "mismatched assignment type for '{root}' (expected {target_ty:?}, got {:?})",
            rhs.rust_type()
        ));
    }
    let current = ctx
        .env
        .get(&root)
        .cloned()
        .ok_or_else(|| format!("unknown assignment target '{root}'"))?;
    let updated = write_field_chain(current, &path, rhs)?;
    ctx.env.insert(root, updated);
    Ok(SmtVal::Unit)
}

/// Lowers compound assignments (`+=`, `-=`, `*=`, etc.) on local variables or nested struct fields.
pub fn lower_compound_assign(
    ctx: &mut LowerCtx<'_>,
    op: &str,
    left: &Expr,
    right: &Expr,
) -> Result<SmtVal, String> {
    let Some((root, path)) = extract_field_chain(left) else {
        return Err("unsupported compound assignment target in SMT lowering".to_string());
    };
    let kind = {
        let existing = ctx
            .env
            .get(&root)
            .ok_or_else(|| format!("unknown assignment target '{root}'"))?;
        let cur = read_field_chain(existing, &path)?;
        let (RustType::Int(kind), _) = cur.as_scalar()? else {
            return Err("compound assignment requires an integer target".to_string());
        };
        *kind
    };
    let rhs = ctx.lower_rust_expr(right, Some(&RustType::Int(kind)))?;
    if ctx.terminated {
        return Ok(SmtVal::Unit);
    }
    let (RustType::Int(rkind), r_smt) = rhs.as_scalar()? else {
        return Err("compound assignment requires an integer right-hand side".to_string());
    };
    if *rkind != kind {
        return Err(format!(
            "mismatched integer types in compound assignment (`{kind:?}` vs `{rkind:?}`)"
        ));
    }
    let r_smt = r_smt.to_string();
    let current = ctx
        .env
        .get(&root)
        .cloned()
        .ok_or_else(|| format!("unknown assignment target '{root}'"))?;
    let cur_smt = {
        let cur = read_field_chain(&current, &path)?;
        let (_, smt) = cur.as_scalar()?;
        smt.to_string()
    };
    let new_val = emit_int_binop(
        op,
        kind,
        &cur_smt,
        &r_smt,
        ctx.overflow,
        &ctx.path_cond,
        &mut ctx.obligations,
    )?;
    let updated = write_field_chain(current, &path, new_val)?;
    ctx.env.insert(root, updated);
    Ok(SmtVal::Unit)
}

fn extract_field_chain(expr: &Expr) -> Option<(String, Vec<String>)> {
    match expr {
        Expr::Paren(p) => extract_field_chain(&p.expr),
        Expr::Group(g) => extract_field_chain(&g.expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => extract_field_chain(&u.expr),
        Expr::Path(p) => Some((p.path.get_ident()?.to_string(), Vec::new())),
        Expr::Field(f) => {
            let (root, mut chain) = extract_field_chain(&f.base)?;
            chain.push(member_to_string(&f.member));
            Some((root, chain))
        }
        _ => None,
    }
}

fn is_lossless_int_from(src: crate::smt::types::IntKind, dst: crate::smt::types::IntKind) -> bool {
    src.bits < dst.bits && (src.signed == dst.signed || (!src.signed && dst.signed))
}

fn lower_lossless_int_from(
    src_val: &SmtVal,
    src_k: crate::smt::types::IntKind,
    dst_k: crate::smt::types::IntKind,
    overflow: crate::spec::OverflowMode,
) -> Result<SmtVal, String> {
    let (_, smt) = src_val.as_scalar()?;
    let expr = if crate::smt::types::is_bv_mode(overflow) {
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

fn read_field_chain<'a>(val: &'a SmtVal, path: &[String]) -> Result<&'a SmtVal, String> {
    let Some((first, rest)) = path.split_first() else {
        return Ok(val);
    };
    let SmtVal::Struct { name, fields } = val else {
        return Err(format!("field '.{first}' on non-struct value"));
    };
    let next = fields
        .get(first)
        .ok_or_else(|| format!("unknown field '.{first}' on struct '{name}'"))?;
    read_field_chain(next, rest)
}

fn write_field_chain(val: SmtVal, path: &[String], new_val: SmtVal) -> Result<SmtVal, String> {
    let Some((first, rest)) = path.split_first() else {
        return Ok(new_val);
    };
    let SmtVal::Struct { name, mut fields } = val else {
        return Err(format!("field '.{first}' on non-struct value"));
    };
    let cur = fields
        .remove(first)
        .ok_or_else(|| format!("unknown field '.{first}' on struct '{name}'"))?;
    let updated = write_field_chain(cur, rest, new_val)?;
    fields.insert(first.clone(), updated);
    Ok(SmtVal::Struct { name, fields })
}

fn member_to_string(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(id) => id.to_string(),
        syn::Member::Unnamed(idx) => idx.index.to_string(),
    }
}

/// Formats a [`RustType`] into its canonical compact type string matching `exports.rs` keys.
pub(crate) fn rust_type_key(ty: &RustType) -> String {
    match ty {
        RustType::Bool => "bool".to_string(),
        RustType::Str => "String".to_string(),
        RustType::Bytes => "&[u8]".to_string(),
        RustType::Unit => "()".to_string(),
        RustType::Int(k) => match (k.signed, k.bits) {
            (true, 8) => "i8".to_string(),
            (true, 16) => "i16".to_string(),
            (true, 32) => "i32".to_string(),
            (true, 128) => "i128".to_string(),
            (true, _) => "i64".to_string(),
            (false, 8) => "u8".to_string(),
            (false, 16) => "u16".to_string(),
            (false, 32) => "u32".to_string(),
            (false, 128) => "u128".to_string(),
            (false, _) => "u64".to_string(),
        },
        RustType::Option(inner) => format!("Option<{}>", rust_type_key(inner)),
        RustType::Result(ok, err) => {
            format!("Result<{},{}>", rust_type_key(ok), rust_type_key(err))
        }
        RustType::Enum { name, .. }
        | RustType::PayloadEnum { name, .. }
        | RustType::Struct { name, .. } => name.clone(),
    }
}
