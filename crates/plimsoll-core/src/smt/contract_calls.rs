//! Contract function call lowering (`Some`, `Ok`, `Err`, `str`/`&[u8]` predicates,
//! `tag`, payload enum constructors, and positional struct constructors).

use std::collections::BTreeMap;

use crate::smt::contract_lower::ContractScope;
use crate::smt::expr::ContractExpr;
use crate::smt::ops::push_obligation;
use crate::smt::payload::{VariantPayloadType, construct_payload_variant, resolve_payload_variant};
use crate::smt::slices::{
    EMPTY_BYTES_SMT, check_dynamic_u8_range, lower_contract_u8_byte, smt_bv8_to_u8,
    smt_has_control_chars_expr, smt_is_ascii_alphanumeric_expr, smt_is_ascii_printable_expr,
    smt_u8_to_bv8, static_contract_int,
};
use crate::smt::types::{IntKind, RustType, is_bv_mode, smt_is_ascii_expr};
use crate::smt::value::{SmtVal, types_compatible};

pub(crate) fn lower_contract_call(
    scope: &mut ContractScope<'_, '_>,
    name: &str,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    match name {
        "old" if args.len() == 1 => scope.lower(&args[0], &scope.ctx.old_env, expected),
        "Some" if args.len() == 1 => lower_some_ctor(scope, &args[0], env, expected),
        "Ok" | "Err" if args.len() == 1 => {
            lower_result_ctor(scope, name == "Ok", &args[0], env, expected)
        }
        "unwrap" if args.len() == 1 => match scope.lower(&args[0], env, None)? {
            SmtVal::Option { value, .. } => Ok(*value),
            SmtVal::Result { ok, .. } => Ok(*ok),
            _ => Err("`unwrap(...)` requires Option or Result in contract".to_string()),
        },
        "unwrap_or" if args.len() == 2 => lower_unwrap_or(scope, args, env),
        "tag" if args.len() == 1 => lower_tag_call(scope, &args[0], env),
        "forall" => crate::smt::quantifiers::lower_forall(scope, args, env),
        "exists" => crate::smt::quantifiers::lower_exists(scope, args, env),
        "count" => crate::smt::quantifiers::lower_count(scope, args, env),
        "permutation" => crate::smt::quantifiers::lower_permutation(scope, args, env),
        "starts_with"
        | "ends_with"
        | "contains"
        | "is_empty"
        | "is_ascii"
        | "is_ascii_printable"
        | "is_ascii_alphanumeric"
        | "has_control_chars"
        | "len"
        | "load"
        | "load_u8" => lower_seq_or_str_call(scope, name, args, env),
        _ => lower_custom_ctor(scope, name, args, env),
    }
}

fn lower_some_ctor(
    scope: &mut ContractScope<'_, '_>,
    arg: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let inner_hint = match expected {
        Some(RustType::Option(t)) => Some((**t).clone()),
        _ => None,
    };
    let val = scope.lower(arg, env, inner_hint.as_ref())?;
    if let Some(ref exp_inner) = inner_hint
        && !types_compatible(&val.rust_type(), exp_inner, scope.ctx.overflow)
    {
        return Err(format!(
            "mismatched `Some(...)` payload type in contract (expected {exp_inner:?}, got {:?})",
            val.rust_type()
        ));
    }
    let inner_ty = val.rust_type();
    Ok(SmtVal::Option {
        inner_ty,
        is_some: "true".to_string(),
        value: Box::new(val),
    })
}

fn lower_result_ctor(
    scope: &mut ContractScope<'_, '_>,
    is_ok: bool,
    arg: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
    expected: Option<&RustType>,
) -> Result<SmtVal, String> {
    let label = if is_ok { "Ok" } else { "Err" };
    let Some(RustType::Result(o, e)) = expected else {
        return Err(format!(
            "cannot infer `Result` type for `{label}(...)` in contract"
        ));
    };
    let expected_ok = (**o).clone();
    let expected_err = (**e).clone();
    let (ok, err, ok_ty, err_ty) = if is_ok {
        let ok_val = scope.lower(arg, env, Some(&expected_ok))?;
        let actual_ok = ok_val.rust_type();
        if !types_compatible(&actual_ok, &expected_ok, scope.ctx.overflow) {
            return Err(format!(
                "mismatched `Ok(...)` payload type in contract (expected {expected_ok:?}, got {actual_ok:?})"
            ));
        }
        (
            ok_val,
            expected_err.default_smt_val(scope.ctx.overflow),
            actual_ok,
            expected_err,
        )
    } else {
        let err_val = scope.lower(arg, env, Some(&expected_err))?;
        let actual_err = err_val.rust_type();
        if !types_compatible(&actual_err, &expected_err, scope.ctx.overflow) {
            return Err(format!(
                "mismatched `Err(...)` payload type in contract (expected {expected_err:?}, got {actual_err:?})"
            ));
        }
        (
            expected_ok.default_smt_val(scope.ctx.overflow),
            err_val,
            expected_ok,
            actual_err,
        )
    };
    Ok(SmtVal::Result {
        is_ok: if is_ok { "true" } else { "false" }.to_string(),
        ok: Box::new(ok),
        err: Box::new(err),
        ok_ty,
        err_ty,
    })
}

fn lower_unwrap_or(
    scope: &mut ContractScope<'_, '_>,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    match scope.lower(&args[0], env, None)? {
        SmtVal::Option {
            inner_ty: ty,
            is_some: tag,
            value: inner,
        }
        | SmtVal::Result {
            ok_ty: ty,
            is_ok: tag,
            ok: inner,
            ..
        } => {
            let def = scope.with_guard(&format!("(not {tag})"), |s| {
                s.lower(&args[1], env, Some(&ty))
            })?;
            SmtVal::ite(&tag, &inner, &def, scope.ctx.overflow)
        }
        _ => Err("`unwrap_or(...)` requires Option or Result in contract".to_string()),
    }
}

fn lower_tag_call(
    scope: &mut ContractScope<'_, '_>,
    arg: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    let val = scope.lower(arg, env, None)?;
    let raw_expr = match val {
        SmtVal::PayloadEnum { tag, .. } => tag,
        SmtVal::Scalar {
            ty: RustType::Enum { .. },
            expr,
        } => expr,
        _ => return Err("`tag(...)` requires an enum value in contract".to_string()),
    };
    let kind = IntKind {
        signed: false,
        bits: scope.ctx.ptr_bits,
    };
    let expr = if is_bv_mode(scope.ctx.overflow) {
        let width = kind.bv_width(scope.ctx.overflow);
        format!("((_ int2bv {width}) {raw_expr})")
    } else {
        raw_expr
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Int(kind),
        expr,
    })
}

fn lower_seq_or_str_call(
    scope: &mut ContractScope<'_, '_>,
    name: &str,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    if args.is_empty() {
        return Err(format!("missing argument for contract predicate '{name}'"));
    }
    let target = scope.lower(&args[0], env, None)?;
    let (ty, t_smt) = target.as_scalar()?;
    match ty {
        RustType::Str => lower_str_call(scope, name, t_smt, &args[1..], env),
        RustType::Bytes => lower_bytes_call(scope, name, t_smt, &args[1..], env),
        RustType::Seq { elem, .. } => {
            crate::smt::seq::lower_seq_contract_call(scope, name, elem, t_smt, &args[1..], env)
        }
        _ => Err(format!(
            "`{name}(...)` requires a string or byte-slice first argument"
        )),
    }
}

fn lower_str_call(
    scope: &mut ContractScope<'_, '_>,
    name: &str,
    t_smt: &str,
    rest: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    match name {
        "starts_with" | "ends_with" | "contains" if rest.len() == 1 => {
            let pat = scope.lower(&rest[0], env, Some(&RustType::Str))?;
            let (RustType::Str, p_smt) = pat.as_scalar()? else {
                return Err(format!("`{name}(s, p)` requires a string second argument"));
            };
            let expr = match name {
                "starts_with" => format!("(str.prefixof {p_smt} {t_smt})"),
                "ends_with" => format!("(str.suffixof {p_smt} {t_smt})"),
                _ => format!("(str.contains {t_smt} {p_smt})"),
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            })
        }
        "is_empty"
        | "is_ascii"
        | "is_ascii_printable"
        | "is_ascii_alphanumeric"
        | "has_control_chars"
            if rest.is_empty() =>
        {
            let expr = match name {
                "is_empty" => format!("(= {t_smt} \"\")"),
                "is_ascii" => smt_is_ascii_expr(t_smt),
                "is_ascii_printable" => smt_is_ascii_printable_expr(t_smt),
                "is_ascii_alphanumeric" => smt_is_ascii_alphanumeric_expr(t_smt),
                _ => smt_has_control_chars_expr(t_smt),
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            })
        }
        "len" if rest.is_empty() => {
            if is_bv_mode(scope.ctx.overflow) {
                return Err(
                    "`len(str)` is not supported in bit-vector overflow mode (fail-closed)"
                        .to_string(),
                );
            }
            push_obligation(
                scope.obligations,
                &scope.guard,
                "contract len(str) UTF-8 byte-length soundness (requires is_ascii)",
                smt_is_ascii_expr(t_smt),
            );
            Ok(SmtVal::Scalar {
                ty: RustType::Int(IntKind {
                    signed: false,
                    bits: scope.ctx.ptr_bits,
                }),
                expr: format!("(str.len {t_smt})"),
            })
        }
        _ => Err(format!(
            "unsupported or wrong-arity string contract predicate '{name}'"
        )),
    }
}

fn lower_bytes_call(
    scope: &mut ContractScope<'_, '_>,
    name: &str,
    b_smt: &str,
    rest: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    match name {
        "starts_with" | "ends_with" if rest.len() == 1 => {
            let pat = scope.lower(&rest[0], env, Some(&RustType::Bytes))?;
            let (RustType::Bytes, p_smt) = pat.as_scalar()? else {
                return Err(format!(
                    "`{name}(bytes, pat)` requires a byte-slice second argument"
                ));
            };
            let expr = if name == "starts_with" {
                format!("(seq.prefixof {p_smt} {b_smt})")
            } else {
                format!("(seq.suffixof {p_smt} {b_smt})")
            };
            Ok(SmtVal::Scalar {
                ty: RustType::Bool,
                expr,
            })
        }
        "contains" if rest.len() == 1 => lower_bytes_contains(scope, b_smt, &rest[0], env),
        "is_empty" if rest.is_empty() => Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(= {b_smt} {EMPTY_BYTES_SMT})"),
        }),
        "len" if rest.is_empty() => {
            if is_bv_mode(scope.ctx.overflow) {
                return Err(
                    "`len(bytes)` is not supported in bit-vector overflow mode (fail-closed)"
                        .to_string(),
                );
            }
            Ok(SmtVal::Scalar {
                ty: RustType::Int(IntKind {
                    signed: false,
                    bits: scope.ctx.ptr_bits,
                }),
                expr: format!("(seq.len {b_smt})"),
            })
        }
        "load" | "load_u8" if rest.len() == 1 => {
            if is_bv_mode(scope.ctx.overflow) {
                return Err(
                    "`load_u8(bytes, i)` is not supported in bit-vector overflow mode (fail-closed)"
                        .to_string(),
                );
            }
            let usize_kind = IntKind {
                signed: false,
                bits: scope.ctx.ptr_bits,
            };
            let idx = scope.lower(&rest[0], env, Some(&RustType::Int(usize_kind)))?;
            let (RustType::Int(_), i_smt) = idx.as_scalar()? else {
                return Err("`load_u8(bytes, i)` requires an integer index".to_string());
            };
            push_obligation(
                scope.obligations,
                &scope.guard,
                "contract load_u8(bytes, i) bounds check (0 <= i < len)",
                format!("(and (>= {i_smt} 0) (< {i_smt} (seq.len {b_smt})))"),
            );
            Ok(smt_bv8_to_u8(
                &format!("(seq.nth {b_smt} {i_smt})"),
                scope.ctx.overflow,
            ))
        }
        _ => Err(format!(
            "unsupported or wrong-arity byte-slice contract predicate '{name}'"
        )),
    }
}

fn lower_bytes_contains(
    scope: &mut ContractScope<'_, '_>,
    b_smt: &str,
    arg: &ContractExpr,
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    if matches!(arg, ContractExpr::Bytes(_) | ContractExpr::ByteList(_)) {
        let pat = scope.lower(arg, env, Some(&RustType::Bytes))?;
        let (RustType::Bytes, p_smt) = pat.as_scalar()? else {
            return Err("`contains(bytes, x)` requires a byte-slice argument".to_string());
        };
        return Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(seq.contains {b_smt} {p_smt})"),
        });
    }
    if static_contract_int(scope, arg, env)?.is_some() {
        let pat = lower_contract_u8_byte(scope, arg, env)?;
        let bv8 = smt_u8_to_bv8(&pat, scope.ctx.overflow)?;
        return Ok(SmtVal::Scalar {
            ty: RustType::Bool,
            expr: format!("(seq.contains {b_smt} (seq.unit {bv8}))"),
        });
    }
    let pat = scope.lower(arg, env, None)?;
    let expr = match pat.as_scalar()? {
        (RustType::Bytes, p_smt) => format!("(seq.contains {b_smt} {p_smt})"),
        (RustType::Int(_), _) => {
            check_dynamic_u8_range(scope, &pat)?;
            let bv8 = smt_u8_to_bv8(&pat, scope.ctx.overflow)?;
            format!("(seq.contains {b_smt} (seq.unit {bv8}))")
        }
        _ => {
            return Err(
                "`contains(bytes, x)` requires a `u8` byte or byte-slice argument".to_string(),
            );
        }
    };
    Ok(SmtVal::Scalar {
        ty: RustType::Bool,
        expr,
    })
}

fn lower_custom_ctor(
    scope: &mut ContractScope<'_, '_>,
    name: &str,
    args: &[ContractExpr],
    env: &BTreeMap<String, SmtVal>,
) -> Result<SmtVal, String> {
    let ptr_width = scope.ctx.pointer_width();
    if let Some((enum_name, variants, idx)) =
        resolve_payload_variant(scope.ctx.module, ptr_width, name)?
    {
        let variant = &variants[idx];
        let keyed = variant.keyed_fields();
        if matches!(variant.payload, VariantPayloadType::Unit) || args.len() != keyed.len() {
            return Err(format!(
                "wrong number of arguments for enum variant '{name}' in contract (expected {}, got {})",
                keyed.len(),
                args.len()
            ));
        }
        let mut active_fields = BTreeMap::new();
        for ((fkey, fty), arg_expr) in keyed.into_iter().zip(args.iter()) {
            let val = scope.lower(arg_expr, env, Some(fty))?;
            if !types_compatible(&val.rust_type(), fty, scope.ctx.overflow) {
                return Err(format!(
                    "mismatched payload field '{fkey}' in '{name}(...)' contract (expected {fty:?}, got {:?})",
                    val.rust_type()
                ));
            }
            active_fields.insert(fkey, val);
        }
        return Ok(construct_payload_variant(
            &enum_name,
            &variants,
            idx,
            active_fields,
            scope.ctx.overflow,
        ));
    }

    if scope.ctx.module.structs.contains_key(name) {
        let RustType::Struct {
            name: sname,
            fields,
        } = RustType::parse(name, scope.ctx.module, ptr_width)?
        else {
            return Err(format!("expected struct type '{name}'"));
        };
        if args.len() != fields.len() {
            return Err(format!(
                "wrong number of arguments for struct '{sname}' in contract (expected {}, got {})",
                fields.len(),
                args.len()
            ));
        }
        let mut field_vals = BTreeMap::new();
        for ((fname, fty), arg_expr) in fields.iter().zip(args.iter()) {
            let val = scope.lower(arg_expr, env, Some(fty))?;
            if !types_compatible(&val.rust_type(), fty, scope.ctx.overflow) {
                return Err(format!(
                    "mismatched struct field '{fname}' in '{sname}(...)' contract (expected {fty:?}, got {:?})",
                    val.rust_type()
                ));
            }
            field_vals.insert(fname.clone(), val);
        }
        return Ok(SmtVal::Struct {
            name: sname,
            fields: field_vals,
        });
    }

    Err(format!("unsupported contract function '{name}'"))
}
