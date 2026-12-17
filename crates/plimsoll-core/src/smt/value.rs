//! Scalarized SMT-LIB2 value representation (`SmtVal`) with `ite` and equality helpers.

use std::collections::BTreeMap;

use crate::smt::payload::{
    PayloadVariant, eq_payload_enum, ite_payload_enum, payload_variants_compatible,
};
use crate::smt::types::{IntKind, RustType, is_bv_mode};
use crate::spec::OverflowMode;

/// Scalarized SMT-LIB2 representation of a Rust value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtVal {
    /// Atomic scalar (`Bool`, `Int`, `BitVec`, or `Enum` discriminant).
    Scalar {
        /// Rust type.
        ty: RustType,
        /// SMT-LIB2 expression.
        expr: String,
    },
    /// Scalarized `Option<T>`.
    Option {
        /// Inner type `T`.
        inner_ty: RustType,
        /// SMT-LIB2 `Bool` expression indicating `Some`.
        is_some: String,
        /// SMT-LIB2 payload expression.
        value: Box<SmtVal>,
    },
    /// Scalarized `Result<T, E>`.
    Result {
        /// Ok type `T`.
        ok_ty: RustType,
        /// Err type `E`.
        err_ty: RustType,
        /// SMT-LIB2 `Bool` expression indicating `Ok`.
        is_ok: String,
        /// Ok payload expression.
        ok: Box<SmtVal>,
        /// Err payload expression.
        err: Box<SmtVal>,
    },
    /// Scalarized struct fields.
    Struct {
        /// Struct type name.
        name: String,
        /// Field values keyed by field name.
        fields: BTreeMap<String, SmtVal>,
    },
    /// Scalarized algebraic payload `enum` (`tag` discriminant + per-variant payload maps).
    PayloadEnum {
        /// Enum type name.
        name: String,
        /// Ordered variant definitions.
        variants: Vec<PayloadVariant>,
        /// SMT-LIB2 `Int` expression for the active variant discriminant.
        tag: String,
        /// Per-variant payload values keyed by variant name and field key.
        payloads: BTreeMap<String, BTreeMap<String, SmtVal>>,
    },
    /// Unit `()`.
    Unit,
}

impl SmtVal {
    /// Returns the underlying scalar SMT-LIB2 string if this value is scalar.
    pub fn as_scalar(&self) -> Result<(&RustType, &str), String> {
        match self {
            Self::Scalar { ty, expr } => Ok((ty, expr.as_str())),
            _ => Err("expected scalar value in SMT expression".to_string()),
        }
    }

    /// Returns the [`RustType`] of this value.
    pub fn rust_type(&self) -> RustType {
        match self {
            Self::Scalar { ty, .. } => ty.clone(),
            Self::Option { inner_ty, .. } => RustType::Option(Box::new(inner_ty.clone())),
            Self::Result { ok_ty, err_ty, .. } => {
                RustType::Result(Box::new(ok_ty.clone()), Box::new(err_ty.clone()))
            }
            Self::Struct { name, fields } => RustType::Struct {
                name: name.clone(),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), v.rust_type()))
                    .collect(),
            },
            Self::PayloadEnum { name, variants, .. } => RustType::PayloadEnum {
                name: name.clone(),
                variants: variants.clone(),
            },
            Self::Unit => RustType::Unit,
        }
    }

    /// Combines two values of identical shape with an SMT-LIB2 `ite`.
    pub fn ite(
        cond: &str,
        then_val: &Self,
        else_val: &Self,
        overflow: OverflowMode,
    ) -> Result<Self, String> {
        match (then_val, else_val) {
            (Self::Scalar { ty: t1, expr: e1 }, Self::Scalar { ty: t2, expr: e2 })
                if scalars_compatible(t1, t2, overflow) =>
            {
                Ok(Self::Scalar {
                    ty: t1.clone(),
                    expr: format!("(ite {cond} {e1} {e2})"),
                })
            }
            (
                Self::Option {
                    inner_ty,
                    is_some: s1,
                    value: v1,
                },
                Self::Option {
                    is_some: s2,
                    value: v2,
                    ..
                },
            ) => Ok(Self::Option {
                inner_ty: inner_ty.clone(),
                is_some: format!("(ite {cond} {s1} {s2})"),
                value: Box::new(Self::ite(cond, v1, v2, overflow)?),
            }),
            (
                Self::Result {
                    ok_ty,
                    err_ty,
                    is_ok: o1,
                    ok: v1,
                    err: e1,
                },
                Self::Result {
                    is_ok: o2,
                    ok: v2,
                    err: e2,
                    ..
                },
            ) => Ok(Self::Result {
                ok_ty: ok_ty.clone(),
                err_ty: err_ty.clone(),
                is_ok: format!("(ite {cond} {o1} {o2})"),
                ok: Box::new(Self::ite(cond, v1, v2, overflow)?),
                err: Box::new(Self::ite(cond, e1, e2, overflow)?),
            }),
            (
                Self::Struct {
                    name: n1,
                    fields: f1,
                },
                Self::Struct {
                    name: n2,
                    fields: f2,
                },
            ) if short_type_name(n1) == short_type_name(n2) && f1.len() == f2.len() => {
                let mut merged = BTreeMap::new();
                for (k, v1) in f1 {
                    let v2 = f2
                        .get(k)
                        .ok_or_else(|| format!("mismatched struct field '{k}' in ite"))?;
                    merged.insert(k.clone(), Self::ite(cond, v1, v2, overflow)?);
                }
                Ok(Self::Struct {
                    name: n1.clone(),
                    fields: merged,
                })
            }
            (Self::PayloadEnum { .. }, Self::PayloadEnum { .. }) => {
                ite_payload_enum(cond, then_val, else_val, overflow)
            }
            (Self::Unit, Self::Unit) => Ok(Self::Unit),
            _ => Err("incompatible branch types in conditional expression".to_string()),
        }
    }

    /// Produces an SMT-LIB2 equality formula `a == b`.
    pub fn eq_smt(a: &Self, b: &Self, overflow: OverflowMode) -> Result<String, String> {
        match (a, b) {
            (Self::Scalar { ty: t1, expr: e1 }, Self::Scalar { ty: t2, expr: e2 })
                if scalars_compatible(t1, t2, overflow) =>
            {
                Ok(format!("(= {e1} {e2})"))
            }
            (
                Self::Option {
                    is_some: s1,
                    value: v1,
                    ..
                },
                Self::Option {
                    is_some: s2,
                    value: v2,
                    ..
                },
            ) => {
                let val_eq = Self::eq_smt(v1, v2, overflow)?;
                Ok(format!("(and (= {s1} {s2}) (=> {s1} {val_eq}))"))
            }
            (
                Self::Result {
                    is_ok: o1,
                    ok: v1,
                    err: e1,
                    ..
                },
                Self::Result {
                    is_ok: o2,
                    ok: v2,
                    err: e2,
                    ..
                },
            ) => {
                let ok_eq = Self::eq_smt(v1, v2, overflow)?;
                let err_eq = Self::eq_smt(e1, e2, overflow)?;
                Ok(format!("(and (= {o1} {o2}) (ite {o1} {ok_eq} {err_eq}))"))
            }
            (
                Self::Struct {
                    name: n1,
                    fields: f1,
                },
                Self::Struct {
                    name: n2,
                    fields: f2,
                },
            ) if short_type_name(n1) == short_type_name(n2) && f1.len() == f2.len() => {
                let mut parts = Vec::new();
                for (k, v1) in f1 {
                    let v2 = f2
                        .get(k)
                        .ok_or_else(|| format!("mismatched struct field '{k}' in equality"))?;
                    parts.push(Self::eq_smt(v1, v2, overflow)?);
                }
                if parts.is_empty() {
                    Ok("true".to_string())
                } else {
                    Ok(format!("(and {})", parts.join(" ")))
                }
            }
            (Self::PayloadEnum { .. }, Self::PayloadEnum { .. }) => eq_payload_enum(a, b, overflow),
            (Self::Unit, Self::Unit) => Ok("true".to_string()),
            _ => Err("incompatible types in equality comparison".to_string()),
        }
    }
}

/// Returns `true` when two [`RustType`] values represent the exact same Rust type
/// (comparing struct fields by name rather than map iteration order).
pub(crate) fn same_rust_type(t1: &RustType, t2: &RustType) -> bool {
    match (t1, t2) {
        (RustType::Bool, RustType::Bool)
        | (RustType::Str, RustType::Str)
        | (RustType::Bytes, RustType::Bytes)
        | (RustType::Unit, RustType::Unit) => true,
        (RustType::Int(k1), RustType::Int(k2)) => k1 == k2,
        (
            RustType::Seq {
                elem: e1,
                fixed_len: l1,
            },
            RustType::Seq {
                elem: e2,
                fixed_len: l2,
            },
        ) => same_rust_type(e1, e2) && l1 == l2,
        (RustType::Enum { name: n1, .. }, RustType::Enum { name: n2, .. }) => {
            short_type_name(n1) == short_type_name(n2)
        }
        (
            RustType::PayloadEnum {
                name: n1,
                variants: v1,
            },
            RustType::PayloadEnum {
                name: n2,
                variants: v2,
            },
        ) => short_type_name(n1) == short_type_name(n2) && v1 == v2,
        (RustType::Option(a), RustType::Option(b)) => same_rust_type(a, b),
        (RustType::Result(o1, e1), RustType::Result(o2, e2)) => {
            same_rust_type(o1, o2) && same_rust_type(e1, e2)
        }
        (
            RustType::Struct {
                name: n1,
                fields: f1,
            },
            RustType::Struct {
                name: n2,
                fields: f2,
            },
        ) => {
            short_type_name(n1) == short_type_name(n2)
                && f1.len() == f2.len()
                && f1.iter().all(|(k1, ft1)| {
                    f2.iter()
                        .find(|(k2, _)| k2 == k1)
                        .is_some_and(|(_, ft2)| same_rust_type(ft1, ft2))
                })
        }
        _ => false,
    }
}

pub(crate) fn short_type_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// Returns `true` when two [`RustType`] values have compatible SMT sorts under `overflow`.
pub(crate) fn types_compatible(t1: &RustType, t2: &RustType, overflow: OverflowMode) -> bool {
    match (t1, t2) {
        (RustType::Bool, RustType::Bool)
        | (RustType::Str, RustType::Str)
        | (RustType::Bytes, RustType::Bytes)
        | (RustType::Unit, RustType::Unit) => true,
        (RustType::Enum { name: n1, .. }, RustType::Enum { name: n2, .. }) => {
            short_type_name(n1) == short_type_name(n2)
        }
        (
            RustType::PayloadEnum {
                name: n1,
                variants: v1,
            },
            RustType::PayloadEnum {
                name: n2,
                variants: v2,
            },
        ) => {
            short_type_name(n1) == short_type_name(n2)
                && payload_variants_compatible(v1, v2, overflow)
        }
        (RustType::Int(k1), RustType::Int(k2)) => k1 == k2 || !is_bv_mode(overflow),
        (RustType::Seq { elem: e1, .. }, RustType::Seq { elem: e2, .. }) => {
            types_compatible(e1, e2, overflow)
        }
        (RustType::Option(a), RustType::Option(b)) => types_compatible(a, b, overflow),
        (RustType::Result(o1, e1), RustType::Result(o2, e2)) => {
            types_compatible(o1, o2, overflow) && types_compatible(e1, e2, overflow)
        }
        (
            RustType::Struct {
                name: n1,
                fields: f1,
            },
            RustType::Struct {
                name: n2,
                fields: f2,
            },
        ) => {
            short_type_name(n1) == short_type_name(n2)
                && f1.len() == f2.len()
                && f1.iter().all(|(k1, ft1)| {
                    f2.iter()
                        .find(|(k2, _)| k2 == k1)
                        .is_some_and(|(_, ft2)| types_compatible(ft1, ft2, overflow))
                })
        }
        _ => false,
    }
}

fn scalars_compatible(t1: &RustType, t2: &RustType, overflow: OverflowMode) -> bool {
    match (t1, t2) {
        (RustType::Bool, RustType::Bool)
        | (RustType::Str, RustType::Str)
        | (RustType::Bytes, RustType::Bytes) => true,
        (RustType::Enum { name: n1, .. }, RustType::Enum { name: n2, .. }) => n1 == n2,
        (RustType::Seq { elem: e1, .. }, RustType::Seq { elem: e2, .. }) => {
            scalars_compatible(e1, e2, overflow)
        }
        (RustType::Int(k1), RustType::Int(k2)) => k1 == k2 || !is_bv_mode(overflow),
        _ => false,
    }
}

/// Validates that a compile-time integer literal or constant fits within `kind`'s inclusive range.
pub(crate) fn validate_int_literal(kind: IntKind, value: i128) -> Result<(), String> {
    let in_range = match (kind.signed, kind.bits) {
        (true, 8) => (i128::from(i8::MIN)..=i128::from(i8::MAX)).contains(&value),
        (true, 16) => (i128::from(i16::MIN)..=i128::from(i16::MAX)).contains(&value),
        (true, 32) => (i128::from(i32::MIN)..=i128::from(i32::MAX)).contains(&value),
        (true, 64) => (i128::from(i64::MIN)..=i128::from(i64::MAX)).contains(&value),
        (true, 128) => true,
        (false, 8) => (0..=i128::from(u8::MAX)).contains(&value),
        (false, 16) => (0..=i128::from(u16::MAX)).contains(&value),
        (false, 32) => (0..=i128::from(u32::MAX)).contains(&value),
        (false, 64) => (0..=i128::from(u64::MAX)).contains(&value),
        (false, 128) => value >= 0,
        _ => false,
    };
    if in_range {
        Ok(())
    } else {
        Err(format!(
            "integer literal {value} is out of range for {kind:?} (fail-closed)"
        ))
    }
}
