//! Scalarized SMT-LIB2 value representation (`SmtVal`) with `ite` and equality helpers.

use std::collections::BTreeMap;

use crate::smt::types::RustType;

/// Scalarized SMT-LIB2 representation of a Rust value.
#[derive(Debug, Clone)]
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
            Self::Unit => RustType::Unit,
        }
    }

    /// Combines two values of identical shape with an SMT-LIB2 `ite`.
    pub fn ite(cond: &str, then_val: &Self, else_val: &Self) -> Result<Self, String> {
        match (then_val, else_val) {
            (Self::Scalar { ty: t1, expr: e1 }, Self::Scalar { expr: e2, .. }) => {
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
                value: Box::new(Self::ite(cond, v1, v2)?),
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
                ok: Box::new(Self::ite(cond, v1, v2)?),
                err: Box::new(Self::ite(cond, e1, e2)?),
            }),
            (Self::Struct { name, fields: f1 }, Self::Struct { fields: f2, .. }) => {
                let mut merged = BTreeMap::new();
                for (k, v1) in f1 {
                    let v2 = f2
                        .get(k)
                        .ok_or_else(|| format!("mismatched struct field '{k}' in ite"))?;
                    merged.insert(k.clone(), Self::ite(cond, v1, v2)?);
                }
                Ok(Self::Struct {
                    name: name.clone(),
                    fields: merged,
                })
            }
            (Self::Unit, Self::Unit) => Ok(Self::Unit),
            _ => Err("incompatible branch types in conditional expression".to_string()),
        }
    }

    /// Produces an SMT-LIB2 equality formula `a == b`.
    pub fn eq_smt(a: &Self, b: &Self) -> Result<String, String> {
        match (a, b) {
            (Self::Scalar { expr: e1, .. }, Self::Scalar { expr: e2, .. }) => {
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
                let val_eq = Self::eq_smt(v1, v2)?;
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
                let ok_eq = Self::eq_smt(v1, v2)?;
                let err_eq = Self::eq_smt(e1, e2)?;
                Ok(format!("(and (= {o1} {o2}) (ite {o1} {ok_eq} {err_eq}))"))
            }
            (Self::Struct { fields: f1, .. }, Self::Struct { fields: f2, .. }) => {
                let mut parts = Vec::new();
                for (k, v1) in f1 {
                    let v2 = f2
                        .get(k)
                        .ok_or_else(|| format!("mismatched struct field '{k}' in equality"))?;
                    parts.push(Self::eq_smt(v1, v2)?);
                }
                if parts.is_empty() {
                    Ok("true".to_string())
                } else {
                    Ok(format!("(and {})", parts.join(" ")))
                }
            }
            (Self::Unit, Self::Unit) => Ok("true".to_string()),
            _ => Err("incompatible types in equality comparison".to_string()),
        }
    }
}
