//! Algebraic payload `enum` SMT representation, scalarization, equality, `ite`, and resolution.

use std::collections::{BTreeMap, BTreeSet};

use crate::analyzer::ParsedModule;
use crate::analyzer::exports::{EnumVariantFields, EnumVariantInfo};
use crate::smt::types::RustType;
use crate::smt::value::{SmtVal, types_compatible};
use crate::spec::{OverflowMode, PointerWidth};

/// Payload field layout for a single variant of a [`RustType::PayloadEnum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariantPayloadType {
    /// Unit variant with no payload fields.
    Unit,
    /// Tuple variant with ordered positional payload types.
    Tuple(Vec<RustType>),
    /// Struct variant with ordered `(field_name, field_type)` pairs.
    Struct(Vec<(String, RustType)>),
}

/// Variant metadata for a [`RustType::PayloadEnum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadVariant {
    /// Variant identifier.
    pub name: String,
    /// Payload field layout.
    pub payload: VariantPayloadType,
}

impl PayloadVariant {
    /// Returns the ordered `(field_key, field_type)` pairs for this variant
    /// (`"0"`, `"1"`, ... for tuple variants; named keys for struct variants).
    pub fn keyed_fields(&self) -> Vec<(String, &RustType)> {
        match &self.payload {
            VariantPayloadType::Unit => Vec::new(),
            VariantPayloadType::Tuple(tys) => tys
                .iter()
                .enumerate()
                .map(|(i, t)| (i.to_string(), t))
                .collect(),
            VariantPayloadType::Struct(fields) => {
                fields.iter().map(|(k, t)| (k.clone(), t)).collect()
            }
        }
    }
}

/// Parses an enum from `module.enum_defs` into either `RustType::Enum` (unit-only)
/// or `RustType::PayloadEnum` (at least one variant carries tuple/struct fields).
pub(crate) fn parse_enum_type(
    name: &str,
    infos: &[EnumVariantInfo],
    module: &ParsedModule,
    ptr_width: PointerWidth,
    visited: &mut BTreeSet<String>,
) -> Result<RustType, String> {
    let all_unit = infos
        .iter()
        .all(|v| matches!(v.fields, EnumVariantFields::Unit));
    if all_unit {
        return Ok(RustType::Enum {
            name: name.to_string(),
            variants: infos.iter().map(|v| v.name.clone()).collect(),
        });
    }

    if !visited.insert(name.to_string()) {
        return Err(format!(
            "recursive enum type '{name}' is not supported in SMT lowering (fail-closed)"
        ));
    }

    let mut variants = Vec::with_capacity(infos.len());
    for info in infos {
        let payload = match &info.fields {
            EnumVariantFields::Unit => VariantPayloadType::Unit,
            EnumVariantFields::Tuple(tys) => {
                let mut parsed = Vec::with_capacity(tys.len());
                for t in tys {
                    parsed.push(RustType::parse_with_visited(t, module, ptr_width, visited)?);
                }
                VariantPayloadType::Tuple(parsed)
            }
            EnumVariantFields::Struct(fields) => {
                let mut parsed = Vec::with_capacity(fields.len());
                for (fname, fty) in fields {
                    parsed.push((
                        fname.clone(),
                        RustType::parse_with_visited(fty, module, ptr_width, visited)?,
                    ));
                }
                VariantPayloadType::Struct(parsed)
            }
        };
        variants.push(PayloadVariant {
            name: info.name.clone(),
            payload,
        });
    }
    visited.remove(name);

    Ok(RustType::PayloadEnum {
        name: name.to_string(),
        variants,
    })
}

/// Declares SMT-LIB2 variables for a payload enum (`__tag` + per-variant payload fields).
pub(crate) fn declare_payload_enum(
    name: &str,
    variants: &[PayloadVariant],
    prefix: &str,
    overflow: OverflowMode,
    decls: &mut Vec<String>,
    assumptions: &mut Vec<String>,
) -> SmtVal {
    let tag = format!("{prefix}__tag");
    decls.push(format!("(declare-const {tag} Int)"));
    let max_idx = variants.len().saturating_sub(1);
    assumptions.push(format!("(and (>= {tag} 0) (<= {tag} {max_idx}))"));

    let mut payloads = BTreeMap::new();
    for variant in variants {
        let mut vfields = BTreeMap::new();
        for (fkey, fty) in variant.keyed_fields() {
            let fval = fty.declare_smt_vars(
                &format!("{prefix}__{}__{fkey}", variant.name),
                overflow,
                decls,
                assumptions,
            );
            vfields.insert(fkey, fval);
        }
        payloads.insert(variant.name.clone(), vfields);
    }

    SmtVal::PayloadEnum {
        name: name.to_string(),
        variants: variants.to_vec(),
        tag,
        payloads,
    }
}

/// Produces a deterministic dummy/default `SmtVal::PayloadEnum` (tag `0`, default payloads).
pub(crate) fn default_payload_enum(
    name: &str,
    variants: &[PayloadVariant],
    overflow: OverflowMode,
) -> SmtVal {
    let mut payloads = BTreeMap::new();
    for variant in variants {
        let mut vfields = BTreeMap::new();
        for (fkey, fty) in variant.keyed_fields() {
            vfields.insert(fkey, fty.default_smt_val(overflow));
        }
        payloads.insert(variant.name.clone(), vfields);
    }
    SmtVal::PayloadEnum {
        name: name.to_string(),
        variants: variants.to_vec(),
        tag: "0".to_string(),
        payloads,
    }
}

/// Constructs a `SmtVal::PayloadEnum` for variant `variant_idx` with supplied `active_fields`.
pub(crate) fn construct_payload_variant(
    name: &str,
    variants: &[PayloadVariant],
    variant_idx: usize,
    active_fields: BTreeMap<String, SmtVal>,
    overflow: OverflowMode,
) -> SmtVal {
    let mut active = Some(active_fields);
    let mut payloads = BTreeMap::new();
    for (idx, variant) in variants.iter().enumerate() {
        if idx == variant_idx {
            payloads.insert(variant.name.clone(), active.take().unwrap_or_default());
        } else {
            let mut vfields = BTreeMap::new();
            for (fkey, fty) in variant.keyed_fields() {
                vfields.insert(fkey, fty.default_smt_val(overflow));
            }
            payloads.insert(variant.name.clone(), vfields);
        }
    }
    SmtVal::PayloadEnum {
        name: name.to_string(),
        variants: variants.to_vec(),
        tag: variant_idx.to_string(),
        payloads,
    }
}

/// Merges two matching `SmtVal::PayloadEnum` values via SMT-LIB2 `ite`.
pub(crate) fn ite_payload_enum(
    cond: &str,
    then_val: &SmtVal,
    else_val: &SmtVal,
    overflow: OverflowMode,
) -> Result<SmtVal, String> {
    let (
        SmtVal::PayloadEnum {
            name: n1,
            variants: v1,
            tag: t1,
            payloads: p1,
        },
        SmtVal::PayloadEnum {
            name: n2,
            tag: t2,
            payloads: p2,
            ..
        },
    ) = (then_val, else_val)
    else {
        return Err("incompatible payload enum branches in ite".to_string());
    };
    if n1 != n2 {
        return Err(format!("mismatched enum types '{n1}' and '{n2}' in ite"));
    }

    let mut merged = BTreeMap::new();
    for (vname, fields1) in p1 {
        let fields2 = p2
            .get(vname)
            .ok_or_else(|| format!("missing variant '{vname}' in payload enum ite"))?;
        let mut mfields = BTreeMap::new();
        for (fkey, fv1) in fields1 {
            let fv2 = fields2
                .get(fkey)
                .ok_or_else(|| format!("missing field '{fkey}' in variant '{vname}' ite"))?;
            mfields.insert(fkey.clone(), SmtVal::ite(cond, fv1, fv2, overflow)?);
        }
        merged.insert(vname.clone(), mfields);
    }

    Ok(SmtVal::PayloadEnum {
        name: n1.clone(),
        variants: v1.clone(),
        tag: format!("(ite {cond} {t1} {t2})"),
        payloads: merged,
    })
}

/// Produces algebraic equality for two matching `SmtVal::PayloadEnum` values, comparing
/// payload fields guarded by the active tag so inactive padding never causes false inequality.
pub(crate) fn eq_payload_enum(
    a: &SmtVal,
    b: &SmtVal,
    overflow: OverflowMode,
) -> Result<String, String> {
    let (
        SmtVal::PayloadEnum {
            name: n1,
            variants: v1,
            tag: t1,
            payloads: p1,
        },
        SmtVal::PayloadEnum {
            name: n2,
            tag: t2,
            payloads: p2,
            ..
        },
    ) = (a, b)
    else {
        return Err("incompatible payload enum types in equality".to_string());
    };
    if n1 != n2 {
        return Err(format!(
            "mismatched enum types '{n1}' and '{n2}' in equality"
        ));
    }

    let mut clauses = vec![format!("(= {t1} {t2})")];
    for (idx, variant) in v1.iter().enumerate() {
        let Some(fields1) = p1.get(&variant.name) else {
            continue;
        };
        if fields1.is_empty() {
            continue;
        }
        let fields2 = p2
            .get(&variant.name)
            .ok_or_else(|| format!("missing variant '{}' in equality", variant.name))?;
        let mut feqs = Vec::with_capacity(fields1.len());
        for (fkey, fv1) in fields1 {
            let fv2 = fields2
                .get(fkey)
                .ok_or_else(|| format!("missing field '{fkey}' in variant '{}'", variant.name))?;
            feqs.push(SmtVal::eq_smt(fv1, fv2, overflow)?);
        }
        let body = if feqs.len() == 1 {
            feqs.remove(0)
        } else {
            format!("(and {})", feqs.join(" "))
        };
        clauses.push(format!("(=> (= {t1} {idx}) {body})"));
    }

    if clauses.len() == 1 {
        Ok(clauses.remove(0))
    } else {
        Ok(format!("(and {})", clauses.join(" ")))
    }
}

/// Checks whether two payload enum variant lists have compatible SMT sorts.
pub(crate) fn payload_variants_compatible(
    v1: &[PayloadVariant],
    v2: &[PayloadVariant],
    overflow: OverflowMode,
) -> bool {
    if v1.len() != v2.len() {
        return false;
    }
    v1.iter().zip(v2.iter()).all(|(a, b)| {
        a.name == b.name
            && match (&a.payload, &b.payload) {
                (VariantPayloadType::Unit, VariantPayloadType::Unit) => true,
                (VariantPayloadType::Tuple(t1), VariantPayloadType::Tuple(t2)) => {
                    t1.len() == t2.len()
                        && t1
                            .iter()
                            .zip(t2.iter())
                            .all(|(x, y)| types_compatible(x, y, overflow))
                }
                (VariantPayloadType::Struct(s1), VariantPayloadType::Struct(s2)) => {
                    s1.len() == s2.len()
                        && s1
                            .iter()
                            .zip(s2.iter())
                            .all(|((k1, x), (k2, y))| k1 == k2 && types_compatible(x, y, overflow))
                }
                _ => false,
            }
    })
}

/// Resolves `Enum::Variant` (or unique bare `Variant`) to `(enum_name, variants, variant_idx)`
/// for a payload enum declared in `module`.
pub(crate) fn resolve_payload_variant(
    module: &ParsedModule,
    ptr_width: PointerWidth,
    name: &str,
) -> Result<Option<(String, Vec<PayloadVariant>, usize)>, String> {
    if let Some((enum_name, var_name)) = name.rsplit_once("::") {
        let Some(infos) = module.enum_defs.get(enum_name) else {
            return Ok(None);
        };
        let Some(idx) = infos.iter().position(|v| v.name == var_name) else {
            return Ok(None);
        };
        let mut visited = BTreeSet::new();
        let RustType::PayloadEnum { name: en, variants } =
            parse_enum_type(enum_name, infos, module, ptr_width, &mut visited)?
        else {
            return Ok(None);
        };
        return Ok(Some((en, variants, idx)));
    }

    let mut found: Option<(String, &[EnumVariantInfo], usize)> = None;
    for (enum_name, infos) in &module.enum_defs {
        if let Some(idx) = infos.iter().position(|v| v.name == name) {
            if found.is_some() {
                return Ok(None);
            }
            found = Some((enum_name.clone(), infos.as_slice(), idx));
        }
    }
    let Some((enum_name, infos, idx)) = found else {
        return Ok(None);
    };
    let mut visited = BTreeSet::new();
    let RustType::PayloadEnum { name: en, variants } =
        parse_enum_type(&enum_name, infos, module, ptr_width, &mut visited)?
    else {
        return Ok(None);
    };
    Ok(Some((en, variants, idx)))
}

/// Resolves a unit enum variant or a unit variant of a payload enum (`Enum::Variant`,
/// `mod::Enum::Variant`, `Self::Variant`, or unique bare `Variant`).
pub(crate) fn resolve_enum_variant_in_module(
    module: &ParsedModule,
    self_type: Option<&str>,
    ptr_width: PointerWidth,
    overflow: OverflowMode,
    name: &str,
) -> Option<SmtVal> {
    let resolved = if let Some(rest) = name.strip_prefix("Self::") {
        let st = self_type?;
        format!("{st}::{rest}")
    } else {
        name.to_string()
    };
    if let Ok(Some((enum_name, variants, idx))) =
        resolve_payload_variant(module, ptr_width, &resolved)
    {
        if matches!(variants[idx].payload, VariantPayloadType::Unit) {
            return Some(construct_payload_variant(
                &enum_name,
                &variants,
                idx,
                BTreeMap::new(),
                overflow,
            ));
        }
        return None;
    }
    if let Some((enum_name, var_name)) = resolved.rsplit_once("::") {
        let variants = module.enums.get(enum_name)?;
        let idx = variants.iter().position(|v| v == var_name)?;
        return Some(SmtVal::Scalar {
            ty: RustType::Enum {
                name: enum_name.to_string(),
                variants: variants.clone(),
            },
            expr: idx.to_string(),
        });
    }
    let mut found = None;
    for (enum_name, variants) in &module.enums {
        if let Some(idx) = variants.iter().position(|v| v == &resolved) {
            if found.is_some() {
                return None;
            }
            found = Some(SmtVal::Scalar {
                ty: RustType::Enum {
                    name: enum_name.clone(),
                    variants: variants.clone(),
                },
                expr: idx.to_string(),
            });
        }
    }
    found
}
