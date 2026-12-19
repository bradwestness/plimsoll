//! Typed AST and validator for VerifiedMark Core §8.4 `#### Fuzz` generators & properties.

use std::collections::BTreeMap;

use crate::limits::{is_valid_fuzz_int_range, is_valid_fuzz_len_range, is_valid_fuzz_runs};
use crate::runner::literals::{expr_mentions_ident, translate_core_expr_to_rust};
use crate::spec::core03_syntax::parse_fuzz_bound_i128;
use crate::spec::{PointerWidth, SpecDocument, SpecFunction, SpecFuzz};

/// Validated deterministic input generator for a single `#### Fuzz` variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuzzGenerator {
    /// `int(lo..=hi)` bound to a concrete Rust integer type (`i64`, `u32`, `u8`, ...).
    Int {
        /// Inclusive lower bound.
        lo: i64,
        /// Inclusive upper bound.
        hi: i64,
        /// Target Rust integer type name.
        rust_ty: String,
    },
    /// `bytes(lo..=hi)` producing `&[u8]` (or `Vec<u8>` if `owned`).
    Bytes {
        /// Inclusive minimum byte length.
        lo: u64,
        /// Inclusive maximum byte length.
        hi: u64,
        /// Whether the target Rust parameter expects owned `Vec<u8>`.
        owned: bool,
    },
    /// `ascii(lo..=hi)` producing `&str` (or `String` if `owned`).
    Ascii {
        /// Inclusive minimum ASCII length.
        lo: u64,
        /// Inclusive maximum ASCII length.
        hi: u64,
        /// Whether the target Rust parameter expects owned `String`.
        owned: bool,
    },
    /// `buf(len_lo..=len_hi, val_lo..=val_hi)` producing a typed slice or `Vec`.
    Buf {
        /// Inclusive minimum element count.
        len_lo: u64,
        /// Inclusive maximum element count.
        len_hi: u64,
        /// Inclusive minimum element value.
        val_lo: i64,
        /// Inclusive maximum element value.
        val_hi: i64,
        /// Element integer type (`u8`, `i64`, ...).
        elem_ty: String,
        /// Whether the target Rust parameter expects owned `Vec<T>`.
        owned: bool,
    },
    /// `bool` generator covering `false` and `true`.
    Bool,
}

/// Validated `#### Fuzz` block ready for deterministic Rust harness codegen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFuzz {
    /// Enclosing `###` function name.
    pub owner_fn: String,
    /// 1-based line number of the enclosing function.
    pub line: usize,
    /// 0-based index of this fuzz block under `owner_fn`.
    pub block_index: usize,
    /// Validated number of runs (`1..=10_000`).
    pub runs: u32,
    /// Ordered variable name -> validated generator.
    pub generators: BTreeMap<String, FuzzGenerator>,
    /// Optional implicit call `owner_fn(p1, p2, ...)` if any property references `result`.
    pub result_call_args: Option<Vec<String>>,
    /// Pairs of `(original_property_text, translated_rust_bool_expr)`.
    pub properties: Vec<(String, String)>,
}

/// Parses and validates a `#### Fuzz` block against `spec_fn` and `spec`.
pub fn parse_fuzz_block(
    spec_fn: &SpecFunction,
    spec: &SpecDocument,
    fuzz: &SpecFuzz,
    block_index: usize,
) -> Result<ParsedFuzz, String> {
    if !is_valid_fuzz_runs(u64::from(fuzz.runs)) {
        return Err(format!(
            "Fuzz runs {} for '{}' must be in 1..=10000",
            fuzz.runs, spec_fn.name
        ));
    }
    if fuzz.properties.is_empty() {
        return Err(format!(
            "Fuzz block for '{}' must declare at least one property",
            spec_fn.name
        ));
    }

    let const_map: BTreeMap<&str, &str> = spec
        .constants
        .iter()
        .map(|c| (c.name.as_str(), c.raw_value.as_str()))
        .collect();
    let mut generators = BTreeMap::new();
    for (var_name, raw_gen) in &fuzz.generators {
        let inferred_ty = infer_var_rust_type(var_name, spec_fn, spec);
        let parsed_gen = parse_generator(
            var_name,
            raw_gen,
            inferred_ty.as_deref(),
            spec.limits.pointer_width,
            &const_map,
        )?;
        generators.insert(var_name.clone(), parsed_gen);
    }

    let mut properties = Vec::with_capacity(fuzz.properties.len());
    let mut needs_result = false;
    for raw_prop in &fuzz.properties {
        if expr_mentions_ident(raw_prop, "result") {
            needs_result = true;
        }
        let rust_expr = translate_core_expr_to_rust(raw_prop)?;
        properties.push((raw_prop.clone(), rust_expr));
    }

    let result_call_args = if needs_result {
        let mut args = Vec::with_capacity(spec_fn.parameters.len());
        for p in &spec_fn.parameters {
            if p.name == "self" {
                return Err(format!(
                    "Fuzz property referencing 'result' is not supported on method '{}' taking self",
                    spec_fn.name
                ));
            }
            if !generators.contains_key(&p.name) {
                return Err(format!(
                    "Fuzz property for '{}' references 'result', but parameter '{}' has no generator",
                    spec_fn.name, p.name
                ));
            }
            args.push(p.name.clone());
        }
        Some(args)
    } else {
        None
    };

    Ok(ParsedFuzz {
        owner_fn: spec_fn.name.clone(),
        line: spec_fn.line,
        block_index,
        runs: fuzz.runs,
        generators,
        result_call_args,
        properties,
    })
}

fn infer_var_rust_type(
    var_name: &str,
    spec_fn: &SpecFunction,
    spec: &SpecDocument,
) -> Option<String> {
    if let Some(p) = spec_fn.parameters.iter().find(|p| p.name == var_name) {
        return Some(compact_type(&p.ty));
    }
    let mut found: Option<String> = None;
    for f in &spec.functions {
        for p in &f.parameters {
            if p.name == var_name {
                let ty = compact_type(&p.ty);
                match &found {
                    None => found = Some(ty),
                    Some(prev) if prev == &ty => {}
                    Some(_) => return None,
                }
            }
        }
    }
    found
}

fn compact_type(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_whitespace()).collect()
}

fn parse_generator(
    var_name: &str,
    raw: &str,
    inferred_ty: Option<&str>,
    ptr_width: PointerWidth,
    constants: &BTreeMap<&str, &str>,
) -> Result<FuzzGenerator, String> {
    let trimmed = raw.trim();
    if trimmed == "bool" || trimmed == "bool()" {
        return Ok(FuzzGenerator::Bool);
    }
    let open = trimmed
        .find('(')
        .ok_or_else(|| format!("malformed Fuzz generator '{trimmed}' for '{var_name}'"))?;
    if !trimmed.ends_with(')') {
        return Err(format!(
            "missing ')' in Fuzz generator '{trimmed}' for '{var_name}'"
        ));
    }
    let kind = trimmed[..open].trim();
    let inner = trimmed[open + 1..trimmed.len() - 1].trim();
    match kind {
        "int" | "i8" | "i16" | "i32" | "i64" | "isize" | "u8" | "u16" | "u32" | "u64" | "usize" => {
            let (lo, hi) = parse_i64_range(inner, var_name, constants)?;
            if !is_valid_fuzz_int_range(lo, hi) {
                return Err(format!(
                    "Fuzz int range {lo}..={hi} for '{var_name}' is inverted (lo > hi)"
                ));
            }
            let rust_ty = if kind == "int" {
                inferred_ty
                    .filter(|t| is_rust_int_type(t))
                    .unwrap_or("i64")
                    .to_string()
            } else {
                kind.to_string()
            };
            validate_range_fits_int_type(lo, hi, &rust_ty, var_name, ptr_width)?;
            Ok(FuzzGenerator::Int { lo, hi, rust_ty })
        }
        "bytes" => {
            let (lo, hi) = parse_u64_range(inner, var_name, constants)?;
            if !is_valid_fuzz_len_range(lo, hi) {
                return Err(format!(
                    "Fuzz bytes length range {lo}..={hi} for '{var_name}' must satisfy lo <= hi <= 4096"
                ));
            }
            let owned = inferred_ty == Some("Vec<u8>");
            Ok(FuzzGenerator::Bytes { lo, hi, owned })
        }
        "ascii" => {
            let (lo, hi) = parse_u64_range(inner, var_name, constants)?;
            if !is_valid_fuzz_len_range(lo, hi) {
                return Err(format!(
                    "Fuzz ascii length range {lo}..={hi} for '{var_name}' must satisfy lo <= hi <= 4096"
                ));
            }
            let owned = matches!(inferred_ty, Some("String" | "string" | "text"));
            Ok(FuzzGenerator::Ascii { lo, hi, owned })
        }
        "buf" => {
            let (len_part, val_part) = inner.split_once(',').ok_or_else(|| {
                format!("Fuzz buf generator for '{var_name}' requires 'buf(len_lo..=len_hi, val_lo..=val_hi)'")
            })?;
            let (len_lo, len_hi) = parse_u64_range(len_part.trim(), var_name, constants)?;
            if !is_valid_fuzz_len_range(len_lo, len_hi) {
                return Err(format!(
                    "Fuzz buf length range {len_lo}..={len_hi} for '{var_name}' must satisfy lo <= hi <= 4096"
                ));
            }
            let (val_lo, val_hi) = parse_i64_range(val_part.trim(), var_name, constants)?;
            if !is_valid_fuzz_int_range(val_lo, val_hi) {
                return Err(format!(
                    "Fuzz buf value range {val_lo}..={val_hi} for '{var_name}' is inverted"
                ));
            }
            let (elem_ty, owned) = infer_buf_elem_type(inferred_ty, val_lo, val_hi);
            validate_range_fits_int_type(val_lo, val_hi, &elem_ty, var_name, ptr_width)?;
            Ok(FuzzGenerator::Buf {
                len_lo,
                len_hi,
                val_lo,
                val_hi,
                elem_ty,
                owned,
            })
        }
        other => Err(format!(
            "unsupported Fuzz generator '{other}' for '{var_name}' (supported: int, bytes, ascii, buf, bool)"
        )),
    }
}

fn infer_buf_elem_type(inferred_ty: Option<&str>, val_lo: i64, val_hi: i64) -> (String, bool) {
    if let Some(ty) = inferred_ty {
        if let Some(inner) = ty.strip_prefix("&[").and_then(|s| s.strip_suffix(']'))
            && is_rust_int_type(inner)
        {
            return (inner.to_string(), false);
        }
        if let Some(inner) = ty.strip_prefix("Vec<").and_then(|s| s.strip_suffix('>'))
            && is_rust_int_type(inner)
        {
            return (inner.to_string(), true);
        }
    }
    if val_lo >= 0 && val_hi <= 255 {
        ("u8".to_string(), false)
    } else {
        ("i64".to_string(), false)
    }
}

fn parse_i64_range(
    raw: &str,
    var_name: &str,
    constants: &BTreeMap<&str, &str>,
) -> Result<(i64, i64), String> {
    let (lo_s, hi_s) = raw
        .split_once("..=")
        .ok_or_else(|| format!("expected inclusive range 'lo..=hi' in '{raw}' for '{var_name}'"))?;
    let lo_v = parse_fuzz_bound_i128(lo_s, constants)
        .ok_or_else(|| format!("invalid i64 lower bound '{lo_s}' for '{var_name}'"))?;
    let lo = i64::try_from(lo_v)
        .map_err(|_| format!("invalid i64 lower bound '{lo_s}' for '{var_name}'"))?;
    let hi_v = parse_fuzz_bound_i128(hi_s, constants)
        .ok_or_else(|| format!("invalid i64 upper bound '{hi_s}' for '{var_name}'"))?;
    let hi = i64::try_from(hi_v)
        .map_err(|_| format!("invalid i64 upper bound '{hi_s}' for '{var_name}'"))?;
    Ok((lo, hi))
}

fn parse_u64_range(
    raw: &str,
    var_name: &str,
    constants: &BTreeMap<&str, &str>,
) -> Result<(u64, u64), String> {
    let (lo_s, hi_s) = raw
        .split_once("..=")
        .ok_or_else(|| format!("expected inclusive range 'lo..=hi' in '{raw}' for '{var_name}'"))?;
    let lo_v = parse_fuzz_bound_i128(lo_s, constants).ok_or_else(|| {
        format!("invalid non-negative length lower bound '{lo_s}' for '{var_name}'")
    })?;
    let lo = u64::try_from(lo_v).map_err(|_| {
        format!("invalid non-negative length lower bound '{lo_s}' for '{var_name}'")
    })?;
    let hi_v = parse_fuzz_bound_i128(hi_s, constants).ok_or_else(|| {
        format!("invalid non-negative length upper bound '{hi_s}' for '{var_name}'")
    })?;
    let hi = u64::try_from(hi_v).map_err(|_| {
        format!("invalid non-negative length upper bound '{hi_s}' for '{var_name}'")
    })?;
    Ok((lo, hi))
}

fn is_rust_int_type(ty: &str) -> bool {
    matches!(
        ty,
        "i8" | "i16" | "i32" | "i64" | "isize" | "u8" | "u16" | "u32" | "u64" | "usize"
    )
}

fn validate_range_fits_int_type(
    lo: i64,
    hi: i64,
    rust_ty: &str,
    var_name: &str,
    ptr_width: PointerWidth,
) -> Result<(), String> {
    let narrow_ptr = matches!(ptr_width, PointerWidth::Bits32 | PointerWidth::Portable);
    let fits = match rust_ty {
        "i8" => lo >= i64::from(i8::MIN) && hi <= i64::from(i8::MAX),
        "i16" => lo >= i64::from(i16::MIN) && hi <= i64::from(i16::MAX),
        "i32" => lo >= i64::from(i32::MIN) && hi <= i64::from(i32::MAX),
        "isize" if narrow_ptr => lo >= i64::from(i32::MIN) && hi <= i64::from(i32::MAX),
        "i64" | "isize" => true,
        "u8" => lo >= 0 && hi <= i64::from(u8::MAX),
        "u16" => lo >= 0 && hi <= i64::from(u16::MAX),
        "u32" => lo >= 0 && hi <= i64::from(u32::MAX),
        "usize" if narrow_ptr => lo >= 0 && hi <= i64::from(u32::MAX),
        "u64" | "usize" => lo >= 0,
        _ => false,
    };
    if !fits {
        let width_note = if narrow_ptr && matches!(rust_ty, "usize" | "isize") {
            " under 32-bit/portable pointer width"
        } else {
            ""
        };
        return Err(format!(
            "Fuzz range {lo}..={hi} for '{var_name}' does not fit in Rust type '{rust_ty}'{width_note}"
        ));
    }
    Ok(())
}
