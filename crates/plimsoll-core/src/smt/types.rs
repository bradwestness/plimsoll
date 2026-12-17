//! Rust host type model and SMT-LIB2 sort/bounds helpers (`verifiedmark-rust/0.2` §2).

use std::collections::{BTreeMap, BTreeSet};

use crate::analyzer::ParsedModule;
use crate::smt::payload::{
    PayloadVariant, declare_payload_enum, default_payload_enum, parse_enum_type,
};
use crate::smt::seq::{declare_seq_var, default_seq_val, parse_seq_type};
use crate::smt::slices::EMPTY_BYTES_SMT;
pub use crate::smt::value::SmtVal;
use crate::spec::{OverflowMode, PointerWidth};

/// Fixed-width Rust integer metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntKind {
    /// `true` for `i8..i128`/`isize`, `false` for `u8..u128`/`usize`.
    pub signed: bool,
    /// Bit width (`8`, `16`, `32`, `64`, or `128`).
    pub bits: u32,
}

impl IntKind {
    /// Returns the inclusive minimum value as an SMT-LIB2 integer literal string.
    pub fn smt_min(self) -> String {
        if !self.signed {
            return "0".to_string();
        }
        match self.bits {
            8 => "(- 128)".to_string(),
            16 => "(- 32768)".to_string(),
            32 => "(- 2147483648)".to_string(),
            128 => "(- 170141183460469231731687303715884105728)".to_string(),
            _ => "(- 9223372036854775808)".to_string(),
        }
    }

    /// Returns the inclusive maximum value as an SMT-LIB2 integer literal string.
    pub fn smt_max(self) -> String {
        match (self.signed, self.bits) {
            (true, 8) => "127".to_string(),
            (true, 16) => "32767".to_string(),
            (true, 32) => "2147483647".to_string(),
            (true, 128) => "170141183460469231731687303715884105727".to_string(),
            (false, 8) => "255".to_string(),
            (false, 16) => "65535".to_string(),
            (false, 32) => "4294967295".to_string(),
            (false, 64) => "18446744073709551615".to_string(),
            (false, 128) => "340282366920938463463374607431768211455".to_string(),
            _ => "9223372036854775807".to_string(),
        }
    }

    /// Returns the SMT-LIB2 sort for this integer under `overflow`.
    pub fn smt_sort(self, overflow: OverflowMode) -> String {
        match overflow {
            OverflowMode::Bv => format!("(_ BitVec {})", self.bits),
            OverflowMode::Checked | OverflowMode::Unbounded => "Int".to_string(),
        }
    }

    /// Returns the effective bit-vector width when in BV mode.
    pub fn bv_width(self, _overflow: OverflowMode) -> u32 {
        self.bits
    }

    /// Returns an SMT-LIB2 range assertion `(and (>= var min) (<= var max))` for `Int` mode.
    pub fn int_range_assertion(self, smt_expr: &str) -> String {
        format!(
            "(and (>= {smt_expr} {}) (<= {smt_expr} {}))",
            self.smt_min(),
            self.smt_max()
        )
    }

    /// Formats a signed 128-bit integer literal into SMT-LIB2 (`Int` or `BitVec`).
    pub fn smt_literal(self, value: i128, overflow: OverflowMode) -> String {
        if is_bv_mode(overflow) {
            let width = self.bv_width(overflow);
            let mask: u128 = if width >= 128 {
                u128::MAX
            } else {
                (1u128 << width) - 1
            };
            let bits_val = u128::from_ne_bytes(value.to_ne_bytes()) & mask;
            format!("(_ bv{bits_val} {width})")
        } else if value < 0 {
            let abs = value.unsigned_abs();
            format!("(- {abs})")
        } else {
            value.to_string()
        }
    }
}

/// Returns `true` when `mode` uses SMT-LIB2 fixed-width bit-vectors.
pub fn is_bv_mode(mode: OverflowMode) -> bool {
    mode == OverflowMode::Bv
}

/// Infers integer kind from a Rust literal suffix or expected type hint,
/// using `ptr_bits` (`32` or `64`) for `isize` and `usize` suffixes.
pub fn infer_int_kind(suffix: &str, expected: Option<&RustType>, ptr_bits: u32) -> IntKind {
    match suffix {
        "i8" => int_kind(true, 8),
        "i16" => int_kind(true, 16),
        "i32" => int_kind(true, 32),
        "i64" => int_kind(true, 64),
        "isize" => int_kind(true, ptr_bits),
        "i128" => int_kind(true, 128),
        "u8" => int_kind(false, 8),
        "u16" => int_kind(false, 16),
        "u32" => int_kind(false, 32),
        "u64" => int_kind(false, 64),
        "usize" => int_kind(false, ptr_bits),
        "u128" => int_kind(false, 128),
        _ => match expected {
            Some(RustType::Int(k)) => *k,
            _ => int_kind(true, 64),
        },
    }
}

/// Supported Rust types lowered into SMT-LIB2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustType {
    /// `bool`
    Bool,
    /// UTF-8 string slice or owned string (`&str`, `String`, `str`).
    Str,
    /// Byte slice or byte buffer (`&[u8]`, `Vec<u8>`, `bytes`).
    Bytes,
    /// Fixed-size array (`[T; N]`), slice (`&[T]`), or `Vec<T>` of scalar elements.
    Seq {
        /// Element type (`bool` or fixed-width integer).
        elem: Box<RustType>,
        /// Compile-time length when known (`Some(N)` for `[T; N]`, `None` for `[T]` / `Vec<T>`).
        fixed_len: Option<usize>,
    },
    /// Fixed-width signed/unsigned integer (`i8..i128`, `u8..u128`, `isize`, `usize`).
    Int(IntKind),
    /// `Option<T>`
    Option(Box<RustType>),
    /// `Result<T, E>`
    Result(Box<RustType>, Box<RustType>),
    /// Unit enum with ordered variant names (encoded as `0..variants.len()`).
    Enum {
        /// Enum type name.
        name: String,
        /// Ordered variant identifiers.
        variants: Vec<String>,
    },
    /// Algebraic payload `enum` with scalarized discriminant and per-variant payloads.
    PayloadEnum {
        /// Enum type name.
        name: String,
        /// Ordered variant definitions.
        variants: Vec<PayloadVariant>,
    },
    /// Struct with scalarized fields.
    Struct {
        /// Struct type name.
        name: String,
        /// Ordered `(field_name, field_type)` pairs.
        fields: Vec<(String, RustType)>,
    },
    /// Unit `()`.
    Unit,
}

impl RustType {
    /// Parses a Rust or VerifiedMark Core type string using declarations from `module`.
    pub fn parse(
        raw: &str,
        module: &ParsedModule,
        ptr_width: PointerWidth,
    ) -> Result<Self, String> {
        let mut visited = BTreeSet::new();
        Self::parse_with_visited(raw, module, ptr_width, &mut visited)
    }

    pub(crate) fn parse_with_visited(
        raw: &str,
        module: &ParsedModule,
        ptr_width: PointerWidth,
        visited: &mut BTreeSet<String>,
    ) -> Result<Self, String> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix("&mut ")
            .or_else(|| trimmed.strip_prefix('&'))
            .unwrap_or(trimmed)
            .trim();
        let compact: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
        let ptr_bits = match ptr_width {
            PointerWidth::Bits32 => 32,
            PointerWidth::Bits64 | PointerWidth::Portable => 64,
        };

        if let Some(prim) = parse_primitive_type(&compact, ptr_bits) {
            return Ok(prim);
        }
        if let Some(seq_ty) = parse_seq_type(&compact, module, ptr_width, visited)? {
            return Ok(seq_ty);
        }
        if let Some(inner) = compact
            .strip_prefix("Option<")
            .and_then(|s| s.strip_suffix('>'))
        {
            return Ok(Self::Option(Box::new(Self::parse_with_visited(
                inner, module, ptr_width, visited,
            )?)));
        }
        if let Some(inner) = compact
            .strip_prefix("Result<")
            .and_then(|s| s.strip_suffix('>'))
        {
            let parts = crate::spec::syntax::split_top_level_commas(inner);
            if parts.len() != 2 {
                return Err(format!("malformed Result type '{raw}'"));
            }
            let ok_ty = Self::parse_with_visited(&parts[0], module, ptr_width, visited)?;
            let err_ty = Self::parse_with_visited(&parts[1], module, ptr_width, visited)?;
            return Ok(Self::Result(Box::new(ok_ty), Box::new(err_ty)));
        }
        if let Some(infos) = module.enum_defs.get(&compact) {
            return parse_enum_type(&compact, infos, module, ptr_width, visited);
        }
        if let Some(variants) = module.enums.get(&compact) {
            return Ok(Self::Enum {
                name: compact,
                variants: variants.clone(),
            });
        }
        if let Some(raw_fields) = module.structs.get(&compact) {
            if !visited.insert(compact.clone()) {
                return Err(format!(
                    "recursive struct type '{compact}' is not supported in SMT lowering (fail-closed)"
                ));
            }
            let mut fields = Vec::with_capacity(raw_fields.len());
            for (fname, fty) in raw_fields {
                fields.push((
                    fname.clone(),
                    Self::parse_with_visited(fty, module, ptr_width, visited)?,
                ));
            }
            visited.remove(&compact);
            return Ok(Self::Struct {
                name: compact,
                fields,
            });
        }
        Err(format!("unsupported SMT type '{raw}' (fail-closed)"))
    }

    /// Declares SMT-LIB2 `declare-const` variables for a named value and returns its [`SmtVal`]
    /// plus domain assertions (bounds for integers / enums).
    pub fn declare_smt_vars(
        &self,
        prefix: &str,
        overflow: OverflowMode,
        decls: &mut Vec<String>,
        assumptions: &mut Vec<String>,
    ) -> SmtVal {
        match self {
            Self::Bool => {
                decls.push(format!("(declare-const {prefix} Bool)"));
                SmtVal::Scalar {
                    ty: self.clone(),
                    expr: prefix.to_string(),
                }
            }
            Self::Str => {
                decls.push(format!("(declare-const {prefix} String)"));
                SmtVal::Scalar {
                    ty: self.clone(),
                    expr: prefix.to_string(),
                }
            }
            Self::Bytes => {
                decls.push(format!("(declare-const {prefix} (Seq (_ BitVec 8)))"));
                SmtVal::Scalar {
                    ty: self.clone(),
                    expr: prefix.to_string(),
                }
            }
            Self::Seq { elem, fixed_len } => {
                declare_seq_var(elem, *fixed_len, prefix, overflow, decls, assumptions)
            }
            Self::Int(kind) => {
                let sort = kind.smt_sort(overflow);
                decls.push(format!("(declare-const {prefix} {sort})"));
                if overflow == OverflowMode::Checked {
                    assumptions.push(kind.int_range_assertion(prefix));
                }
                SmtVal::Scalar {
                    ty: self.clone(),
                    expr: prefix.to_string(),
                }
            }
            Self::Enum { variants, .. } => {
                decls.push(format!("(declare-const {prefix} Int)"));
                let max_idx = variants.len().saturating_sub(1);
                assumptions.push(format!("(and (>= {prefix} 0) (<= {prefix} {max_idx}))"));
                SmtVal::Scalar {
                    ty: self.clone(),
                    expr: prefix.to_string(),
                }
            }
            Self::PayloadEnum { name, variants } => {
                declare_payload_enum(name, variants, prefix, overflow, decls, assumptions)
            }
            Self::Option(inner) => {
                let is_some = format!("{prefix}__is_some");
                decls.push(format!("(declare-const {is_some} Bool)"));
                let val =
                    inner.declare_smt_vars(&format!("{prefix}__val"), overflow, decls, assumptions);
                SmtVal::Option {
                    inner_ty: (**inner).clone(),
                    is_some,
                    value: Box::new(val),
                }
            }
            Self::Result(ok_ty, err_ty) => {
                let is_ok = format!("{prefix}__is_ok");
                decls.push(format!("(declare-const {is_ok} Bool)"));
                let ok =
                    ok_ty.declare_smt_vars(&format!("{prefix}__ok"), overflow, decls, assumptions);
                let err = err_ty.declare_smt_vars(
                    &format!("{prefix}__err"),
                    overflow,
                    decls,
                    assumptions,
                );
                SmtVal::Result {
                    ok_ty: (**ok_ty).clone(),
                    err_ty: (**err_ty).clone(),
                    is_ok,
                    ok: Box::new(ok),
                    err: Box::new(err),
                }
            }
            Self::Struct { name, fields } => {
                let mut field_vals = BTreeMap::new();
                for (fname, fty) in fields {
                    let fval = fty.declare_smt_vars(
                        &format!("{prefix}__{fname}"),
                        overflow,
                        decls,
                        assumptions,
                    );
                    field_vals.insert(fname.clone(), fval);
                }
                SmtVal::Struct {
                    name: name.clone(),
                    fields: field_vals,
                }
            }
            Self::Unit => SmtVal::Unit,
        }
    }

    /// Produces a deterministic dummy/default SMT value of this type (used for `None`/`Err` payload padding).
    pub fn default_smt_val(&self, overflow: OverflowMode) -> SmtVal {
        match self {
            Self::Bool => SmtVal::Scalar {
                ty: Self::Bool,
                expr: "false".to_string(),
            },
            Self::Str => SmtVal::Scalar {
                ty: Self::Str,
                expr: "\"\"".to_string(),
            },
            Self::Bytes => SmtVal::Scalar {
                ty: Self::Bytes,
                expr: EMPTY_BYTES_SMT.to_string(),
            },
            Self::Seq { elem, fixed_len } => default_seq_val(elem, *fixed_len, overflow),
            Self::Int(kind) => SmtVal::Scalar {
                ty: Self::Int(*kind),
                expr: kind.smt_literal(0, overflow),
            },
            Self::Enum { .. } => SmtVal::Scalar {
                ty: self.clone(),
                expr: "0".to_string(),
            },
            Self::PayloadEnum { name, variants } => default_payload_enum(name, variants, overflow),
            Self::Option(inner) => SmtVal::Option {
                inner_ty: (**inner).clone(),
                is_some: "false".to_string(),
                value: Box::new(inner.default_smt_val(overflow)),
            },
            Self::Result(ok_ty, err_ty) => SmtVal::Result {
                ok_ty: (**ok_ty).clone(),
                err_ty: (**err_ty).clone(),
                is_ok: "false".to_string(),
                ok: Box::new(ok_ty.default_smt_val(overflow)),
                err: Box::new(err_ty.default_smt_val(overflow)),
            },
            Self::Struct { name, fields } => {
                let mut map = BTreeMap::new();
                for (fname, fty) in fields {
                    map.insert(fname.clone(), fty.default_smt_val(overflow));
                }
                SmtVal::Struct {
                    name: name.clone(),
                    fields: map,
                }
            }
            Self::Unit => SmtVal::Unit,
        }
    }
}

const fn int_kind(signed: bool, bits: u32) -> IntKind {
    IntKind { signed, bits }
}

const fn int_ty(signed: bool, bits: u32) -> RustType {
    RustType::Int(int_kind(signed, bits))
}

fn parse_primitive_type(compact: &str, ptr_bits: u32) -> Option<RustType> {
    match compact {
        "bool" => Some(RustType::Bool),
        "str" | "String" | "string" => Some(RustType::Str),
        "[u8]" | "Vec<u8>" | "bytes" => Some(RustType::Bytes),
        "()" | "unit" => Some(RustType::Unit),
        "i8" => Some(int_ty(true, 8)),
        "i16" => Some(int_ty(true, 16)),
        "i32" => Some(int_ty(true, 32)),
        "i64" | "int" => Some(int_ty(true, 64)),
        "i128" => Some(int_ty(true, 128)),
        "isize" => Some(int_ty(true, ptr_bits)),
        "u8" => Some(int_ty(false, 8)),
        "u16" => Some(int_ty(false, 16)),
        "u32" => Some(int_ty(false, 32)),
        "u64" => Some(int_ty(false, 64)),
        "u128" => Some(int_ty(false, 128)),
        "usize" => Some(int_ty(false, ptr_bits)),
        _ => None,
    }
}

/// Maximum Unicode scalar value supported by SMT-LIB2 2.6 Strings theory (`0x00000..=0x2FFFF`).
pub const MAX_SMT_UNICODE_SCALAR: u32 = 0x2_FFFF;

/// Encodes a Rust string literal as an SMT-LIB2 2.6 `String` literal with unambiguous escaping.
///
/// Fails closed if any character exceeds SMT-LIB2 2.6's `0x00000..=0x2FFFF` Unicode scalar range.
pub fn smt_string_literal(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        if code > MAX_SMT_UNICODE_SCALAR {
            return Err(format!(
                "string literal character U+{code:04X} exceeds SMT-LIB2 2.6 max Unicode scalar U+2FFFF (fail-closed)"
            ));
        }
        match ch {
            '"' => out.push_str("\"\""),
            '\\' => out.push_str("\\u{5c}"),
            ' '..='~' => out.push(ch),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{{{code:x}}}");
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// Returns an SMT-LIB2 `Bool` expression asserting every character in `s_smt` is 7-bit ASCII.
pub fn smt_is_ascii_expr(s_smt: &str) -> String {
    format!("(str.in_re {s_smt} (re.* (re.range \"\\u{{0}}\" \"\\u{{7f}}\")))")
}
