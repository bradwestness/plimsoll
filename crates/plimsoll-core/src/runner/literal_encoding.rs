//! Encode concrete values as inert Rust literals for verification harnesses.

use std::fmt::Write as _;

/// Emits a safe Rust byte-slice expression (`b"...".as_slice()`) for arbitrary bytes.
pub fn emit_byte_slice_expr(bytes: &[u8]) -> String {
    let mut literal = emit_byte_literal(bytes);
    literal.push_str(".as_slice()");
    literal
}

pub(crate) fn emit_byte_literal(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    out.push_str("b\"");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('"');
    out
}

/// Emits a safe Rust string literal expression (`"..."`).
pub fn emit_str_expr(text: &str) -> String {
    format!("{text:?}")
}
