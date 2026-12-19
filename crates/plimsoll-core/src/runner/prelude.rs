//! Embedded Rust runtime prelude for compiled Stage 8 (`scenario` / `fuzz`) test harnesses.

/// Runtime helpers included at the top of every generated Stage 8 harness binary.
pub const HARNESS_PRELUDE: &str = r#"#![allow(warnings)]
#[allow(unused_imports)]
use plimsoll_target::*;

struct __PlimsollRng(u64);
impl __PlimsollRng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn next_u128(&mut self) -> u128 {
        ((self.next_u64() as u128) << 64) | (self.next_u64() as u128)
    }
}

fn __gen_bool(rng: &mut __PlimsollRng, run_idx: u32) -> bool {
    match run_idx {
        0 => false,
        1 => true,
        _ => (rng.next_u64() & 1) == 1,
    }
}

fn __gen_i64(rng: &mut __PlimsollRng, lo: i64, hi: i64, run_idx: u32) -> i64 {
    if lo == hi { return lo; }
    if run_idx == 0 { return lo; }
    if run_idx == 1 { return hi; }
    if run_idx == 2 && lo < 0 && hi > 0 { return 0; }
    let span = (hi as i128 - lo as i128) as u128;
    let offset = rng.next_u128() % (span + 1);
    (lo as i128 + offset as i128) as i64
}

fn __gen_len(rng: &mut __PlimsollRng, lo: usize, hi: usize, run_idx: u32) -> usize {
    if lo == hi { return lo; }
    if run_idx == 0 { return lo; }
    if run_idx == 1 { return hi; }
    lo + ((rng.next_u64() as usize) % (hi - lo + 1))
}

fn __gen_bytes(rng: &mut __PlimsollRng, lo: usize, hi: usize, run_idx: u32) -> Vec<u8> {
    let len = __gen_len(rng, lo, hi, run_idx);
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let b = if run_idx == 2 {
            const EDGE: [u8; 6] = [0x00, 0xFF, b'\r', b'\n', b'+', b'-'];
            EDGE[i % EDGE.len()]
        } else {
            (rng.next_u64() & 0xFF) as u8
        };
        out.push(b);
    }
    out
}

fn __gen_ascii(rng: &mut __PlimsollRng, lo: usize, hi: usize, run_idx: u32) -> String {
    let len = __gen_len(rng, lo, hi, run_idx);
    let mut out = String::with_capacity(len);
    for i in 0..len {
        let b = if run_idx == 2 {
            const EDGE: [u8; 6] = [b' ', b'~', b'"', b'\\', b'0', b'A'];
            EDGE[i % EDGE.len()]
        } else {
            0x20 + ((rng.next_u64() % 95) as u8)
        };
        out.push(b as char);
    }
    out
}

fn __gen_buf(rng: &mut __PlimsollRng, len_lo: usize, len_hi: usize, val_lo: i64, val_hi: i64, run_idx: u32) -> Vec<i64> {
    let len = __gen_len(rng, len_lo, len_hi, run_idx);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let v = if run_idx == 0 {
            val_lo
        } else if run_idx == 1 {
            val_hi
        } else {
            __gen_i64(rng, val_lo, val_hi, run_idx + 3)
        };
        out.push(v);
    }
    out
}

trait __PlimsollLen { fn __len(&self) -> usize; }
impl __PlimsollLen for str { fn __len(&self) -> usize { self.len() } }
impl __PlimsollLen for String { fn __len(&self) -> usize { self.len() } }
impl<T> __PlimsollLen for [T] { fn __len(&self) -> usize { self.len() } }
impl<T> __PlimsollLen for Vec<T> { fn __len(&self) -> usize { self.len() } }
impl<T, const N: usize> __PlimsollLen for [T; N] { fn __len(&self) -> usize { N } }
impl<T: __PlimsollLen + ?Sized> __PlimsollLen for &T { fn __len(&self) -> usize { (*self).__len() } }

trait __PlimsollBytes { fn __as_bytes(&self) -> &[u8]; }
impl __PlimsollBytes for [u8] { fn __as_bytes(&self) -> &[u8] { self } }
impl __PlimsollBytes for Vec<u8> { fn __as_bytes(&self) -> &[u8] { self.as_slice() } }
impl __PlimsollBytes for str { fn __as_bytes(&self) -> &[u8] { self.as_bytes() } }
impl __PlimsollBytes for String { fn __as_bytes(&self) -> &[u8] { self.as_bytes() } }
impl<const N: usize> __PlimsollBytes for [u8; N] { fn __as_bytes(&self) -> &[u8] { self.as_slice() } }
impl<T: __PlimsollBytes + ?Sized> __PlimsollBytes for &T { fn __as_bytes(&self) -> &[u8] { (*self).__as_bytes() } }

fn __plimsoll_as_bytes<T: __PlimsollBytes + ?Sized>(v: &T) -> &[u8] { v.__as_bytes() }
fn __plimsoll_len<T: __PlimsollLen>(v: T) -> usize { v.__len() }
fn __plimsoll_is_empty<T: __PlimsollLen>(v: T) -> bool { v.__len() == 0 }
fn __plimsoll_is_ascii<T: __PlimsollBytes>(v: T) -> bool { v.__as_bytes().is_ascii() }
fn __plimsoll_is_ascii_printable<T: __PlimsollBytes>(v: T) -> bool {
    v.__as_bytes().iter().all(|&b| (0x20..=0x7E).contains(&b))
}
fn __plimsoll_is_ascii_alphanumeric<T: __PlimsollBytes>(v: T) -> bool {
    v.__as_bytes().iter().all(|b| b.is_ascii_alphanumeric())
}
fn __plimsoll_has_control_chars<T: __PlimsollBytes>(v: T) -> bool {
    v.__as_bytes().iter().any(|&b| b <= 0x1F || b == 0x7F)
}
fn __plimsoll_starts_with<A: __PlimsollBytes, B: __PlimsollBytes>(a: A, b: B) -> bool {
    a.__as_bytes().starts_with(b.__as_bytes())
}
fn __plimsoll_ends_with<A: __PlimsollBytes, B: __PlimsollBytes>(a: A, b: B) -> bool {
    a.__as_bytes().ends_with(b.__as_bytes())
}
fn __bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() { return true; }
    haystack.windows(needle.len()).any(|w| w == needle)
}
fn __plimsoll_contains<A: __PlimsollBytes, B: __PlimsollBytes>(a: A, b: B) -> bool {
    __bytes_contains(a.__as_bytes(), b.__as_bytes())
}
fn __plimsoll_contains_bytes<T: __PlimsollBytes + ?Sized>(a: &T, needle: &[u8]) -> bool {
    __bytes_contains(a.__as_bytes(), needle)
}

fn __fmt_bytes<T: __PlimsollBytes + ?Sized>(v: &T) -> String {
    let bytes = v.__as_bytes();
    let mut s = String::from("b\"");
    for &b in bytes {
        match b {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7E => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s.push('"');
    s
}

fn __panic_msg_opt(payload: Box<dyn std::any::Any + Send>) -> Option<String> {
    if let Some(s) = payload.downcast_ref::<&str>() {
        Some((*s).to_string())
    } else if let Some(s) = payload.downcast_ref::<String>() {
        Some(s.clone())
    } else {
        None
    }
}

fn __panic_msg(payload: Box<dyn std::any::Any + Send>) -> String {
    __panic_msg_opt(payload).unwrap_or_else(|| "non-string panic".to_string())
}

fn __json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn __emit_result(
    kind: &str,
    target: &str,
    label: &str,
    line: usize,
    passed: bool,
    runs: usize,
    error: Option<&str>,
    witness: &[(String, String)],
) {
    let mut json = format!(
        "{{\"kind\":{},\"target\":{},\"label\":{},\"line\":{line},\"passed\":{passed},\"runs\":{runs}",
        __json_escape(kind),
        __json_escape(target),
        __json_escape(label),
    );
    if let Some(err) = error {
        json.push_str(",\"error\":");
        json.push_str(&__json_escape(err));
    }
    if !witness.is_empty() {
        json.push_str(",\"witness\":{");
        for (i, (k, v)) in witness.iter().enumerate() {
            if i > 0 { json.push(','); }
            json.push_str(&__json_escape(k));
            json.push(':');
            json.push_str(&__json_escape(v));
        }
        json.push('}');
    }
    json.push('}');
    println!("__PLIMSOLL_RESULT__:{json}");
}
"#;
