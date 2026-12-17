//! Untrusted webhook byte-frame and order-ID validators paired with `wire.rs.v.md`.

/// Validates a framed Harbor v1 webhook payload (`HRB1:<A..=Z>...\r\n`, `>= 8` bytes).
pub fn is_valid_webhook_frame(buf: &[u8]) -> bool {
    if buf.len() < 8 || !buf.starts_with(b"HRB1:") || !buf.ends_with(b"\r\n") {
        return false;
    }
    let kind = buf[5];
    kind.is_ascii_uppercase()
}

/// Validates a safe ASCII order identifier (`ord_<slug>`, 5..=32 bytes, no `/`, `\`, `:`, or spaces).
pub fn is_safe_order_id(id: &str) -> bool {
    if !id.is_ascii() || !id.starts_with("ord_") {
        return false;
    }
    let n = id.len();
    if !(5..=32).contains(&n) {
        return false;
    }
    !id.contains('/') && !id.contains('\\') && !id.contains(':') && !id.contains(' ')
}

/// Returns `true` iff `code` is one of `USD`, `EUR`, or `GBP`.
pub fn is_supported_currency(code: &str) -> bool {
    code == "USD" || code == "EUR" || code == "GBP"
}

/// Returns `true` iff every byte in `buf` is printable 7-bit ASCII (`0x20..=0x7E`).
#[allow(clippy::needless_range_loop)]
pub fn all_bytes_ascii_printable(buf: &[u8]) -> bool {
    // @invariant: 0 <= i and i <= len(buf)
    // @invariant: forall(j, 0, i, load_u8(buf, j) >= 32 and load_u8(buf, j) <= 126)
    for i in 0..buf.len() {
        let b = buf[i];
        if !(32..=126).contains(&b) {
            return false;
        }
    }
    true
}
