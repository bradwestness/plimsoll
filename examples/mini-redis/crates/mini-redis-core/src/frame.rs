//! Verified RESP frame bounds paired with `frame.rs.v.md`.

/// Maximum allowed bulk-string payload size (512 MiB).
const MAX_BULK_LEN_U64: u64 = 536_870_912;

/// Validates a RESP bulk-string length header (`0..=512 MiB`).
pub fn validate_bulk_len(declared_len: i64) -> Option<u64> {
    if (0..=536_870_912).contains(&declared_len) {
        Some(declared_len.unsigned_abs())
    } else {
        None
    }
}

/// Computes `payload_len + 2` (trailing CRLF) for valid bulk payloads up to 512 MiB.
pub fn frame_wire_size(payload_len: u64) -> Option<u64> {
    if payload_len > MAX_BULK_LEN_U64 {
        None
    } else {
        Some(payload_len + 2)
    }
}

/// Returns `true` iff `buf` is a RESP `+OK...\r\n` frame of at least 5 bytes.
pub fn is_resp_simple_ok(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf.starts_with(b"+OK") && buf.ends_with(b"\r\n")
}
