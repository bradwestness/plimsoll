# mini_redis/frame

RESP wire-frame length and buffer-budget validation for untrusted TCP payloads.

## Permissions
- Only: `pure`

## Constants
- `MAX_BULK_LEN = 536870912`
- `CRLF_LEN = 2`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `validate_bulk_len(declared_len: i64) -> Option<u64>`

Validates a RESP bulk-string length header: returns `None` for negative/null lengths or payloads exceeding `MAX_BULK_LEN` (512 MiB).

- When `declared_len < 0`, returns `result == None`
- When `declared_len > MAX_BULK_LEN`, returns `result == None`
- When `0 <= declared_len <= MAX_BULK_LEN`, returns `result == Some(declared_len)`

| declared_len | returns |
| --- | --- |
| -1 | None |
| 0 | Some(0) |
| 1024 | Some(1024) |
| 536870912 | Some(536870912) |
| 536870913 | None |

### `frame_wire_size(payload_len: u64) -> Option<u64>`

Computes the total wire byte count (`payload_len + CRLF_LEN`) for a bulk payload if it stays within `MAX_BULK_LEN`.

- When `payload_len > MAX_BULK_LEN`, returns `result == None`
- When `payload_len <= MAX_BULK_LEN`, returns `result == Some(payload_len + CRLF_LEN)`

| payload_len | returns |
| --- | --- |
| 0 | Some(2) |
| 10 | Some(12) |
| 536870913 | None |

### `is_resp_simple_ok(buf: &[u8]) -> bool`

Returns `true` if and only if `buf` is a well-formed RESP simple-string `+OK\r\n` reply frame (starts with `+OK`, ends with `\r\n`, and has at least 5 bytes).

- When `starts_with(buf, b"+OK") and ends_with(buf, b"\r\n") and len(buf) >= 5`, returns `result == true`
- When `not starts_with(buf, b"+OK") or not ends_with(buf, b"\r\n") or len(buf) < 5`, returns `result == false`

| buf | returns |
| --- | --- |
| b"+OK\r\n" | true |
| b"+OK\n" | false |
| b"-ERR\r\n" | false |
| b"" | false |

#### Fuzz (32 runs, `buf`: bytes(0..=32))
- `result == (starts_with(buf, b"+OK") and ends_with(buf, b"\r\n") and len(buf) >= 5)`
