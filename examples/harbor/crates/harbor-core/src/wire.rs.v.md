# harbor/wire

Untrusted webhook byte-frame and order identifier validators proved via Z3 `&[u8]` and `&str` theories.

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `is_valid_webhook_frame(buf: &[u8]) -> bool`

Returns `true` if and only if `buf` is a framed Harbor v1 webhook (`HRB1:<kind>...\r\n`) with at least 8 bytes and an uppercase kind byte (`A`–`Z`) at index 5.

- When `starts_with(buf, b"HRB1:") and ends_with(buf, b"\r\n") and len(buf) >= 8 and load_u8(buf, 5) >= 65 and load_u8(buf, 5) <= 90`, returns `result == true`
- When `not starts_with(buf, b"HRB1:") or not ends_with(buf, b"\r\n") or len(buf) < 8 or load_u8(buf, 5) < 65 or load_u8(buf, 5) > 90`, returns `result == false`

| buf | returns |
| --- | --- |
| b"HRB1:P\r\n" | true |
| b"HRB1:PAID\r\n" | true |
| b"HRB1:p\r\n" | false |
| b"HRB1:\r\n" | false |
| b"BAD:P\r\n" | false |

#### Fuzz (40 runs, `buf`: bytes(0..=32))
- `result == (starts_with(buf, b"HRB1:") and ends_with(buf, b"\r\n") and len(buf) >= 8 and buf[5] >= b'A' and buf[5] <= b'Z')`

### `is_safe_order_id(id: &str) -> bool`

Returns `true` if and only if `id` is a non-empty ASCII order identifier prefixed with `ord_`, containing no path separators, whitespace, or colons, and at most 32 bytes long.

- When `is_ascii(id) and starts_with(id, "ord_") and len(id) >= 5 and len(id) <= 32 and not contains(id, "/") and not contains(id, "\\") and not contains(id, ":") and not contains(id, " ")`, returns `result == true`
- When `not is_ascii(id) or not starts_with(id, "ord_") or len(id) < 5 or len(id) > 32 or contains(id, "/") or contains(id, "\\") or contains(id, ":") or contains(id, " ")`, returns `result == false`

| id | returns |
| --- | --- |
| "ord_1001" | true |
| "ord_" | false |
| "ord_../etc" | false |
| "ord_a:b" | false |
| "order_1" | false |

#### Fuzz (40 runs, `id`: ascii(0..=40))
- `result == (starts_with(id, "ord_") and len(id) >= 5 and len(id) <= 32 and not contains(id, "/") and not contains(id, "\\") and not contains(id, ":") and not contains(id, " "))`

### `is_supported_currency(code: &str) -> bool`

Returns `true` if and only if `code` is one of Harbor's supported ISO-4217 currencies (`USD`, `EUR`, or `GBP`).

- When `code == "USD" or code == "EUR" or code == "GBP"`, returns `result == true`
- When `code != "USD" and code != "EUR" and code != "GBP"`, returns `result == false`

| code | returns |
| --- | --- |
| "USD" | true |
| "EUR" | true |
| "GBP" | true |
| "JPY" | false |

### `all_bytes_ascii_printable(buf: &[u8]) -> bool`

Returns `true` if and only if every byte in `buf` is printable 7-bit ASCII (`0x20..=0x7E`), proved inductively via a bounded loop invariant.

- Returns `result == forall(i, 0, len(buf), load_u8(buf, i) >= 32 and load_u8(buf, i) <= 126)`

| buf | returns |
| --- | --- |
| b"" | true |
| b"HRB1:PAID" | true |
| b"hello world!" | true |
| b"bad\nline" | false |
| b"\x7f" | false |
