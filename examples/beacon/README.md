# Beacon Telemetry

Beacon encodes, inspects, and updates 16-bit sensor readings. The command accepts decimal integers or hexadecimal with a `0x` prefix. It prints encoded words in hexadecimal.

| Bits | Field | Range |
| --- | --- | --- |
| 15–12 | Sensor channel | 0–15 |
| 11–2 | Raw sample | 0–1023 |
| 1–0 | Status flags | 0–3 |

```sh
cargo run -p beacon -- encode 2 512 1
# 0x2801
cargo run -p beacon -- decode 0x2801
# channel=2 sample=512 flags=1
cargo run -p beacon -- flags 0x2801 2
# 0x2802
```

The [`packet.rs.v.md`](crates/beacon/src/packet.rs.v.md) contracts describe the layout with division and remainder. The implementation uses shifts and masks. Plimsoll proves the two agree, shifts stay within the word width, and out-of-range fields are rejected. The native tests also round-trip all 65,536 words and check every valid replacement flag value.

```sh
cargo test -p beacon
cargo run -p cargo-plimsoll -- plimsoll verify examples/beacon
```
