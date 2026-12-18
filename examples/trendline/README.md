# Trendline Reading Log

Trendline reads whitespace-separated signed 32-bit readings from standard input. It reports how many consecutive readings were inside the inclusive band, where the first exception occurred, and where the peak first appeared. Indices are zero-based.

```sh
printf '%s\n' '-5 0 8' '13 13 -9' | cargo run -p trendline -- -5 8
# readings=6 in_band_prefix=3
# first_outside index=3 value=13
# peak index=3 value=13
```

The [`scan.rs.v.md`](crates/trendline/src/scan.rs.v.md) contracts use `forall` to specify properties of the entire prefix or series. Inductive loop invariants prove the results on arbitrary slice lengths, including repeated peaks, at both supported pointer widths. The executable spec also sweeps seeded signed buffers against Rust's iterator maximum and first-position operations.

```sh
cargo test -p trendline
cargo run -p cargo-plimsoll -- plimsoll verify examples/trendline
```
