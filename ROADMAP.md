# Roadmap

Forward-looking priorities for **Plimsoll** (`verifiedmark-rust/0.1`). Shipped work is recorded in [`CHANGELOG.md`](./CHANGELOG.md).

## Now
- **`Pointer width: portable` Dual-Width Proofs:** Automatically discharge `usize`/`isize` proof obligations across both 32-bit (`wasm32`) and 64-bit targets in one pass.

## Next
- **Bounded Loop Invariants & `forall` Quantifiers:** Verify bounded `for i in 0..n` loops over fixed arrays `[T; N]` and slices `&[T]`.
