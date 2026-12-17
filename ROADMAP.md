# Roadmap

Forward-looking priorities for **Plimsoll** (`verifiedmark-rust/0.1`). Shipped work is recorded in [`CHANGELOG.md`](./CHANGELOG.md).

## Now
- **`## Interface` & `## Bindings` Trait Subtyping:** Prove Rust `trait` implementations satisfy `## Interface` contracts via Z3 behavioral subtyping overlay.

## Next
- **Cross-Module Verified Core Calls:** Allow one verified `*.g.rs` core to invoke another verified pure core with modular contract substitution, including cross-module `impl From<Src> for Dst` resolution for `?`, `From::from`, and `.into()`.

## Later
- **`Pointer width: portable` Dual-Width Proofs:** Automatically discharge `usize`/`isize` proof obligations across both 32-bit (`wasm32`) and 64-bit targets in one pass.
- **Bounded Loop Invariants & `forall` Quantifiers:** Verify bounded `for i in 0..n` loops over fixed arrays `[T; N]` and slices `&[T]`.
