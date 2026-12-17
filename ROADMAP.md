# Roadmap

Forward-looking priorities for **Plimsoll** (`verifiedmark-rust/0.1`). Shipped work is recorded in [`CHANGELOG.md`](./CHANGELOG.md).

## Now
- **`_crate.rs.v.md` / `_mod.rs.v.md` Monotonic Manifests & `## Dependencies` Audit:** Enforce crate-level `#![no_std]` + `#![forbid(unsafe_code)]` and `Cargo.toml`/`Cargo.lock` dependency capability ceilings.

## Next
- **`## Interface` & `## Bindings` Trait Subtyping:** Prove Rust `trait` implementations satisfy `## Interface` contracts via Z3 behavioral subtyping overlay.
- **Cross-Module Verified Core Calls:** Allow one verified `*.g.rs` core to invoke another verified pure core with modular contract substitution, including cross-module `impl From<Src> for Dst` resolution for `?`, `From::from`, and `.into()`.
- **`#### Simulate` Multi-Seed Chaos & Replay-Determinism Driver:** Execute `#### Simulate (N seeds, seed_start: M)` sweeps with `- Given` pre-state and first-seed replay determinism checks inside `cargo plimsoll verify`.

## Later
- **`Pointer width: portable` Dual-Width Proofs:** Automatically discharge `usize`/`isize` proof obligations across both 32-bit (`wasm32`) and 64-bit targets in one pass.
- **Bounded Loop Invariants & `forall` Quantifiers:** Verify bounded `for i in 0..n` loops over fixed arrays `[T; N]` and slices `&[T]`.
- **Full-Stack Web Sample (`samples/harbor-api`):** End-to-end reference workspace pairing a `#![no_std]` Plimsoll core, trait-injected capability shell, and thin Axum HTTP adapter.
