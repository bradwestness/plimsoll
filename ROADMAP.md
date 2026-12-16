# Roadmap

Forward-looking priorities for **Plimsoll** (`verifiedmark-rust/0.1`). Shipped work is recorded in [`CHANGELOG.md`](./CHANGELOG.md).

## Now
- **Auto-Provisioned Pinned Z3 Binary (`cargo plimsoll setup`):** Download and SHA-256-verify pinned Z3 release binaries into `~/.plimsoll/tools/z3/` across Linux, macOS, and Windows (x64 & ARM64) for zero-config onboarding.
- **Richer `syn` → SMT-LIB2 Lowering:** Expand lowering to full multi-arm `match` destructuring on arbitrary payload `enum`s, `?` early-return lowering with `From::from`, struct field updates, and `str` / `&[u8]` slice predicates (`starts_with`, `ends_with`, `contains`, `len`).
- **`#### Scenario:` & `#### Fuzz` Execution Driver:** Automatically execute multi-step stateful scenarios against `plimsoll::sim::SimHost` and bounded seeded fuzz sweeps inside `cargo plimsoll verify`.

## Next
- **`_crate.rs.v.md` / `_mod.rs.v.md` Monotonic Manifests & `## Dependencies` Audit:** Enforce crate-level `#![no_std]` + `#![forbid(unsafe_code)]` and `Cargo.toml`/`Cargo.lock` dependency capability ceilings.
- **`## Interface` & `## Bindings` Trait Subtyping:** Prove Rust `trait` implementations satisfy `## Interface` contracts via Z3 behavioral subtyping overlay.
- **Cross-Module Verified Core Calls:** Allow one verified `*.g.rs` core to invoke another verified pure core with modular contract substitution.

## Later
- **`Pointer width: portable` Dual-Width Proofs:** Automatically discharge `usize`/`isize` proof obligations across both 32-bit (`wasm32`) and 64-bit targets in one pass.
- **Bounded Loop Invariants & `forall` Quantifiers:** Verify bounded `for i in 0..n` loops over fixed arrays `[T; N]` and slices `&[T]`.
- **Full-Stack Web Sample (`samples/harbor-api`):** End-to-end reference workspace pairing a `#![no_std]` Plimsoll core, trait-injected capability shell, and thin Axum HTTP adapter.
