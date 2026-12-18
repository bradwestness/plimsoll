# Plimsoll Spec Format (`*.rs.v.md`)

Plimsoll implements **[VerifiedMark Core `v0.2`](https://github.com/bradwestness/verifiedmark/blob/main/SPEC.md)** and the canonical **[Rust Profile (`verifiedmark-rust/0.2`)](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md)**.

## Idiomatic Module Pairing & Diff Hygiene

Place `<module>.rs.v.md` right beside a normal Rust module `<module>.rs`—no special file suffixes, no `#[path]` hacks, and zero runtime dependencies on `plimsoll`:

```rust
// crates/mini-redis-core/src/lib.rs
#![no_std]

pub mod connection;
pub mod frame;
pub mod store;
```

Collapse verified spec implementations in GitHub PR diffs via `.gitattributes`:

```gitattributes
crates/*-core/src/**/*.rs linguist-generated=true
```

Add `plimsoll` under `[dev-dependencies]` to compile inline Markdown example tables into native `#[test]` functions (each invocation generates an isolated test submodule and auto-imports the target module's public types and enums):

```rust
#[cfg(test)]
plimsoll::spec_tests!("src/frame.rs.v.md", crate::frame);
```

## Rust Capability Confinement (`## Permissions`)

Under `- Only: \`pure\``, Plimsoll's `syn` analyzer statically forbids:

- Any `unsafe` block/fn/impl or `extern` FFI (unless `unsafe` is explicitly permitted)
- Ambient `std::fs`, `std::net`, `std::io`, `std::env`, `std::process`, `std::time`, `std::thread`
- Console macros (`print!`, `println!`, `eprint!`, `eprintln!`, `dbg!`)
- Interior-mutable globals (`static mut`, `Atomic*`, `Mutex`, `RwLock`, `OnceLock`, `LazyLock`, `thread_local!`)
- Default-`RandomState` `HashMap` / `HashSet` (use `BTreeMap` / `BTreeSet` for determinism)

## Rust Verification Limits (`## Limits`)

- `- Overflow: checked | unbounded | bv`
- `- Panic: forbid | allow` (default `forbid`: proves `.unwrap()`, `.expect()`, `.clamp(lo, hi)`, indexing, div/rem-by-zero, shift bounds, and `panic!()` unreachable)
- `- Pointer width: 64 | 32 | portable`

Beacon uses `bv` for bit packing and shift checks. Trendline uses `portable` and inductive `// @invariant:` comments to prove `usize` index contracts for both 32- and 64-bit targets. See [[Example Apps|Examples]].

## Example tables

`cargo plimsoll verify` runs table rows against the checked Rust artifact
after proof. Cells bind to argument names and use literals, native enum and
record constructors, and declared constants. A failing row reports its
inputs and replay seed at the `scenario` gate. Continue using
`plimsoll::spec_tests!` when the same examples should also run under
`cargo test`.

## Stateful Scenarios (`#### Scenario:`) & Seeded Fuzzing (`#### Fuzz`)

`cargo plimsoll verify` automatically compiles and executes Stage 8 checks after capability, export, and Z3 proof stages:

- **`#### Scenario: <label>`:** Executes multi-step `- Given` / `- When` / `- Then` scenarios against an isolated deterministic `plimsoll::sim::SimHost` (`db`, `fs`, `http` stubs & timeouts, `clock = "<rfc3339-utc>"`, `seed`, `advance_clock(<duration>)`, and per-`When` `returns`/`stdout` assertions). Functions may either accept `&mut SimHost` directly or inject a zero-dependency local host `pub trait` whose required methods match `SimHost`.
- **`#### Fuzz (N runs, ...)`:** Runs `1..=10,000` deterministic seeded sweeps over `int(lo..=hi)`, `bytes(lo..=hi)`, `ascii(lo..=hi)`, `buf(len_lo..=len_hi, val_lo..=val_hi)`, and `bool` generators (always covering range endpoints), reporting the exact failing `seed` and concrete witness inputs on property violation or panic.
- **`#### Simulate (N seeds [, seed_start: M])`:** Sweeps `N` sequential seeds (`1..=10,000`) from fresh `- Given` virtual host pre-state, executes `seed_start` twice to enforce bit-for-bit replay determinism across return values and `SimHost` state, and reports failing seeds at `stage = "simulate"`.

Scenarios, fuzzing, and simulations can resolve `crate::` and `super::` through a Cargo library or binary's declared module tree, including from private modules. Plimsoll checks the crate sources against the executable spec's permissions before running them. It uses Cargo metadata for the target, edition, and package-local default features, and links self-contained local path dependencies with their defaults.

Crate-aware execution reports a diagnostic for build scripts, registry dependencies, conditional or ambiguous declarations of the paired module, and macros whose effects the runner cannot inspect. Self-contained Rust 2024 modules can still use the standalone harness, as can loose source/spec pairs.

Export signatures in specs omit reference lifetimes, even when the Rust implementation returns a static string.

## Monotonic Manifests (`_crate.rs.v.md` / `_mod.rs.v.md`) & `## Dependencies`

Place `_crate.rs.v.md` at a crate root (beside `Cargo.toml`) or `_mod.rs.v.md` inside any module directory to enforce monotonic ceilings across all descendant `*.rs.v.md` specs:

- **Monotonic inheritance:** Ancestor manifests compose outermost-first. Descendants inherit omitted `## Permissions` / `## Limits` and may narrow them, but may never widen capabilities or weaken `Overflow`, `Panic: forbid`, or `Pointer width: portable`.
- **Crate-level hardening:** Pure/alloc `_crate.rs.v.md` manifests enforce `#![no_std]` and `#![forbid(unsafe_code)]` (or `[lints.rust] unsafe_code = "forbid"` / workspace lint inheritance) on the crate root.
- **Dependency audit (`## Dependencies`):** Audits `Cargo.toml` runtime dependencies (`[dependencies]`, `[target.*.dependencies]`, excluding `[dev-dependencies]` and `[build-dependencies]`) and `Cargo.lock` transitive runtime closures (failing closed when `Cargo.lock` is missing under `- Transitive: forbid`) against `- Only: none | <crates>`, `- Allow:`, `- Deny:`, `- Transitive: forbid | allow`, and per-crate capability ceilings (``- `crate_name`: `pure` ``).
