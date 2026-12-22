# Plimsoll Spec Format (`*.rs.v.md`)

**Plimsoll** ([`cargo-plimsoll` on crates.io](https://crates.io/crates/cargo-plimsoll)) implements **[VerifiedMark Core `0.5`](https://github.com/bradwestness/verifiedmark/blob/main/SPEC.md)** (`verifiedmark-core/0.5`) and the canonical **[Rust Profile (`verifiedmark-rust/0.5`)](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md)**. See [`CONFORMANCE.md`](https://github.com/bradwestness/plimsoll/blob/main/CONFORMANCE.md) for the complete conformance matrix.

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

Add [`plimsoll`](https://crates.io/crates/plimsoll) under `[dev-dependencies]` to compile inline Markdown example tables into native `#[test]` functions (each invocation generates an isolated test submodule and auto-imports the target module's public types and enums):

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
- Heap allocations (`Vec`, `String`, `Box`, `vec!`, `format!`, `alloc::*`) unless `alloc` is explicitly permitted

## Rust Verification Limits & Arithmetic (`## Limits`)

- `- Overflow: checked | unbounded | bv`
- `- Panic: forbid | allow` (default `forbid`: proves `.unwrap()`, `.expect()`, `.clamp(lo, hi)`, indexing, div/rem-by-zero, shift bounds, and `panic!()` unreachable)
- `- Pointer width: 64 | 32 | portable` (proves and fuzzes both 32-bit and 64-bit `usize`/`isize` bounds under `portable`)

Under [`profiles/rust.md`](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md) §2.1, Plimsoll discharges:

- Plain checked `+`, `-`, `*`, unary `-`, `/`, `%`, and shift-bounds (`0 <= rhs < bit_width` for plain `<<` / `>>` under both `checked` and `bv`).
- Explicit `.checked_{add,sub,mul,div,rem,neg,shl,shr}`, `.saturating_{add,sub,mul}`, `.wrapping_{add,sub,mul,neg,shl,shr}` (under both `checked` and `bv`), `.abs_diff`, `.clamp(lo, hi)`, and `.unsigned_abs()`.

Beacon uses `bv` for bit packing and shift checks. Trendline uses `portable` and inductive `// @invariant:` comments to prove `usize` index contracts for both 32- and 64-bit targets. See [[Example Apps|Examples]].

## Hardened State Machines (`## State Machine` / `#### State Machine`)

Plimsoll exhaustively verifies Mermaid `stateDiagram-v2` transition tables with Z3:

- **Directives & fail-closed checks:** Supports `- Verify:` (required fail-closed on standalone `## State Machine`), `- Terminal check:`, `- Accepted:` / `- Rejected:`, reachability/dead-end checks, and inherent or trait methods.
- **Full Rust transition signatures:** `(State, State) -> bool`, `(State, Event) -> bool | Option<State> | Result<State, E> | State | PayloadEnum`, and `(&mut State, Event) -> bool | Result<(), E>`.
- **Transition-body safety proofs:** Discharges panic-freedom, checked overflow, div/shift bounds, and `Pointer width: portable` (32-bit and 64-bit) obligations inside transition bodies.

## Executable Diagrams (`## Sequence` & `## Topology`)

- **`## Sequence` / `#### Sequence`:** Parses and executes Mermaid `sequenceDiagram` blocks at `stage: "scenario"`, supporting explicit multi-receiver `participant`/`actor <Alias> as <workspace/module>` bindings, rejecting duplicate aliases and ambiguous duplicate exports, resolving unqualified enum variants, checking typed returns or `_`/`any` wildcards, and asserting `Note ...: stdout "..."` expectations.
- **`## Topology`:** Validates Mermaid `flowchart LR|RL|TB|TD|BT` edges, capability labels, cycle freedom, and closed-world parity against `## Imports` and Rust module dependencies at `stage: "dependencies"`.

## Example Tables, `## Tests`, Scenarios, Fuzzing & Simulation

`cargo plimsoll verify` executes concrete checks after capability, export, and Z3 proof stages:

- **Example tables & `#### Case` / `@file`:** Runs inline Markdown table rows and named `#### Case` blocks (including spec-local `@file` binary/UTF-8 fixtures) against the checked Rust artifact, reporting failing inputs and replay seed at `stage: "scenario"`. Continue using `plimsoll::spec_tests!` when the same examples should also run under `cargo test`.
- **`## Tests`:** Compiles and executes zero-argument `-> bool` and `-> ()` / `unit` test functions at `stage: "scenario"`, rejecting invalid signatures and enforcing exclusion from production library exports and production `## Imports`.
- **`#### Scenario: <label>`:** Executes multi-step `- Given` / `- When` / `- Then` scenarios against an isolated deterministic `plimsoll::sim::SimHost` (`db`, `fs`, `http` stubs & timeouts, scoped HTTP call counts `was called <N> times [in last call]`, modeled invocation failure assertions `fails with "<fault>"`, `clock = "<rfc3339-utc>"`, `seed`, `advance_clock(<duration>)`, and per-`When` `returns`/`stdout` assertions). Functions may either accept `&mut SimHost` directly or inject a zero-dependency local host `pub trait` whose required methods match `SimHost`.
- **`#### Fuzz (N runs, ...)`:** Runs `1..=10,000` deterministic seeded sweeps over `int(lo..=hi)`, `bytes(lo..=hi)`, `ascii(lo..=hi)`, `buf(len_lo..=len_hi, val_lo..=val_hi)`, and `bool` generators (substituting `## Constants`, validating 1-run distinct-endpoint bounds at `parse`, always covering range endpoints, and enforcing 32-bit `usize`/`isize` bounds under `Pointer width: portable | 32`), reporting the exact failing `seed` and concrete witness inputs on property violation or panic.
- **`#### Simulate (N seeds [, seed_start: M])`:** Sweeps `N` sequential seeds (`1..=10,000`) from fresh `- Given` virtual host pre-state with optional immutable `let` bindings, executes `seed_start` twice to enforce bit-for-bit replay determinism across return values and `SimHost` state, and reports failing seeds at `stage: "simulate"`.
- **`## Expect Failure`:** Evaluates matching stage/substring expectations (including `Stage: parse` and `Stage: vacuity`); inconclusive solver (`unknown`/`timeout`) and runner timeout verdicts (`code: "inconclusive"`) never satisfy `## Expect Failure`.
- **Stage 10 (`vacuity`) & Optional Stage 11 (`coverage`) / Stage 12 (`mutation`):** Stage 10 (`vacuity`) automatically tests non-`- Unchecked` `## Behavior` exports against trivial constant stubs (`true`/`false`, `0`, `""`) and reports `summary.stub_checks` and `summary.unchecked_exports`. Pass `--coverage` / `--min-coverage <pct>` and/or `--mutation` / `--min-mutation <pct>` to `cargo plimsoll verify` to measure `#![no_std]`-safe branch coverage and Z3/concrete mutation completeness (`summary.branch_coverage`, `summary.mutation_completeness`).

Scenarios, fuzzing, and simulations can resolve `crate::` and `super::` through a Cargo library or binary's declared module tree, including from private modules. Plimsoll checks the crate sources against the executable spec's permissions before running them. It uses Cargo metadata for the target, edition, and package-local default features, and links self-contained local path dependencies with their defaults.

Crate-aware execution reports a diagnostic for build scripts, registry dependencies, conditional or ambiguous declarations of the paired module, and macros whose effects the runner cannot inspect. Self-contained Rust 2024 modules can still use the standalone harness, as can loose source/spec pairs.

Export signatures in specs omit reference lifetimes, even when the Rust implementation returns a static string.

## Monotonic Manifests (`_crate.rs.v.md` / `_mod.rs.v.md`), `## Dependencies` & `## Imports` Receipts

Place `_crate.rs.v.md` at a crate root (beside `Cargo.toml`) or `_mod.rs.v.md` inside any module directory to enforce monotonic ceilings across all descendant `*.rs.v.md` specs:

- **Monotonic inheritance:** Ancestor manifests compose outermost-first. Descendants inherit omitted `## Permissions` / `## Limits` and may narrow them, but may never widen capabilities or weaken `Overflow`, `Panic: forbid`, or `Pointer width: portable`.
- **Crate-level hardening:** Pure/alloc `_crate.rs.v.md` manifests enforce `#![no_std]` and `#![forbid(unsafe_code)]` (or `[lints.rust] unsafe_code = "forbid"` / workspace lint inheritance) on the crate root.
- **Dependency audit (`## Dependencies`):** Audits `Cargo.toml` runtime dependencies (`[dependencies]`, `[target.*.dependencies]`, excluding `[dev-dependencies]` and `[build-dependencies]`) and `Cargo.lock` transitive runtime closures (failing closed when `Cargo.lock` is missing under `- Transitive: forbid`) against `- Only: none | <crates>`, `- Allow:`, `- Deny:`, `- Transitive: forbid | allow`, and per-crate capability ceilings (``- `crate_name`: `pure` ``), cross-checking local path dependencies' `_crate.rs.v.md` manifests when present.
- **`## Imports` receipts, `digests` & `evidence[]`:** `cargo plimsoll verify --json` emits `verifiedmark-report/0.5` with `sha256:<64 hex>` spec content `digests` and structured per-subject federation `evidence[]` records (`spec`, `spec_digest`, `core`, `profile`, `effective_policy`, `checked_inputs`, `eligible`). Cross-profile `## Imports` validate incoming verification receipts via `<spec>.verified.json` sidecars or `cargo plimsoll verify --attestations <file>` (enforcing `passed: true`, `eligible: true`, matching `spec_digest`, `core`, `profile`, `checked_inputs`, optional `artifact`, compatible `effective_policy.overflow`, monotonic capability attenuation, and transitive cycle detection).
