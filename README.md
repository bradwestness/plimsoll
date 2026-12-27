[![Plimsoll Logo](https://raw.githubusercontent.com/bradwestness/plimsoll/main/assets/icon.png)](https://plimsoll.westness.cc/)

# Plimsoll

[![CI](https://github.com/bradwestness/plimsoll/actions/workflows/ci.yml/badge.svg)](https://github.com/bradwestness/plimsoll/actions/workflows/ci.yml)
[![Website](https://github.com/bradwestness/plimsoll/actions/workflows/publish-docs.yml/badge.svg)](https://plimsoll.westness.cc/)
[![Crates.io](https://img.shields.io/crates/v/plimsoll.svg)](https://crates.io/crates/plimsoll)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/bradwestness/plimsoll/blob/main/LICENSE)

[Website](https://plimsoll.westness.cc) · [Docs.rs](https://docs.rs/plimsoll) · [Wiki](https://github.com/bradwestness/plimsoll/wiki) · [Roadmap](https://github.com/bradwestness/plimsoll/blob/main/ROADMAP.md) · [Changelog](https://github.com/bradwestness/plimsoll/blob/main/CHANGELOG.md)

**Plimsoll** (`cargo plimsoll`) brings an agent-first, **[VerifiedMark](https://verifiedmark.westness.cc/)** (`*.rs.v.md`) specification, capability-confinement, panic-freedom, and Z3 formal verification workflow to everyday **stable Rust**. It targets [VerifiedMark Core `0.5`](https://github.com/bradwestness/verifiedmark/blob/main/SPEC.md) (`verifiedmark-core/0.5`) and the canonical [Rust Profile (`verifiedmark-rust/0.5`)](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md).

> *"Keep your Cargo above the Plimsoll line."*

Humans author and review concise **`*.rs.v.md`** specifications declaring capabilities, contracts, panic-freedom limits, Mermaid state machines, and executable examples. Implementations live in plain paired **`<module>.rs`** files with **zero runtime dependency on `plimsoll`** (verified implementation files are collapsed in PR diffs via `.gitattributes` `linguist-generated=true`), and Plimsoll checks supported rules through its `syn` capability analyzer,
**Z3**, and native execution on stable Rust. Cargo verification runs inline
examples and named cases, including spec-local file fixtures. The
[release readiness matrix](https://github.com/bradwestness/verifiedmark/wiki/Reference-Implementations)
records the exact Core and profile coverage and the remaining conformance cases.

## Quick Example (`examples/mini-redis`)

```markdown
# mini_redis/frame

## Permissions
- Only: `pure`

## Constants
- `MAX_BULK_LEN = 536870912`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `validate_bulk_len(declared_len: i64) -> Option<u64>`

- When `declared_len < 0`, returns `result == None`
- When `declared_len > MAX_BULK_LEN`, returns `result == None`
- When `0 <= declared_len <= MAX_BULK_LEN`, returns `result == Some(declared_len)`

| declared_len | returns |
| --- | --- |
| -1 | None |
| 1024 | Some(1024) |
| 536870913 | None |
```

Paired with plain, zero-dependency `#![no_std]` Rust (`frame.rs`):

```rust
pub fn validate_bulk_len(declared_len: i64) -> Option<u64> {
    if declared_len < 0 || declared_len > 536_870_912 {
        None
    } else {
        Some(declared_len.unsigned_abs())
    }
}
```

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| **`plimsoll`** | Zero-bloat `#![no_std]` `[dev-dependencies]` crate exposing `spec_tests!` (compiling Markdown tables into `#[test]` functions) and optional deterministic `sim::SimHost`. |
| **`plimsoll-macros`** | Proc-macro crate backing `plimsoll::spec_tests!`. |
| **`plimsoll-core`** | Full `*.rs.v.md` parser, monotonic `_crate.rs.v.md` / `_mod.rs.v.md` manifest & `Cargo.toml`/`Cargo.lock` dependency auditor, `syn` capability & purity analyzer, `syn` → SMT-LIB2 lowerer (`forall`/`exists`/`count`/`permutation`), Mermaid `stateDiagram-v2` FSM verifier, Stage 8/9 `#### Scenario:` / `#### Fuzz` / `#### Simulate` execution driver, Stage 10 `vacuity` trivial-stub checker, optional Stage 11/12 `--coverage` & `--mutation` completeness gates, SHA-256 disk-cached Z3 bridge, `verifiedmark-report/0.5` JSON emitter (with `digests`, `evidence[]`, `stub_checks`, and `unchecked_exports`), and `ORACLE.md` MCP server. |
| **`cargo-plimsoll`** | Cargo subcommand (`cargo plimsoll init \| setup \| guide \| check \| parse \| verify \| mcp`). |
| **`examples/mini-redis`** | Minimal `#![no_std]` pure specs (`frame`, `connection` FSM, `store` quota & TTL) + thin TCP server adapter. |
| **`examples/harbor`** | Full-stack 3-crate **Harbor Checkout** reference application where every crate uses Plimsoll: `#![no_std]` `harbor-core` (`## Interface`/`## Bindings` trait subtyping, payload `enum`s, `?`/`From`, `## Invariants`, 6-state FSM, `&[u8]`/`&str`, `#### Fuzz`), `harbor-service` (capability-trait-injected `#### Scenario:` & 40-seed `#### Simulate`), and `harbor-server` (crate `## Dependencies` audit, cross-crate Z3-proved HTTP router, and loopback HTTP/1.1 tests). |
| [**Beacon**](examples/beacon) | Encode, inspect, and edit packed telemetry words. Exercises bit-vector contracts, shift bounds, and exhaustive round-trips. |
| [**Trendline**](examples/trendline) | Find the first out-of-band reading and earliest peak in a log. Exercises portable pointer widths, inductive slice loops, and seeded buffer fuzzing. |
| [**Greenhouse**](examples/greenhouse) | Replay a watering log and enforce per-zone cooldowns. Exercises sibling-module calls to a pure policy, injected clock and database capabilities, and stateful scenarios. |

## Quick Start

Requires **stable Rust (Edition 2024 / 1.89+)**. `cargo plimsoll setup` and `cargo plimsoll verify` automatically detect an existing [`z3`](https://github.com/Z3Prover/z3) binary (`PLIMSOLL_Z3` or `PATH`) or download and SHA-256-verify the pinned official Z3 `5.4.1` release into `~/.plimsoll/tools/z3/` across Linux, macOS, and Windows (x64 & ARM64). Set `PLIMSOLL_NO_DOWNLOAD=1` (or pass `--check` / `--no-download`) for strictly offline environments.

```bash
# Install via Homebrew (macOS & Linux, includes Z3)
brew install bradwestness/tap/plimsoll

# Optional: pre-provision or inspect the pinned Z3 binary
cargo run -p cargo-plimsoll -- plimsoll setup

# Full workspace verification
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --lib
cargo test --workspace --all-features
cargo run -p cargo-plimsoll -- plimsoll verify crates/plimsoll-core examples
```

## License

MIT — see [LICENSE](https://github.com/bradwestness/plimsoll/blob/main/LICENSE).
