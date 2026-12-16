# AGENTS.md — Plimsoll

Guidance for AI agents and contributors working in this repository.

## Project Overview

**Plimsoll** (`cargo plimsoll`) is an agent-first **[VerifiedMark](https://verifiedmark.westness.cc/)** (`*.rs.v.md`, `verifiedmark-rust/0.1`) specification, capability-confinement, panic-freedom, and Z3 formal verification toolkit for stable Rust—so humans review the load-line spec, not the implementation wiring.

- Humans author and review concise **`*.rs.v.md`** specifications declaring capabilities (`## Permissions`), contracts (`Given` / `When` / `Returns`), invariants, panic-freedom limits, Mermaid state machines, and executable example tables.
- Implementations live in standard paired Rust **`<module>.rs`** files (`pub mod frame;`) with **zero runtime dependency on `plimsoll`**—verified core crates or directories are marked `linguist-generated=true` in `.gitattributes` so GitHub PR diffs focus review on `*.rs.v.md`.
- Plimsoll's `syn` capability analyzer and Z3 verifier ALWAYS inspect paired `<module>.rs` files at full strictness—`#[allow(...)]` or `#![allow(...)]` can never bypass capability, `unsafe`, or contract checks.

## Repository Layout

- `crates/plimsoll/` — Thin `#![no_std]`-compatible test-harness crate (`plimsoll` on crates.io, added under `[dev-dependencies]`). Exposes `spec_tests!` (compiling Markdown tables into native `#[test]` cases) and optional deterministic `sim::SimHost` (`feature = "sim"`).
- `crates/plimsoll-macros/` — Proc-macro crate (`plimsoll-macros`) implementing `spec_tests!`.
- `crates/plimsoll-core/` — Verification engine (`plimsoll-core`): `*.rs.v.md` parser (`spec/`), `syn`-based Rust capability & purity analyzer (`analyzer/`), contract AST + `syn` → SMT-LIB2 lowerer + Mermaid `stateDiagram-v2` FSM prover + SHA-256 disk-cached Z3 bridge (`smt/`), 9-stage VerifiedMark pipeline & `verifiedmark-report/0.1` JSON emitter (`pipeline/`), `ORACLE.md` MCP server (`mcp/`), and self-verified `limits.rs.v.md` ↔ `limits.rs`.
- `crates/cargo-plimsoll/` — Cargo subcommand binary (`cargo-plimsoll`, invoked as `cargo plimsoll <cmd>`): `init`, `setup`, `guide`, `check`, `parse`, `verify`, `mcp`.
- `examples/mini-redis/` — Canonical Rust reference example pairing a zero-dependency `#![no_std]` verified core (`mini-redis-core`: `frame`, `connection` FSM, `store` quota & TTL) with a thin TCP server (`mini-redis-server`).
- `docs/` — User-facing documentation synced to GitHub Wiki via `.github/workflows/publish-wiki.yml`.
- `site/` — Static landing page deployed to `https://plimsoll.westness.cc` via `.github/workflows/publish-docs.yml`.
- `assets/` — Brand assets (`plimsoll.svg`).

## Engineering Invariants

1. **Zero production footprint on verified cores:** Verified Rust cores (like `mini-redis-core`) need zero runtime dependencies on `plimsoll`; `plimsoll` belongs in `[dev-dependencies]` only.
2. **100% stable Rust & zero `unsafe`:** Rust Edition 2024, `unsafe_code = "forbid"` workspace-wide. Never require nightly `rustc_private`.
3. **Strict Clippy, formatting & 500-line ceiling:**
   - Workspace lints enforce `clippy::all`, `clippy::pedantic`, `clippy::cognitive_complexity` (`-D warnings`, thresholds in `clippy.toml`), and `missing_docs`.
   - Use typed `thiserror` errors in library crates and avoid `unwrap()` / `expect()` in production paths.
   - Keep every source file under `crates/*/src` and `examples/*/crates/*/src` at or below 500 lines (`./scripts/check-file-sizes.sh`).
4. **Fail-closed soundness (VerifiedMark Core + `verifiedmark-rust/0.1`):**
   - Never silently drop unsupported Rust expressions, casts, or unverified calls during SMT lowering—always emit an explicit diagnostic.
   - Always treat `*.rs.v.md` `Given`/`When`/`Returns` contracts and `## Invariants` as authoritative (anti-cheat overlay).
   - Forbid `unsafe`, ambient `std::{fs,net,io,env,process,time,thread}`, `println!`/`dbg!`, interior-mutable `static`s, and default-`RandomState` `HashMap`/`HashSet` under `- Only: pure`.
5. **Spec-first workflow (`*.rs.v.md` before `*.rs`):**
   - Whenever changing behavior of a verified module (`limits`, `mini-redis-core`, or any new verified module), update `*.rs.v.md` first before editing `<module>.rs`, and verify with `cargo run -p cargo-plimsoll -- plimsoll verify`.
6. **Deterministic verification & tests:**
   - AST JSON, SMT-LIB2 emission, proof cache keys, and `verifiedmark-report/0.1` outputs MUST be 100% deterministic (`BTreeMap`/`BTreeSet`).

## Convergent Adversarial Review (`review-loop`)

Before committing or pushing any non-trivial parser, `syn` capability analyzer, SMT-LIB2 lowerer, Z3 runner, proc-macro, or MCP change:

1. Run `.agents/skills/review-loop/SKILL.md` via `run_workflow` using `.agents/skills/review-loop/scripts/review_loop.py` (`min_severity="high"`, `max_rounds=4`) scoped to touched files.
2. Fix every verified `critical`/`high` finding and add targeted regression tests before committing.

## Branch & Pull Request Workflow

After initial bootstrap, all changes MUST land on `main` via short-lived, semantically named Pull Requests (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `chore/<slug>`, `docs/<slug>`), squash-merged once required CI checks (`rust`) pass.

## Verification Commands

```bash
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --lib
cargo test --workspace --all-features
cargo run -p cargo-plimsoll -- plimsoll verify crates/plimsoll-core examples/mini-redis
```

## Releases

- Automated via `.github/workflows/release.yml` using **crates.io OIDC Trusted Publishing** (`rust-lang/crates-io-auth-action@v1`) + `cargo publish`.
- Move `## [Unreleased]` entries in `CHANGELOG.md` under a dated `## [x.y.z] - YYYY-MM-DD` heading before tagging `vX.Y.Z` on `main`.
