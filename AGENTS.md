# AGENTS.md — Plimsoll

Guidance for AI agents and contributors working in this repository.

## Project Overview

**Plimsoll** (`cargo plimsoll`) is an agent-first **[VerifiedMark](https://verifiedmark.westness.cc/)** (`*.rs.v.md`, `verifiedmark-rust/0.2`) specification, capability-confinement, panic-freedom, and Z3 formal verification toolkit for stable Rust—so humans review the load-line spec, not the implementation wiring.

- Humans author and review concise **`*.rs.v.md`** specifications declaring capabilities (`## Permissions`), contracts (`Given` / `When` / `Returns`), invariants, panic-freedom limits, Mermaid state machines, and executable example tables.
- Implementations live in standard paired Rust **`<module>.rs`** files (`pub mod frame;`) with **zero runtime dependency on `plimsoll`**—verified implementation crates or directories are marked `linguist-generated=true` in `.gitattributes` so GitHub PR diffs focus review on `*.rs.v.md`.
- Plimsoll's `syn` capability analyzer and Z3 verifier ALWAYS inspect paired `<module>.rs` files at full strictness—`#[allow(...)]` or `#![allow(...)]` can never bypass capability, `unsafe`, or contract checks.

## Repository Layout

- `crates/plimsoll/` — Thin `#![no_std]`-compatible test-harness crate (`plimsoll` on crates.io, added under `[dev-dependencies]`). Exposes `spec_tests!` (compiling Markdown tables into native `#[test]` cases) and optional deterministic `sim::SimHost` (`feature = "sim"`).
- `crates/plimsoll-macros/` — Proc-macro crate (`plimsoll-macros`) implementing `spec_tests!`.
- `crates/plimsoll-core/` — Verification engine (`plimsoll-core`): `*.rs.v.md` parser (`spec/`), `syn`-based Rust capability & purity analyzer (`analyzer/`), contract AST + `syn` → SMT-LIB2 lowerer + Mermaid `stateDiagram-v2` FSM prover + SHA-256 disk-cached Z3 bridge (`smt/`), 11-stage VerifiedMark pipeline (with optional `coverage`/`mutation` stages) & `verifiedmark-report/0.2` JSON emitter (`pipeline/`), `ORACLE.md` MCP server (`mcp/`), and self-verified `limits.rs.v.md` ↔ `limits.rs`.
- `crates/cargo-plimsoll/` — Cargo subcommand binary (`cargo-plimsoll`, invoked as `cargo plimsoll <cmd>`): `init`, `setup`, `guide`, `check`, `parse`, `verify`, `mcp`.
- `examples/mini-redis/` — Canonical Rust reference example pairing zero-dependency `#![no_std]` pure specs (`mini-redis-core`: `frame`, `connection` FSM, `store` quota & TTL) with a thin TCP server (`mini-redis-server`).
- `examples/harbor/` — Full-stack 3-crate reference application (`harbor-core`, `harbor-service`, `harbor-server`) verified across every layer with Plimsoll.
- `docs/` — User-facing documentation synced to GitHub Wiki via `.github/workflows/publish-wiki.yml`.
- `site/` — Static landing page deployed to `https://plimsoll.westness.cc` via `.github/workflows/publish-docs.yml`.
- `assets/` — Brand assets (`plimsoll.svg`).

## Engineering Invariants

1. **Zero production footprint on verified specs:** Verified Rust crates (like `mini-redis-core`, `harbor-core`, and `harbor-service`) need zero runtime dependencies on `plimsoll`; `plimsoll` belongs in `[dev-dependencies]` only.
2. **100% stable Rust & zero `unsafe`:** Rust Edition 2024, `unsafe_code = "forbid"` workspace-wide. Never require nightly `rustc_private`.
3. **Strict Clippy, formatting & 500-line ceiling:**
   - Workspace lints enforce `clippy::all`, `clippy::pedantic`, `clippy::cognitive_complexity` (`-D warnings`, thresholds in `clippy.toml`), and `missing_docs`.
   - Use typed `thiserror` errors in library crates and avoid `unwrap()` / `expect()` in production paths.
   - Keep every source file under `crates/*/src` and `examples/*/crates/*/src` at or below 500 lines (`./scripts/check-file-sizes.sh`).
4. **Fail-closed soundness (VerifiedMark Core + `verifiedmark-rust/0.2`):**
   - Never silently drop unsupported Rust expressions, casts, or unverified calls during SMT lowering—always emit an explicit diagnostic.
   - Always treat `*.rs.v.md` `Given`/`When`/`Returns` contracts and `## Invariants` as authoritative (anti-cheat overlay).
   - Forbid `unsafe`, ambient `std::{fs,net,io,env,process,time,thread}`, `println!`/`dbg!`, interior-mutable `static`s, and default-`RandomState` `HashMap`/`HashSet` under `- Only: pure`.
5. **Spec-first workflow (`*.rs.v.md` before `*.rs`):**
   - Whenever adding or changing observable behavior of any Plimsoll-verified module (`limits`, `smt/policy`, `mini-redis-core`, `harbor-*`, or any new verified module inside `plimsoll-core` or `cargo-plimsoll`), **update its `*.rs.v.md` specification first** (contracts, permissions, constants, invariants, overflow/panic modes, FSMs, examples/fuzz) before editing `<module>.rs`, and verify with `cargo run -p cargo-plimsoll -- plimsoll verify`.
   - Prefer moving pure decision, classification, and validation logic inside `plimsoll-core` and `cargo-plimsoll` into self-verified `*.rs.v.md` ↔ `*.rs` modules wherever practical.
   - If `*.rs.v.md` (or VerifiedMark Core `v0.2` / `verifiedmark-rust/0.2`) cannot yet express a behavioral contract, explicitly flag that spec-language gap to the user rather than silently relying on out-of-band unit tests.
6. **Post-feature dogfooding retrospective & upstream feedback:**
   - After implementing any significant feature, parser/verifier pass, capability analyzer rule, SMT lowering capability, or `mini-redis` example slice, briefly note any rough edges, spec/DSL ergonomics friction, or VerifiedMark Core / Rust profile (`../verifiedmark`) gaps encountered while building and dogfooding it—so spec improvements and new conformance fixtures can be fed back upstream to `bradwestness/verifiedmark` and tracked in `ROADMAP.md`.
7. **Deterministic verification & tests:**
   - AST JSON, SMT-LIB2 emission, proof cache keys, and `verifiedmark-report/0.2` outputs MUST be 100% deterministic (`BTreeMap`/`BTreeSet`).
   - Never rely on fixed `std::thread::sleep` assertions in tests.

## Convergent Adversarial Review (`review-loop`)

Before committing or pushing any non-trivial parser, `syn` capability analyzer, SMT-LIB2 lowerer, Z3 runner, proc-macro, or MCP change:

1. Run `.agents/skills/review-loop/SKILL.md` via `run_workflow` using `.agents/skills/review-loop/scripts/review_loop.py` (`min_severity="high"`, `max_rounds=4`) scoped to touched files.
2. Fix every verified `critical`/`high` finding and add targeted regression tests before committing.

## Branch & Pull Request Workflow

All changes MUST land on `main` via short-lived, semantically named Pull Requests—never commit or push directly to `main`:

1. Create a semantically named branch off up-to-date `main` (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `perf/<slug>`, `chore/<slug>`, or `docs/<slug>`).
2. Run `review-loop` (for non-trivial code changes) and all local verification gates on the branch before opening or updating the PR.
3. Open a Pull Request against `main` (`gh pr create`), wait for the required CI check (`rust`) to pass, then squash-merge (`gh pr merge --squash`).
4. Immediately switch back to `main`, run `git pull --ff-only && git fetch --prune`, and delete the merged local branch (`git branch -D <branch>`).

## Repository Hygiene — Keep Everything In Sync

After every notable feature, API change, milestone, or bug fix, keep all user-facing artifacts up to date in the same PR:

1. **`CHANGELOG.md`** — Add a concise entry under `## [Unreleased]` following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
2. **`ROADMAP.md`** — Keep the roadmap strictly forward-looking in **Now / Next / Later** order; remove items once implemented (they belong in `CHANGELOG.md`).
3. **`docs/` (GitHub Wiki)** — Update relevant pages in `docs/` (and `docs/_Sidebar.md` if pages are added/renamed/removed).
4. **`README.md` & `site/index.html`** — Keep quick-start commands, crate table, and examples accurate.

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
