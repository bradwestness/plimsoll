# Changelog

All notable changes to **Plimsoll** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [Unreleased]

### Added
- **Auto-Provisioned Pinned Z3 Binary (`cargo plimsoll setup`):**
  - Pinned official `Z3Prover/z3` `5.4.1` release manifest with per-platform SHA-256 digests covering Linux (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x64`, `arm64`, `x86`), installing atomically into `~/.plimsoll/tools/z3/` (overridable via `PLIMSOLL_HOME`).
  - Self-verified `crates/plimsoll-core/src/smt/policy.rs.v.md` ↔ `policy.rs` core formally proving resolution precedence (`PLIMSOLL_Z3` > `PATH` > managed cache > pinned download) and overflow-safe bounded archive extraction limits.
  - Hardened pure-Rust HTTPS downloader (`ureq` + `rustls`) and ZIP extractor (`zip` + `zlib-rs`) with constant-time SHA-256 verification, cross-process OS file locking (`File::try_lock`), symlink/zip-slip/duplicate rejection, streaming zip-bomb size caps, and allowlisted Windows VC++ runtime DLL extraction.
  - Upgraded `cargo plimsoll setup [--check] [--force] [--json]`, zero-config auto-provisioning in `cargo plimsoll verify [--no-download]` and the MCP `verifiedmark_verify` tool, plus `PLIMSOLL_NO_DOWNLOAD=1` offline enforcement.
- **Initial Workspace & `verifiedmark-rust/0.1` Implementation:**
  - `plimsoll` thin `#![no_std]`-compatible `[dev-dependencies]` test crate (`spec_tests!` + optional deterministic `sim::SimHost`). Verified production cores require zero runtime dependency on `plimsoll`.
  - `plimsoll-macros` procedural macro crate compiling inline GFM example tables into native Rust `#[test]` functions.
  - `plimsoll-core` full `*.rs.v.md` parser (`verifiedmark-core/0.1` + `verifiedmark-rust/0.1`), `syn`-based static capability/purity analyzer (forbidding `unsafe`, ambient `std` I/O, interior-mutable statics, and ambient `RandomState` `HashMap` in `pure` modules), `syn` → SMT-LIB2 lowerer (signed/unsigned fixed-width integers, explicit `.checked_*`/`.saturating_*`/`.wrapping_*`/`.clamp`/`.abs_diff`/`.unsigned_abs`, `Option<T>` / `Result<T, E>` / enums, panic-freedom `- Panic: forbid`, checked/bit-vector overflow, `&mut` + `old(...)`, and `## Invariants`), Mermaid `stateDiagram-v2` exhaustive FSM verifier, SHA-256 disk-cached Z3 solver runner, canonical `verifiedmark-report/0.1` JSON reports, and `ORACLE.md` MCP server.
  - `cargo-plimsoll` CLI (`cargo plimsoll init|setup|guide|check|parse|verify|mcp`).
  - Self-verified `crates/plimsoll-core/src/limits.rs.v.md` ↔ `limits.rs` module and canonical `examples/mini-redis/` workspace (`#![no_std]` zero-dep `mini-redis-core` + thin `mini-redis-server` TCP shell).
  - Brand SVG emblem (`assets/plimsoll.svg`), static landing page (`site/` for `https://plimsoll.westness.cc`), Wiki docs (`docs/`), CI, and crates.io OIDC Trusted Publishing workflow.
