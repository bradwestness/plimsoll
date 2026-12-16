# Changelog

All notable changes to **Plimsoll** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [Unreleased]

### Added
- **Initial Workspace & `verifiedmark-rust/0.1` Implementation:**
  - `plimsoll` thin `#![no_std]`-compatible `[dev-dependencies]` test crate (`spec_tests!` + optional deterministic `sim::SimHost`). Verified production cores require zero runtime dependency on `plimsoll`.
  - `plimsoll-macros` procedural macro crate compiling inline GFM example tables into native Rust `#[test]` functions.
  - `plimsoll-core` full `*.rs.v.md` parser (`verifiedmark-core/0.1` + `verifiedmark-rust/0.1`), `syn`-based static capability/purity analyzer (forbidding `unsafe`, ambient `std` I/O, interior-mutable statics, and ambient `RandomState` `HashMap` in `pure` modules), `syn` → SMT-LIB2 lowerer (signed/unsigned fixed-width integers, explicit `.checked_*`/`.saturating_*`/`.wrapping_*`/`.clamp`/`.abs_diff`/`.unsigned_abs`, `Option<T>` / `Result<T, E>` / enums, panic-freedom `- Panic: forbid`, checked/bit-vector overflow, `&mut` + `old(...)`, and `## Invariants`), Mermaid `stateDiagram-v2` exhaustive FSM verifier, SHA-256 disk-cached Z3 solver runner, canonical `verifiedmark-report/0.1` JSON reports, and `ORACLE.md` MCP server.
  - `cargo-plimsoll` CLI (`cargo plimsoll init|setup|guide|check|parse|verify|mcp`).
  - Self-verified `crates/plimsoll-core/src/limits.rs.v.md` ↔ `limits.rs` module and canonical `examples/mini-redis/` workspace (`#![no_std]` zero-dep `mini-redis-core` + thin `mini-redis-server` TCP shell).
  - Brand SVG emblem (`assets/plimsoll.svg`), static landing page (`site/` for `https://plimsoll.westness.cc`), Wiki docs (`docs/`), CI, and crates.io OIDC Trusted Publishing workflow.
