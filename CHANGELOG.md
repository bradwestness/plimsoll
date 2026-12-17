# Changelog

All notable changes to **Plimsoll** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [Unreleased]

### Fixed
- **Scoped Local-Type Shadowing & Accurate Capability Attribution (`analyzer/capabilities.rs`):**
  - Unconditional module- and block-local `struct`/`enum`/`trait` declarations (e.g., `pub enum Command`, `pub struct Instant`) are no longer falsely flagged as ambient `std` APIs on bare or `self::`-qualified paths, while preserving strict confinement across `use` trees, qualified/leading-colon paths, `#[cfg(...)]`-gated items, nested modules, and inner-block shadowing (`use ...::*`, `use ... as ...`, `type` aliases).
  - Fixed associated host-API capability attribution (`Instant::now()`, `SystemTime::now()`, `Command::new()`) to match the ambient type segment (`clock` / `process`) rather than the trailing method segment (which previously misreported `'net'`).

### Added
- **Richer `syn` → SMT-LIB2 Lowering (Payload `enum`s, `?` + `From::from`, Struct Updates & `&[u8]` Slices):**
  - Full multi-arm `match` destructuring on arbitrary algebraic payload `enum`s (unit, tuple, and struct variants, nested patterns, `..` rest patterns, range patterns `a..=b`, `|` or-patterns with merged bindings, plus payload enum constructors and `is Variant` / `tag(e)` in contracts) with fail-closed cycle detection for recursive types (`smt/payload.rs`, `smt/pat_match.rs`).
  - `?` early-return lowering on `Option<T>` and `Result<T, E>` with verified in-module `impl From<Src> for Dst` error conversion (plus explicit `From::from` / `T::from` / `.into()`), propagating all safety obligations and `&mut` invariant checks along early-return paths (`smt/structs.rs`).
  - Struct literal construction, `..base` functional struct field updates (including `Self { ..., ..*self }`), tuple struct construction, and nested struct field assignments (`self.inner.field = v` / `+=`).
  - Native Z3 `(Seq (_ BitVec 8))` lowering for `&[u8]` / `Vec<u8>` byte slices supporting `starts_with`, `ends_with`, `contains`, `len`, `is_empty`, `as_slice`, `b"..."` / `b'x'` / `&[...]` literals, `buf[i]` indexing with `Panic: forbid` bounds proofs, and contract `load_u8(buf, i)` (dogfooded in `examples/mini-redis/crates/mini-redis-core/src/frame.rs.v.md`).
  - Hardened export & SMT soundness: parameter-name parity in `check_signature_parity`, constant & scrutinee-scoped enum pattern resolution, short-circuit `&&`/`||` termination/`&mut` merging, RHS-before-LHS assignment evaluation order, `bv32`/`bv64` byte-slice & `tag()` widths, and fail-closed integer/`u8` literal bounds validation.
- **VerifiedMark Core v0.1 Clock Control, Stateful `#### Simulate` Pre-State & Strict Bounds:**
  - Added Z3-proved `is_valid_simulate_bounds` to self-verified `crates/plimsoll-core/src/limits.rs.v.md` ↔ `limits.rs`, supporting singular `1 seed` / `N seeds`, signed 64-bit seed-range overflow rejection, optional `- Given` pre-state bullets in `SpecSimulate`, and strict rejection of empty `#### Simulate` blocks, `seed =` inside `Simulate`, and unsupported `- Fault` directives.
  - Extended `plimsoll::sim::SimHost` with `advance_millis`, `advance_duration` (`ms`/`s`/`m`/`h`), `stub_http_timeout`, `stdout_contains`, `fs_exists`, and `db_exists`, and added VerifiedMark conformance tests (`crates/plimsoll-core/tests/verifiedmark_conformance.rs`).
- **Sound `&str` / `String` SMT-LIB2 Lowering, Hardened SMT Soundness & Self-Verified Archive Path/DLL Classifiers:**
  - Added SMT-LIB2 `String` lowering for `&str` / `String` parameters, UTF-8 string literals (with unambiguous `\u{...}` escaping and fail-closed rejection above SMT-LIB2's `U+2FFFF` alphabet ceiling), `starts_with`, `ends_with`, `contains`, `is_empty`, `is_ascii`, `==`/`!=`, and `len` (enforcing `is_ascii` UTF-8 byte-length soundness obligations across both Rust bodies and `Given`/`When`/`Returns`/`## Invariants` contracts).
  - Hardened `plimsoll-core`'s SMT lowerer and witness decoder with lexical `let`/pattern shadowing scopes, `&mut` mutation and termination tracking across `match` arms, bidirectional `IntKind` inference & strict operand type matching, accurate `Option`/`Result` payload typing, and a dedicated S-expression/string-aware Z3 model parser (`smt/model.rs`).
  - Promoted `is_https_url`, `is_safe_archive_path`, and `is_windows_runtime_dll_lower` into the self-verified `crates/plimsoll-core/src/smt/policy.rs.v.md` core, and introduced `DownloadPolicy` (`decide_download_policy`) so `decide_z3_action` proves full Z3 resolution precedence with zero `#[allow(clippy::fn_params_excessive_bools)]`.
- **`plimsoll::spec_tests!` Auto-Scoped Submodules, Type Auto-Import & Strict Table Parsing:**
  - `plimsoll::spec_tests!("src/foo.rs.v.md", crate::foo)` now expands into a unique private test submodule that automatically imports `crate::foo::*`, uses quote/backtick/escape-aware GFM row splitting, and fails compilation on mismatched row column counts rather than silently skipping rows.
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
