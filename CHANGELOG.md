# Changelog

All notable changes to **Plimsoll** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [Unreleased]

## [0.9.0] - 2026-12-22

### Added
- **VerifiedMark Core `0.5` / Report `0.5` / AST `0.5` / Rust Profile `0.5` Conformance (`verifiedmark-core/0.5`, `verifiedmark-report/0.5`, `verifiedmark-ast/0.5`, `verifiedmark-rust/0.5`, pinned to frozen `v0.5.0` / `ae513244`):**
  - Added `- Unchecked: \`<reason>\`` directive on `## Behavior` exports (rejecting empty, un-backticked, duplicate, or `## Interface`/`## Tests` usages at `parse`, serializing `unchecked_reason` in AST JSON, and reporting `summary.unchecked_exports`).
  - Enforced Core `0.5` §6.1 no-silent-prose (every `## Behavior` export requires a postcondition, executable check/diagram, or `- Unchecked: \`<reason>\``) and §6.5 balanced concrete-example-only `bool` coverage (both `true` and `false` required at `parse`).
  - Added parse-time arity/binder validation and Z3 SMT-LIB2 lowering for Core `0.5` §6.3 `exists(i, lo, hi, body)`, `count(i, lo, hi, body)`, and `permutation(a, b)` alongside `forall` (quantifier-free expansion for static fixed arrays, `define-fun-rec` + sound axioms for symbolic slices, fail-closed in `Overflow: bv`).
  - Added Core `0.5` §12 Full-Count Verification Invariant checks across SMT obligation discharge and Stage 8/9 execution harnesses, plus mandatory **Stage 10 `vacuity`** trivial-stub non-vacuity checking (`true`/`false` for `bool`, `0` for integer types, `""` for `string`/`bytes`), emitting `stage: "vacuity"` with `witness: { kind: "vacuity", actual }` on surviving stubs, `summary.stub_checks: { count, total }`, and `## Expect Failure` `- Stage: \`vacuity\`` support.
  - Preserved backward-compatible federation receipt ingestion across `verifiedmark-report/0.3`, `0.4`, and `0.5` (`verifiedmark-core/0.3`, `0.4`, `0.5`) and `VerifyReport::validate()` support across `0.2`–`0.5`.
  - Tightened `examples/harbor/crates/harbor-core/src/policies.rs.v.md` (`PercentDiscount::discount_for`) so all workspace examples pass Stage 10 `vacuity`, and enabled `check-shared-execution.py --probe-05 rust` in CI.

## [0.8.0] - 2026-12-21

### Added
- **VerifiedMark Core `0.4` / Report `0.4` / Rust Profile `0.4` Conformance (`verifiedmark-core/0.4`, `verifiedmark-report/0.4`, `verifiedmark-rust/0.4`, `verifiedmark-ast/0.4`, pinned to frozen `v0.4.0` / `e2b7189c`):**
  - Added dedicated `proc` capability in `## Permissions` (interoperable with legacy Rust `process` alias) for `std::process` and `Command` confinement (`spec/directives.rs`, `spec/model.rs`, `manifest/compose.rs`).
  - Added optional `stdin` and `stderr` support across inline example tables, `#### Case`, `#### Scenario:`, `SimHost`, and zero-dependency `LocalHostTrait` bridges (`sim.rs`, `runner/sim_runtime.rs`, `runner/examples.rs`, `runner/scenario_ast.rs`, `runner/scenario_then.rs`, `runner/codegen.rs`).
  - Enforced Core `0.4` parse-time validation for `#### Case:` `returns` vs `returns.<field>` mutual exclusion and `after <param>[.<field>]` parameter lookup (`#95`), plus `#### Scenario:` `proc` call-count and inbound `http response status == <100..=599>` assertions (`#96`), while keeping strict `## Expect Failure` stage validation (`#97`).
  - Accepted both `verifiedmark-report/0.4` (`verifiedmark-core/0.4`) and `verifiedmark-report/0.3` (`verifiedmark-core/0.3`) in cross-profile federation receipts (`spec/report.rs`, `manifest/attestation.rs`, `manifest/evidence_check.rs`).
  - Pinned CI to frozen VerifiedMark `v0.4.0` (`e2b7189c`) and enabled `check-shared-execution.py --probe-04 rust`.

### Changed
- Updated `zip` dependency (`9.9.0` -> `9.10.0`) and `actions/upload-pages-artifact` (`v4` -> `v5`).

## [0.7.0] - 2026-12-19

### Added
- **VerifiedMark Core `0.3` / Report `0.3` / Rust Profile `0.3` Conformance (`verifiedmark-core/0.3`, `verifiedmark-report/0.3`, `verifiedmark-rust/0.3`, `verifiedmark-ast/0.3`):**
  - Emit structured per-subject `evidence[]` records (`spec`, `spec_digest`, `core`, `profile`, `effective_policy`, `checked_inputs`, `eligible`) alongside `digests` (`spec/evidence.rs`, `pipeline/evidence.rs`), and validate incoming cross-profile `## Imports` receipts against `verifiedmark-report/0.3` `evidence[]` (`passed == true`, `eligible == true`, matching `spec_digest`, `core`, `profile`, `checked_inputs`, optional `artifact`, compatible `effective_policy.overflow`, and monotonic permissions subset) failing closed at `dependencies` (`manifest/evidence_check.rs`, `manifest/attestation.rs`).
  - Enforce 1-run `#### Fuzz` endpoint counts (`#43`): reject `#### Fuzz (1 runs, ...)` at `parse` when any standard generator (`int`, `bytes`, `ascii`, `buf`) has distinct endpoints after substituting `## Constants`, and substitute `## Constants` in Stage 8 fuzz generator bounds (`spec/core03_syntax.rs`, `spec/parser/validation.rs`, `runner/fuzz_ast.rs`).
  - Support scoped HTTP request counts in `#### Scenario:` (`#67`): `Then http <METHOD> "<url>" was called <N> times` (cumulative, counting dispatched attempts including timeouts) and `... was called <N> times in last call` (scoped to most recent invocation, unaffected by `advance_clock`), rejecting negative/non-integer counts at `parse` (`runner/scenario_then.rs`, `runner/codegen.rs`).
  - Support modeled invocation failure assertions in `#### Scenario:` (`#68`): `Then fails with "<fault>"` / `'...'` settling modeled scenario panics so subsequent host checks and later `When` steps can continue while preserving ordinary `Result::Err` returns as typed values and preventing unresolved effects, violated preconditions, non-string panics, or inconclusive failures from satisfying `fails with` (`runner/scenario_then.rs`, `runner/codegen.rs`, `sim.rs`, `runner/sim_runtime.rs`).
  - Support immutable `let <ident> = <expr>` bindings in `#### Simulate` (`#70`) evaluated once per seed in lexical order without re-invoking, rejecting `let result = ...`, duplicate `let`, and `- Given` after `let` at `parse` (`spec/body.rs`, `runner/simulate_ast.rs`, `runner/simulate_codegen.rs`).
  - Support explicit multi-receiver Mermaid `sequenceDiagram` participant bindings (`#45`): parse `participant`/`actor <Alias> as <workspace/module>`, reject duplicate aliases at `parse`, resolve bound receivers against the workspace module graph at `dependencies` before export lookup, allow unbound external callers, and execute nested multi-receiver calls (`runner/sequence_bind.rs`, `runner/sequence_ast.rs`, `runner/sequence_exec.rs`).
- **CI Conformance Pin (`.github/workflows/ci.yml`, `CONFORMANCE.md`):** Pinned CI's VerifiedMark reference corpus to frozen VerifiedMark `v0.3.0` (`ba12cc5e6ac998ab6c8b5eb27753b5fff56a3025`) and added `check-shared-execution.py --probe-03`.

### Changed
- **Site & Wiki Updates (`README.md`, `CONFORMANCE.md`, `site/`, `docs/`):** Updated version metadata and documentation for Plimsoll `v0.7.0` targeting frozen `verifiedmark-core/0.3` and `verifiedmark-rust/0.3` (VerifiedMark `v0.3.0`).

## [0.6.0] - 2026-12-18

### Added
- **Optional Stage 10 (`coverage`) & Stage 11 (`mutation`) Completeness Gates (`completeness/{mod,coverage,mutate_ast,equivalence,mutation}.rs`, `pipeline/completeness_stage.rs`, `cargo plimsoll verify --coverage --mutation`):**
  - Added opt-in `--coverage` / `--min-coverage <pct>` flags on `cargo plimsoll verify` to instrument verified Rust functions with `#![no_std]`-safe `AtomicBool` branch probes across GFM example tables, `#### Case`, `#### Fuzz`, `#### Scenario`, `## Sequence`, and `#### Simulate`, emitting `summary.branch_coverage` (`{ count, total }`) and failing at `stage: "coverage"` when below threshold.
  - Added opt-in `--mutation` / `--min-mutation <pct>` flags on `cargo plimsoll verify` to generate deterministic AST mutants (relational, arithmetic, compound assignment, boolean, unary, and boolean-literal operators), kill mutants via Z3 proofs and concrete checks, filter provably equivalent mutants via Z3 equivalence checking only when both proof domain and all concrete checks agree (`SPEC.md` §12), emit `summary.mutation_completeness` (`{ count, total }`) plus `stage: "mutation"` diagnostics with distinguishing witnesses, and fail at `stage: "mutation"` when below threshold.

### Changed
- **Site & Wiki Updates (`site/`, `docs/`):** Updated `site/index.html`, `docs/Home.md`, `docs/Spec-Format.md`, and `docs/_Sidebar.md` for `v0.6.0` (`verifiedmark-rust/0.2` on VerifiedMark `v0.2.4`), adding direct links to `cargo-plimsoll` on crates.io, GitHub Releases, canonical `profiles/rust.md`, `CONFORMANCE.md`, hub-and-spoke VerifiedMark links on the project site, and new Core 0.2 / Rust 0.2 capabilities (`## Tests`, `## Sequence`, `## Topology`, `## Imports` receipts + `digests`, hardened FSMs, wrapping/checked ops, and optional `--coverage` / `--mutation` completeness gates).
- **CI Docs/Site Filtering (`.github/workflows/ci.yml`):** Added safe in-job path filtering so docs/site-only PRs skip redundant Rust/Z3 rebuilds while code, config, and `*.v.md` changes run the full suite.

### Fixed
- **Cargo Subcommand `--version` Support (`crates/cargo-plimsoll/src/main.rs`):** Propagated `--version` to the `plimsoll` subcommand so `cargo plimsoll --version` (`cargo-plimsoll plimsoll --version`) prints the package version cleanly.

## [0.5.0] - 2026-12-18

### Added
- **VerifiedMark Core 0.2 `## Tests` execution (`runner/tests_exec.rs`, `analyzer/exports.rs`):** Compile and execute zero-argument `-> bool` and `-> ()` / `unit` test functions under `## Tests`, reporting test failures at `stage: "scenario"`, rejecting invalid signatures, and enforcing exclusion from production exports (`pub mod` library exports and production `## Imports`).
- **Closed-world `## Topology` verification (`manifest/topology.rs`):** Validate Mermaid `flowchart LR|RL|TB|TD|BT` edges and capability labels against actual `## Imports` and Rust module dependencies at `stage: "dependencies"`, rejecting missing or undeclared edges, forbidden capabilities, and cycles.
- **Executable `## Sequence` / `#### Sequence` verification (`runner/sequence_{ast,qualify,exec}.rs`):** Parse and execute Mermaid `sequenceDiagram` blocks (participant bindings, unqualified enum variants, ambiguity detection across duplicate exports, return checks, `_`/`any` wildcards, and `Note ...: stdout "..."` assertions) at `stage: "scenario"`.
- **Report `digests` & cross-profile `## Imports` receipts (`manifest/{attestation,digests,blake3_mini}.rs`, `cargo plimsoll verify --attestations`):** Emit `sha256:<64 hex>` spec content digests in `verifiedmark-report/0.2` and verify incoming cross-profile receipts via `<spec>.verified.json` sidecars or `--attestations <file>` (checking `passed: true`, schema version, profile ID, `sha256:`/`blake3:` digests, optional `artifact_digests`, capability attenuation, and transitive cycle detection).
- **Rust Profile 0.2 FSM signature & directive completeness (`smt/{fsm,fsm_verify,fsm_match}.rs`):** Support `- Terminal check:`, `- Accepted:`, `- Rejected:`, inherent/trait methods, and all Rust Profile 0.2 transition signatures (`(State, State) -> bool`, `(State, Event) -> State`, `(&mut State, Event) -> bool`, `(&mut State, Event) -> Result<(), E>`), plus fail-closed rejection when standalone `## State Machine` omits `- Verify:`.
- **Rust Profile 0.2 arithmetic & shift completeness (`smt/{int_wrap,int_methods,ops,rust_ops}.rs`):** Support `.wrapping_{add,sub,mul,neg,shl,shr}` under both `- Overflow: checked` and `bv`, `.checked_{div,rem,neg,shl,shr}`, and plain `<<`/`>>` shift-bounds proof obligations (`0 <= rhs < bit_width`) under `- Overflow: checked`.
- **Crate dependency ceiling cross-checks & `CONFORMANCE.md` (`manifest/crate_audit.rs`, `CONFORMANCE.md`):** Cross-check per-crate `## Dependencies` capability ceilings against local path dependencies' `_crate.rs.v.md` manifests when present, document Core 0.2 / Rust Profile 0.2 conformance in `CONFORMANCE.md`, and verify all `examples` in `.github/workflows/release.yml`.

### Changed
- **VerifiedMark `v0.2.4` Corpus Pin (`.github/workflows/ci.yml`, `CONFORMANCE.md`):** Pinned CI conformance testing to VerifiedMark `v0.2.4` (`a025b2b8`) and enabled `check-shared-execution.py` default, `--wide`, `--probe-gates`, and `--probe-core` gates in CI.

### Fixed
- **Inconclusive solver/runner verdicts vs `## Expect Failure` (`pipeline/stages.rs`, `smt/{z3,fsm}.rs`, `spec/parser.rs`):** Tag inconclusive Z3 (`unknown`/`timeout`/resource limit) and runner timeout diagnostics with `code: "inconclusive"` so they never satisfy `## Expect Failure`, and evaluate `## Expect Failure` for `Stage: parse` even when parsing fails.
- **FSM safety obligation discharge & portable pointer width (`smt/fsm_verify.rs`, `smt/lower.rs`):** Discharge `ctx.obligations` (panic-freedom, checked overflow, div/shift bounds), include `ctx.extra_decls`, honor `Pointer width: portable` (verifying at both 32-bit and 64-bit widths) inside FSM verification, and lower unit `()` expressions in SMT (enabling `Result<(), E>` transitions).
- **Heap `alloc` confinement & 32-bit fuzz pointer bounds (`analyzer/capabilities.rs`, `runner/fuzz_ast.rs`):** Reject unpermitted `Vec`, `String`, `Box`, `vec!`, `format!`, and `alloc::*` allocations when `alloc` is not allowed, and enforce 32-bit `usize`/`isize` bounds in `#### Fuzz` when `Pointer width: portable | 32`.

## [0.4.0] - 2026-12-18

### Fixed

- Execute `#### Case` blocks and spec-local `@file` cells through the
  Cargo-aware example runner. Preserve binary fixtures, require valid UTF-8
  for text values, and report a failed invocation with its inputs and seed.
- Report incomplete and duplicate Case bindings during parsing. Keep
  mandatory panic and overflow proofs ahead of concrete Case execution.

### Changed

- The Rust API's `SpecCase` carries the set of fenced bindings alongside
  its binding values. The serialized VerifiedMark AST keeps the frozen 0.2
  format.

## [0.3.0] - 2026-12-18

### Added
- **Verified example apps:** Beacon packs and edits telemetry words with bit-vector contracts. Trendline proves the first out-of-band reading and earliest peak on 32- and 64-bit targets. Greenhouse replays a watering timeline with a pure cooldown policy and stateful clock and database scenarios. CI verifies all example specs.
- **Bounded Loop Invariants, Fixed Arrays/Slices (`RustType::Seq`), & `forall` Quantifiers (`smt/{seq,quantifiers,loops,loop_scan}.rs`, `analyzer/collect.rs`):**
  - Added `RustType::Seq` supporting scalar fixed-size arrays (`[T; N]` with literal or module-`const` length), slices (`&[T]`), and `Vec<T>` (`bool` and integer elements), plus `Type::Array` formatting in `type_to_compact_string`, array literals, bounds-checked indexing (`arr[i]` / `arr[..]`), and `.len()` / `.is_empty()` / `.as_slice()`. Byte slices (`&[u8]` / `Vec<u8>` / `bytes`) remain `RustType::Bytes` (`(Seq (_ BitVec 8))`) for backwards compatibility.
  - Added `forall(i, lo, hi, body)` quantifier lowering (quantifier-free conjunction expansion for static spans `<= 16`, fresh-variable SMT `forall` for symbolic/larger bounds with captured inner soundness obligations closed under `forall`) and `load(seq, i)` contract primitive (plus `load(bytes, i)` and `load_u8` on `[u8; N]`).
  - Added `proc-macro2` `span-locations` and `extract_loop_invariants` to extract zero-dependency `// @invariant: <expr>` comments immediately preceding or inside the opening `{` of `for` loops.
  - Added two-mode `for i in lo..hi` / `for i in lo..=hi` and slice/array iterator (`for x in s`, `for &x in s`, `for x in s.iter()`, `for (i, x) in s.iter().enumerate()`) SMT lowering: exact quantifier-free unrolling (Mode A, `<= 32` iterations including `0..arr.len()` and `for &x in arr` on fixed arrays) and inductive Hoare-logic loop invariants (Mode B, handling `eff_hi` empty ranges, modified-variable havocing, early `return` paths, anti-circularity assumption watermarks, and a ghost `index` invariant binder for `for x in s` when no outer `index` variable is in scope). Unannotated symbolic/large loops, `iter_mut()`, `while`, `loop`, `break`, `continue`, `&mut`, loop-variable mutation, and BV-mode quantifiers/inductive loops/slice iterators fail closed.
  - Dogfooded in `examples/harbor/crates/harbor-core` (`wire::all_bytes_ascii_printable` inductive `&[u8]` loop and `money::sum_four_items` unrolled `&[u64; 4]` loop) and added `crates/plimsoll-core/tests/loops_and_forall.rs`.

### Fixed

- Execute inline example tables in the Cargo-aware runner after proof. The
  count reflects passing rows, and a mismatched row reports its inputs and
  seed at the scenario gate. Scope local dependency eligibility to specs whose
  executable checks also pass.

- Run the pinned VerifiedMark Core, Rust profile, and report fixture checks in
  CI. The conformance test fails when a configured corpus is missing or empty.
  The VerifiedMark v0.2.2 fixture revision also checks a shared proof, examples,
  and an off-by-one refutation through the Cargo subcommand.
- **Crate-aware executable specs:** Plimsoll runs scenarios, fuzzing, and simulations through the Rust crate's module tree, so functions can use sibling modules and crate-root items. Greenhouse now keeps its verified timing policy next to the watering service.

## [0.2.0] - 2026-12-17

### Changed
- Version bump to `0.2.0` for crates.io publication (`0.1.0` was already reserved on crates.io).

## [0.1.0] - 2026-12-17

### Changed
- **Strict VerifiedMark `v0.2` Conformance (`verifiedmark-core/0.2`, `verifiedmark-rust/0.2`, `verifiedmark-report/0.2`, `verifiedmark-ast/0.2`, `verifiedmark-oracle/0.2`):**
  - Bumped profile and schema identifiers to `0.2` across `plimsoll-core`, `cargo-plimsoll`, `plimsoll`, `plimsoll-macros`, docs, examples, and `site/index.html`.
  - Removed all `v0.1` aliases and tightened parse-time rejection: `## Permissions` accepts only `Only:`, `Allow:`, `Deny:` with canonical Core §4.2 + Rust §4.1 capabilities; `## Dependencies` accepts only `Only:` (`none` or crate list, dropping `pure`), `Allow:`, `Deny:`, `Transitive:` (`forbid | allow`, dropping `deny` and rejecting duplicates); `## Behavior` drops `- Then` and `, then` aliases and rejects malformed/unrecognized contract bullets; contract and runner expressions reject `!`, `&&`, `||`, `=>`; `## Limits` drops `smt mode`, `arithmetic`, `panics`, `pointer_width`, and `OverflowMode::{Bv32, Bv64}` (`int`/`wrapping`/`bv32`/`bv64` values); dropped `## States` heading (use `## State Machine`) and `float`/`text` type aliases.
  - Aligned `VerifyReport`, `VerifySummary`, `Diagnostic`, and `Witness` to `verify-report.v0.2.schema.json` (`proofs_proved`, `proofs_cached`, `examples_checked`, `fuzz_runs`, `simulations_run`, optional `branch_coverage`/`mutation_completeness`, `tool`, `message`, `reports`, `digests` (`sha256:`/`blake3:` 64-hex validation), `extensions`, diagnostic `code`/`file`/`column`/`end_line`/`end_column`, structured `witness`, `stage: "tool"` for missing Z3, and `scenarios_passed` under `extensions`).
  - Aligned `SpecDocument` AST JSON to `ast.v0.2.schema.json` (required `implements`/`imports` arrays, `SpecLimits` serialized strictly as `{ overflow, directives }`, `SpecParameter.ty` renamed to `type`, and `spec` omitted when `None`).
  - Updated `mcp.rs` to `oracle-mcp/0.2`: added `verifiedmark_prove_fn`, enforced `additionalProperties: false` and `oneOf` on `verifiedmark_parse`, returned `{ profile, topic, markdown }` JSON from `verifiedmark_guide`, and returned normal `isError: false` tool results on verification/tool failures.
  - Excluded `[build-dependencies]` and `[target.*.build-dependencies]` from `## Dependencies` runtime auditing and made `Cargo.toml` `package =` rename tracking independent of key order.
  - Updated self-verified `limits.rs.v.md` / `limits.rs` (`can_tighten_overflow_mode` restricted to `0..=2`).
  - Added `## Implements` many-to-many interface refinement, `## Bindings` parse-time duplicate LHS rejection and `req_trait` inherent-fallback fix, and `## Imports` workspace-confined resolution (cycle detection, capability attenuation, fail-closed on missing/unverified/cross-profile imports).
  - Added `result` scope rejection in `- Given` / `- When` conditions (and prevented `result` binding during modular `When` condition lowering), fixed discarded safety obligations and missing `imported_invariants` on returned structs in modular calls, and implemented dual-width (`32`-bit and `64`-bit) Z3 verification for `- Pointer width: portable`.
  - Added the remaining portable string predicates (`is_ascii_printable`, `is_ascii_alphanumeric`, strictly ASCII `has_control_chars`) in SMT lowering and the Stage 8/9 runner (plus `is_empty` and `is_ascii` in the runner).
  - Added unified `SPEC.md` §2 #5 string escapes (`\'`, `\|`, `\xNN`, `\uXXXX`) in the SMT lexer and `spec_tests!` macro cell translation (including single-quoted `'...'` literals).
  - Added `Cargo.lock` fail-closed enforcement under `- Transitive: forbid` and `## Expect Failure` validation against the 11 canonical pipeline stages.
- **Spec & Capability Terminology Alignment:** Renamed `examples/harbor/crates/harbor-shell` → `harbor-service` and aligned docs, landing page (`site/index.html`), and SMT diagnostics around VerifiedMark's uniform **spec / service / capability** terminology (matching Floorplan's `[FloorplanSpec]` / `[FloorplanCapability]` naming).

### Fixed
- **Scoped Local-Type Shadowing & Accurate Capability Attribution (`analyzer/capabilities.rs`):**
  - Unconditional module- and block-local `struct`/`enum`/`trait` declarations (e.g., `pub enum Command`, `pub struct Instant`) are no longer falsely flagged as ambient `std` APIs on bare or `self::`-qualified paths, while preserving strict confinement across `use` trees, qualified/leading-colon paths, `#[cfg(...)]`-gated items, nested modules, and inner-block shadowing (`use ...::*`, `use ... as ...`, `type` aliases).
  - Fixed associated host-API capability attribution (`Instant::now()`, `SystemTime::now()`, `Command::new()`) to match the ambient type segment (`clock` / `process`) rather than the trailing method segment (which previously misreported `'net'`).

### Added
- **`## Interface` & `## Bindings` Rust Trait Behavioral Subtyping (`manifest/bindings*.rs`, `analyzer/collect.rs`):**
  - Collected `impl Trait for Type` blocks in `ParsedModule::trait_impls` (supporting concrete trait method specs in `## Behavior` and idiomatic `_param` unused parameter names in `check_signature_parity`).
  - Added full VerifiedMark Core §10 / `verifiedmark-rust/0.1` §6 `## Bindings` verification (`iface = impl` and `iface = module::ConcreteType`): resolves interface/implementation targets (relative, `crate::`, cross-crate local path deps, or H1 title), enforces monotonic `## Permissions` and `## Limits` subtyping, checks exact export/signature parity, and proves every `## Interface` contract (`Given` / `When` / `Returns`) against the concrete Rust body via Z3 behavioral subtyping overlay (catching both postcondition violations and Liskov precondition strengthening).
  - Enforced fail-closed unbound-interface checks at `stage = "dependencies"` when a module references a `## Interface` spec not bound by any ancestor manifest, and enabled modular consumer verification against bound `## Interface` contracts.
  - Dogfooded in `examples/harbor/crates/harbor-core/`: spec-only `discount_policy.rs.v.md` (`## Interface`), concrete `DiscountPolicy` trait implementations in `policies.rs.v.md` ↔ `policies.rs`, and `## Bindings` (`discount_policy = policies::PercentDiscount`) in `_crate.rs.v.md`.
- **Intra-Module & Cross-Module Verified Core Calls, Cross-Module `From` & Stage 8/9 Path-Dep Harness Linking (`smt/{registry,imports,modular,from_conv}.rs`, `runner/deps.rs`):**
  - Added modular assume-guarantee contract substitution for intra-module and cross-module/cross-crate calls to verified pure functions (`VerifiedRegistry` + `ImportedScope`), discharging callee `- Given` preconditions and argument struct `## Invariants` under an anti-circularity assumption watermark before assuming callee postconditions (`- When`, `- Returns`, returned `Struct`/`Option<Struct>`/`Result<Struct, _>` invariants) and pure congruence axioms.
  - Enforced fail-closed soundness for modular calls: rejects self-recursion, intra-module mutual recursion, cross-module cycles, non-pure or exec-only callees, `&mut` callee params, and incompatible `Overflow`/`Pointer width`/`Panic` limits; also extended exit `## Invariants` checks to `Option<Struct>` and `Result<Struct, _>` return values (including imported structs).
  - Added cross-module `impl From<Src> for Dst` resolution for `?`, `From::from`, and `.into()` (evaluated in the defining module's verified pure scope, rejecting ambiguous duplicates fail-closed).
  - Added automatic local Cargo `path = "..."` dependency compilation and content-hashed `.rlib` caching (`runner/deps.rs`) for Stage 8 (`#### Scenario:`, `#### Fuzz`) and Stage 9 (`#### Simulate`) harnesses, extending `manifest/toml_mini.rs` to parse inline, dotted, subtable, and workspace-inherited `path` dependencies.
  - Dogfooded across `examples/harbor/`: `harbor-core/src/money.rs` (`build_invoice` calling `compute_discount` via `?`), `harbor-server/src/router.rs` (`is_valid_checkout_target` calling `harbor_core::wire::{is_safe_order_id, is_supported_currency}` across crate boundaries), and `harbor-shell/src/checkout.rs` depending directly on `harbor-core` inside Stage 8 `#### Scenario:` verification.
- **Full-Stack 3-Crate Reference Example (`examples/harbor` — Harbor Checkout):**
  - `harbor-core` (`#![no_std]`, zero runtime deps): `_crate.rs.v.md` (`- Only: pure`, `## Dependencies: - Only: none`), payload `enum`s + `?`/`From` + `## Invariants` + `&mut self` functional struct updates (`money.rs.v.md`), 6-state Mermaid `stateDiagram-v2` FSM (`lifecycle.rs.v.md`), and Z3-proved `&[u8]`/`&str` validators + `#### Fuzz` (`wire.rs.v.md`).
  - `harbor-shell` (zero runtime deps): `_crate.rs.v.md` capability ceiling (`alloc, db, fs, http, clock, rng, io`), zero-dep local capability traits (`CheckoutHost`, `RetryHost`) auto-bridged to `SimHost`, 4 multi-step `#### Scenario:` workflows (`checkout.rs.v.md`), and Stage 9 40-seed `#### Simulate` with Replay Determinism Gate (`retry.rs.v.md`).
  - `harbor-server` (thin HTTP/1.1 adapter): `_crate.rs.v.md` with per-crate `## Dependencies` capability audit (`harbor-core: pure`, `harbor-shell: ...`), monotonically narrowed pure Z3-proved HTTP route classifier (`router.rs.v.md`), `InMemoryHarborHost`, and loopback TCP HTTP/1.1 integration tests.
  - Added SMT-LIB2 lowering support discovered while dogfooding Harbor under pedantic Clippy: `u8::is_ascii_{uppercase,lowercase,digit,alphabetic,alphanumeric}()` (`smt/int_methods.rs`), lossless primitive integer `From::from` widening (`u64::from(pct)`, etc. in `smt/structs.rs`), `*self = ...` deref assignment targets (`smt/structs.rs`), and `matches!(expr, pat [if guard])` (`smt/pattern.rs`).
- **Monotonic `_crate.rs.v.md` / `_mod.rs.v.md` Manifests, Crate Hardening & `## Dependencies` Audit (`manifest/`):**
  - Added outermost-first ancestor manifest discovery and monotonic `## Permissions` / `## Limits` inheritance across `_crate.rs.v.md` → `_mod.rs.v.md` → leaf `*.rs.v.md`, rejecting capability widening (including Core aliases and `unsafe` escalation) and limit weakening (`Panic`, `Overflow`, `Pointer width`) using Z3-proved monotonicity predicates (`can_tighten_pointer_width`, `can_tighten_overflow_mode`, `can_tighten_panic_mode` in `limits.rs.v.md`).
  - Enforced crate-level `#![no_std]` (for `pure`/`alloc` crates) and `#![forbid(unsafe_code)]` (or `[lints.rust] unsafe_code = "forbid"` / `[lints] workspace = true`) on `_crate.rs.v.md` crate roots.
  - Added zero-dependency `Cargo.toml` and `Cargo.lock` dependency auditing for `## Dependencies` (`- Only: none | <crates>`, `- Allow:`, `- Deny:`/`- Forbid:`, `- Transitive: forbid|allow`, per-crate capability ceilings, `[target.*.dependencies]` subtables, dotted/inline `package =` renames, and hyphen/underscore crate-name normalization, excluding `[dev-dependencies]`).
  - Dogfooded `examples/mini-redis/crates/mini-redis-core/_crate.rs.v.md` verifying `mini-redis-core` as a zero-dependency `#![no_std]` pure crate.
- **Stage 9 `#### Simulate` Multi-Seed Execution & Replay-Determinism Driver (`runner/simulate_*`):**
  - Automatically executes `#### Simulate (N seeds [, seed_start: M])` sweeps with `- Given` pre-state (`clock`, `db`, `fs`, `http`) against isolated deterministic `SimHost` instances (including zero-dependency local host trait auto-bridging) inside `cargo plimsoll verify`.
  - Enforces the VerifiedMark Core §8.5 **Replay Determinism Gate** by executing `seed_start` twice and asserting identical return-value traces and full `SimHost` post-state (`PartialEq` on `SimHost`), failing at `stage = "simulate"` with exact `witness["seed"]` on divergence or property failure.
  - Added `simulate_seeds_passed` to `VerifySummary` and CLI output, plus unit tests covering Core `not` comparison precedence (`not a == b`).
- **Stage 8 `#### Scenario:` & `#### Fuzz` Execution Driver (`runner/`):**
  - Automatically compiles and executes multi-step stateful `#### Scenario:` blocks against deterministic `plimsoll::sim::SimHost` (supporting all VerifiedMark Core §8.3 clauses: `db`, `fs`, `http` stubs & timeouts, `clock = "<rfc3339-utc>"`, `seed`, `advance_clock(<duration>)`, per-`When` `stdout`/`returns` assertions, and isolated host state per scenario) inside `cargo plimsoll verify`.
  - Auto-bridges zero-dependency local capability traits (`&mut impl Trait`, `&mut dyn Trait`, `<H: Trait>`) onto `SimHost` so production modules need zero runtime dependency on `plimsoll`; extended `analyzer/collect.rs` (`type_to_compact_string`) to support `impl Trait` and `dyn Trait` signatures.
  - Added bounded deterministic `#### Fuzz` execution (`1..=10_000` runs) with `int(lo..=hi)`, `bytes(lo..=hi)`, `ascii(lo..=hi)`, `buf(len_lo..=len_hi, val_lo..=val_hi)`, and `bool` generators, guaranteed range-endpoint coverage, Core expression sugar (`and`/`or`/`not` precedence, `len`/`starts_with`/`ends_with`/`contains`), panic capture, and concrete failing `seed` + input witness diagnostics.
  - Added Z3-proved fuzz-bound validators (`is_valid_fuzz_runs`, `is_valid_fuzz_len_range`, `is_valid_fuzz_int_range`) to self-verified `crates/plimsoll-core/src/limits.rs.v.md` ↔ `limits.rs`, added `SimHost::set_clock_rfc3339` and `SimHost::set_seed` in `crates/plimsoll/src/sim.rs`, and dogfooded `#### Fuzz` sweeps in `limits.rs.v.md` and `examples/mini-redis/crates/mini-redis-core/src/frame.rs.v.md`.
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
