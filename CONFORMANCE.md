# VerifiedMark Conformance (`plimsoll`)

This document records **Plimsoll** (`v0.9.0`)'s conformance against the frozen [VerifiedMark](https://github.com/bradwestness/verifiedmark) `v0.5.0` (`ae513244`, commit `ae5132446998ae684436a29dc481da227708d18f`) specification suite and conformance corpus.

## Supported Specification Surfaces

| Surface | Target Version | Status |
| :--- | :--- | :--- |
| VerifiedMark Core (`SPEC.md`) | `verifiedmark-core/0.5` | Conformant |
| Rust Profile (`profiles/rust.md`) | `verifiedmark-rust/0.5` | Conformant |
| AST Schema (`schemas/ast.v0.5.schema.json`) | `verifiedmark-ast/0.5` | Conformant |
| Verification Report (`schemas/verify-report.v0.5.schema.json`) | `verifiedmark-report/0.5` | Conformant |
| MCP Oracle Contract (`schemas/oracle-mcp.v0.5.schema.json`) | `verifiedmark-oracle-mcp/0.5` | Conformant |

## Core `0.5` Coverage Matrix

| Area | Spec Section | Status & Notes |
| :--- | :--- | :--- |
| Grammar, Frontmatter, Constants, Invariants | Core §2, §5 | Supported; monotonic inheritance via `_crate.rs.v.md` / `_mod.rs.v.md` manifests. |
| Capabilities & Monotonic Narrowing | Core §4 | Closed allowlist (`- Only:`), `- Allow:`, `- Deny:`; `proc` and `alloc` confinement enforced across leaf specs and crate manifests. |
| Behavioral Contracts, `- Unchecked:`, Quantifiers & Anti-Circularity | Core §6 | SMT-backed (`Z3`) proofs with anti-circularity watermarks, string UTF-8 length soundness, bounded loops (`for` unrolling + `// @invariant:`), `forall`, `exists`, `count`, and `permutation`, no-silent-prose enforcement (`- Unchecked: \`<reason>\``), and balanced example-only `bool` coverage. |
| Verification Limits (`Overflow`, `Panic`, `Pointer width`) | Core §7, Rust §3 | `checked` (default), `unbounded`, `bv`; `Panic: forbid\|allow`; `Pointer width: 64\|32\|portable` (proves and fuzzes both 32-bit and 64-bit bounds under `portable`). |
| Examples, `#### Case`, `@file`, `#### Fuzz`, `#### Scenario`, `#### Simulate` | Core §8 | Compiled and executed through Cargo-aware runner with deterministic seeded `SimHost` / zero-dep local host trait bridging, Full-Count Invariant checks, `stdin`/`stderr` stdio bindings, 1-run fuzz endpoint validation, scoped HTTP/proc call counts, modeled failure assertions (`fails with`), and immutable `#### Simulate` `let` bindings. |
| `## State Machine` / `#### State Machine` | Core §9.1, Rust §5 | Exhaustive SMT transition equivalence, reachability/dead-end checks, `- Verify:`, `- Terminal check:`, `- Accepted:`/`- Rejected:`, inherent/trait methods, and full Rust transition signature set. Discharges panic, overflow, and portable pointer-width obligations inside transition bodies. |
| `## Sequence` / `#### Sequence` | Core §9.2 | Parses `participant`/`actor <Alias> as <workspace/module>`, rejects duplicate aliases at `parse`, resolves multi-receiver workspace targets at `dependencies`, executes nested/flat calls, checks typed returns / `_` / `any`, and asserts `Note ...: stdout "..."`. |
| `## Topology` | Core §9.3 | Validates Mermaid `flowchart LR\|RL\|TB\|TD\|BT` edges, capability labels, cycle freedom, and closed-world parity against `## Imports` and Rust module dependencies at `stage: "dependencies"`. |
| `## Interface`, `## Implements`, `## Bindings`, `## Imports` | Core §10, Rust §6 | Behavioral subtyping via SMT overlay, type-qualified bindings, local and cross-profile `## Imports` receipts (`<spec>.verified.json` sidecar and `--attestations <file>` validating `verifiedmark-report/0.3`–`0.5` `evidence[]`: `passed`, `eligible`, `spec_digest`, `core`, `profile`, `checked_inputs`, optional `artifact`, `effective_policy.overflow`, and monotonic permissions subset, plus cycle detection). |
| `## Tests` & `## Expect Failure` | Core §11 | Compiles and executes zero-arg `-> bool` and `-> ()`/`unit` tests; validates all 12 canonical `## Expect Failure` stages (including `parse` and `vacuity`); inconclusive verdicts never satisfy `## Expect Failure`. |
| Stage 10 `vacuity` & Full-Count Invariant | Core §6.5, §12 | Tests every non-`- Unchecked` `## Behavior` export (`bool`, integers, `string`, `bytes`) against trivial constant stubs (`true`/`false`, `0`, `""`), failing at `stage: "vacuity"` with `witness: { kind: "vacuity", actual }` when a stub survives and reporting `summary.stub_checks` + `summary.unchecked_exports`. |
| Verification Report, `digests` & `evidence[]` | `ORACLE.md` §1.3 | Emits `verifiedmark-report/0.5` JSON with `sha256:<64 hex>` spec digests, structured per-subject federation `evidence[]`, `stub_checks`, `unchecked_exports`, and deterministic witnesses. |

## Rust Profile `0.5` Coverage

- **Arithmetic & Shifts (`profiles/rust.md` §2.1):** Checked plain `+`, `-`, `*`, unary `-`, `/`, `%`, and shift-bounds (`0 <= rhs < bit_width` for plain `<<`/`>>` under both `checked` and `bv`); explicit `.checked_{add,sub,mul,div,rem,neg,shl,shr}`, `.saturating_{add,sub,mul}`, `.wrapping_{add,sub,mul,neg,shl,shr}` (under both `checked` and `bv`), and `.abs_diff`.
- **Borrow & Frame Conditions:** `&mut` parameters and `&mut self` with `old(...)` pre-state bindings and entry/exit `## Invariants` enforcement.
- **Confinement (`profiles/rust.md` §4):** Static rejection of `unsafe`, ambient `std` I/O/OS/global mutable state, `RandomState` `HashMap`/`HashSet`, and heap allocation (`Vec`, `String`, `Box`, `vec!`, `format!`, `alloc::*`) when `alloc` is not permitted.
- **Crate Dependency Ceilings (`profiles/rust.md` §4.3):** Audits `Cargo.toml` and `Cargo.lock` against `_crate.rs.v.md` `## Dependencies` ceilings and cross-checks per-crate capability ceilings against local path dependencies' `_crate.rs.v.md` manifests when present.

## Optional Stages (Opt-In)

- **Stage 11 `coverage` (`summary.branch_coverage`):** Opt-in via `cargo plimsoll verify --coverage` (and optional `--min-coverage <pct>`, failing at `stage: "coverage"` if below threshold). Instruments verified Rust functions (`if`/`else if`/`else`, `match` arms, loop bodies, and straight-line function entry) deterministically with `#![no_std]`-safe `AtomicBool` probes and measures branch hits across inline example tables, `#### Case`, `#### Fuzz`, `#### Scenario`, `## Sequence`, and `#### Simulate`.
- **Stage 12 `mutation` (`summary.mutation_completeness`):** Opt-in via `cargo plimsoll verify --mutation` (and optional `--min-mutation <pct>`, failing at `stage: "mutation"` if below threshold). Generates deterministic AST-level mutants, kills mutants via Z3 proofs and concrete checks, filters provably equivalent mutants only when both proof domain and all concrete checks agree (`SPEC.md` §12), and reports surviving non-equivalent mutants with distinguishing `kind: "mutation"` witnesses when available.

## Running Conformance Checks

```bash
# Full workspace & conformance corpus tests
VERIFIEDMARK_CONFORMANCE_DIR=/path/to/verifiedmark/conformance \
  cargo test --workspace --all-features

# Self-verify plimsoll-core and all workspace example crates
cargo run -p cargo-plimsoll -- plimsoll verify crates/plimsoll-core examples

# Cross-toolchain shared execution checks (from the verifiedmark repository)
python3 /path/to/verifiedmark/scripts/check-shared-execution.py rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
python3 /path/to/verifiedmark/scripts/check-shared-execution.py --wide rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
python3 /path/to/verifiedmark/scripts/check-shared-execution.py --probe-gates rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
python3 /path/to/verifiedmark/scripts/check-shared-execution.py --probe-core rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
python3 /path/to/verifiedmark/scripts/check-shared-execution.py --probe-03 rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
python3 /path/to/verifiedmark/scripts/check-shared-execution.py --probe-04 rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
python3 /path/to/verifiedmark/scripts/check-shared-execution.py --probe-05 rust \
  ./target/debug/cargo-plimsoll plimsoll verify --json
```
