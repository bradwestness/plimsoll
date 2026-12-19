# VerifiedMark Conformance (`plimsoll`)

This document records **Plimsoll** (`v0.7.0`)'s conformance against the frozen [VerifiedMark](https://github.com/bradwestness/verifiedmark) `v0.3.0` (`ba12cc5e`, commit `ba12cc5e6ac998ab6c8b5eb27753b5fff56a3025`) specification suite and conformance corpus.

## Supported Specification Surfaces

| Surface | Target Version | Status |
| :--- | :--- | :--- |
| VerifiedMark Core (`SPEC.md`) | `verifiedmark-core/0.3` | Conformant (frozen) |
| Rust Profile (`profiles/rust.md`) | `verifiedmark-rust/0.3` | Conformant (frozen) |
| AST Schema (`schemas/ast.v0.3.schema.json`) | `verifiedmark-ast/0.3` | Conformant (frozen) |
| Verification Report (`schemas/verify-report.v0.3.schema.json`) | `verifiedmark-report/0.3` | Conformant (frozen) |
| MCP Oracle Contract (`schemas/oracle-mcp.v0.3.schema.json`) | `verifiedmark-oracle-mcp/0.3` | Conformant (frozen) |

## Core `0.3` Coverage Matrix

| Area | Spec Section | Status & Notes |
| :--- | :--- | :--- |
| Grammar, Frontmatter, Constants, Invariants | Core §2, §5 | Supported; monotonic inheritance via `_crate.rs.v.md` / `_mod.rs.v.md` manifests. |
| Capabilities & Monotonic Narrowing | Core §4 | Closed allowlist (`- Only:`), `- Allow:`, `- Deny:`; `alloc` confinement enforced across leaf specs and crate manifests. |
| Behavioral Contracts, Modular Calls, Anti-Circularity | Core §6 | SMT-backed (`Z3`) proofs with anti-circularity watermarks, string UTF-8 length soundness, bounded loops (`for` unrolling + `// @invariant:`), and `forall`. |
| Verification Limits (`Overflow`, `Panic`, `Pointer width`) | Core §7, Rust §3 | `checked` (default), `unbounded`, `bv`; `Panic: forbid\|allow`; `Pointer width: 64\|32\|portable` (proves and fuzzes both 32-bit and 64-bit bounds under `portable`). |
| Examples, `#### Case`, `@file`, `#### Fuzz`, `#### Scenario`, `#### Simulate` | Core §8 | Compiled and executed through Cargo-aware runner with deterministic seeded `SimHost` / zero-dep local host trait bridging, 1-run fuzz endpoint validation, scoped HTTP call counts (`was called <N> times [in last call]`), modeled failure assertions (`fails with`), and immutable `#### Simulate` `let` bindings. |
| `## State Machine` / `#### State Machine` | Core §9.1, Rust §5 | Exhaustive SMT transition equivalence, reachability/dead-end checks, `- Verify:`, `- Terminal check:`, `- Accepted:`/`- Rejected:`, inherent/trait methods, and full Rust transition signature set (`(State, State) -> bool`, `(State, Event) -> bool \| Option<State> \| Result<State, E> \| State \| PayloadEnum`, `(&mut State, Event) -> bool \| Result<(), E>`). Discharges panic, overflow, and portable pointer-width obligations inside transition bodies. |
| `## Sequence` / `#### Sequence` | Core §9.2 | Parses `participant`/`actor <Alias> as <workspace/module>`, rejects duplicate aliases at `parse`, resolves multi-receiver workspace targets at `dependencies` before export lookup, allows unbound external callers, executes nested/flat calls, checks typed returns / `_` / `any` wildcards, and asserts `Note ...: stdout "..."` at `stage: "scenario"`. |
| `## Topology` | Core §9.3 | Validates Mermaid `flowchart LR\|RL\|TB\|TD\|BT` edges, capability labels, cycle freedom, and closed-world parity against `## Imports` and Rust module dependencies at `stage: "dependencies"`. |
| `## Interface`, `## Implements`, `## Bindings`, `## Imports` | Core §10, Rust §6 | Behavioral subtyping via SMT overlay, type-qualified bindings, local and cross-profile `## Imports` receipts (`<spec>.verified.json` sidecar and `--attestations <file>` validating `verifiedmark-report/0.3` `evidence[]`: `passed`, `eligible`, `spec_digest`, `core`, `profile`, `checked_inputs`, optional `artifact`, `effective_policy.overflow`, and monotonic permissions subset, plus cycle detection). |
| `## Tests` | Core §11.1 | Compiles and executes zero-arg `-> bool` and `-> ()` / `unit` test functions at `stage: "scenario"`; enforces exclusion from production library exports and production `## Imports`. |
| `## Expect Failure` | Core §11.2 | Evaluates matching stage/substring including `Stage: parse`; inconclusive solver (`unknown`/`timeout`) and runner timeout outcomes (`code: "inconclusive"`) never satisfy `## Expect Failure`. |
| Verification Report, `digests` & `evidence[]` | `ORACLE.md` §1.3 | Emits `verifiedmark-report/0.3` JSON with `sha256:<64 hex>` spec digests, structured per-subject federation `evidence[]`, and deterministic witnesses. |

## Rust Profile `0.3` Coverage

- **Arithmetic & Shifts (`profiles/rust.md` §2.1):** Checked plain `+`, `-`, `*`, unary `-`, `/`, `%`, and shift-bounds (`0 <= rhs < bit_width` for plain `<<`/`>>` under both `checked` and `bv`); explicit `.checked_{add,sub,mul,div,rem,neg,shl,shr}`, `.saturating_{add,sub,mul}`, `.wrapping_{add,sub,mul,neg,shl,shr}` (under both `checked` and `bv`), and `.abs_diff`.
- **Borrow & Frame Conditions:** `&mut` parameters and `&mut self` with `old(...)` pre-state bindings and entry/exit `## Invariants` enforcement.
- **Confinement (`profiles/rust.md` §4):** Static rejection of `unsafe`, ambient `std` I/O/OS/global mutable state, `RandomState` `HashMap`/`HashSet`, and heap allocation (`Vec`, `String`, `Box`, `vec!`, `format!`, `alloc::*`) when `alloc` is not permitted.
- **Crate Dependency Ceilings (`profiles/rust.md` §4.3):** Audits `Cargo.toml` and `Cargo.lock` against `_crate.rs.v.md` `## Dependencies` ceilings and cross-checks per-crate capability ceilings against local path dependencies' `_crate.rs.v.md` manifests when present.

## Optional Stages (Opt-In)

- **`coverage` (`summary.branch_coverage`):** Opt-in via `cargo plimsoll verify --coverage` (and optional `--min-coverage <pct>`, failing at `stage: "coverage"` if below threshold). Instruments verified Rust functions (`if`/`else if`/`else`, `match` arms, loop bodies, and straight-line function entry) deterministically with `#![no_std]`-safe `AtomicBool` probes and measures branch hits across inline example tables, `#### Case`, `#### Fuzz`, `#### Scenario`, `## Sequence`, and `#### Simulate`.
- **`mutation` (`summary.mutation_completeness`):** Opt-in via `cargo plimsoll verify --mutation` (and optional `--min-mutation <pct>`, failing at `stage: "mutation"` if below threshold). Generates deterministic AST-level mutants (relational, arithmetic, boolean, unary, and boolean-literal operators), kills mutants via Z3 proofs and concrete checks, filters provably equivalent mutants only when both proof domain and all concrete checks agree (`SPEC.md` §12), and reports surviving non-equivalent mutants with distinguishing `kind: "mutation"` witnesses when available.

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
```
