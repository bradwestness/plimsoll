# Harbor Checkout — Full-Stack Plimsoll Example

**Harbor Checkout** is a three-crate reference application showing how **every layer** of a Rust application—pure domain specs, capability-confined service workflows, and the HTTP server adapter—can be verified mechanically with **Plimsoll** (`verifiedmark-rust/0.2`) with **zero runtime dependency on `plimsoll`**.

## Architecture

| Crate | Verification Coverage |
| :--- | :--- |
| **`harbor-core`** (`#![no_std]`, zero runtime deps) | `_crate.rs.v.md` (`- Only: pure`, `## Dependencies: - Only: none`, `## Bindings: discount_policy = policies::PercentDiscount`, `#![no_std]`, `#![forbid(unsafe_code)]`), spec-only `## Interface` (`discount_policy.rs.v.md`) proved against concrete Rust `DiscountPolicy` trait impls (`policies.rs.v.md`), payload `enum` `match` + intra-module modular contract call (`compute_discount` via `?`/`From`) + `## Invariants` + `&mut self` functional struct updates + unrolled `&[u64; 4]` loop (`money.rs.v.md`), closed-world 6-state Mermaid `stateDiagram-v2` FSM (`lifecycle.rs.v.md`), `&[u8]` byte-slice & `&str` Z3 proofs + inductive `// @invariant:` / `forall` loop (`all_bytes_ascii_printable`) + `#### Fuzz` (`wire.rs.v.md`), and `plimsoll::spec_tests!`. |
| **`harbor-service`** (depends only on `harbor-core`) | `_crate.rs.v.md` capability ceiling (`alloc, db, fs, http, clock, rng, io`) and `## Dependencies` audit (`Only: harbor-core` with `harbor-core: pure`), zero-dep capability traits (`CheckoutHost`, `RetryHost`) auto-bridged to `SimHost`, 5 multi-step stateful `#### Scenario:` workflows linking `harbor-core` (`checkout.rs.v.md`), Z3 + `#### Fuzz` backoff bounds, and Stage 9 40-seed `#### Simulate` with Replay Determinism Gate (`retry.rs.v.md`). |
| **`harbor-server`** (thin HTTP/1.1 adapter) | `_crate.rs.v.md` capability & per-crate `## Dependencies` audit (`harbor-core: pure`, `harbor-service: alloc, db, fs, http, clock, rng, io`), monotonically narrowed pure Z3-proved HTTP route classifier + cross-crate verified pure calls into `harbor_core::wire` (`router.rs.v.md`), concrete `InMemoryHarborHost`, and loopback TCP HTTP/1.1 integration tests (`main.rs`). |

## Run & Verify

```bash
cargo plimsoll verify examples/harbor
cargo test -p harbor-core -p harbor-service -p harbor-server
```
