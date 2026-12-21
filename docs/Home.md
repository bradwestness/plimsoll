# Plimsoll Documentation

Welcome to the **Plimsoll** (`v0.8.0`) Wiki—the Rust toolchain implementing frozen [VerifiedMark Core `0.4`](https://github.com/bradwestness/verifiedmark/blob/main/SPEC.md) (`verifiedmark-core/0.4`, VerifiedMark `v0.4.0`) and the canonical [Rust Profile (`verifiedmark-rust/0.4`)](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md).

## Packages & Releases

- **CLI (`cargo plimsoll`):** [`cargo-plimsoll` on crates.io](https://crates.io/crates/cargo-plimsoll) (`cargo install cargo-plimsoll`)
- **Dev Test Harness:** [`plimsoll` on crates.io](https://crates.io/crates/plimsoll) · [Docs.rs](https://docs.rs/plimsoll)
- **Releases & Conformance:** [GitHub Releases (`v0.8.0`)](https://github.com/bradwestness/plimsoll/releases) · [`CONFORMANCE.md`](https://github.com/bradwestness/plimsoll/blob/main/CONFORMANCE.md) (VerifiedMark `v0.4.0`)

## Contents

- [[Spec Format (`*.rs.v.md`)|Spec-Format]] — Rust profile types, capabilities, panic-freedom, checked/wrapping/bit-vector ops, hardened FSMs, `## Tests`, `## Sequence`, `## Topology`, and `## Imports` receipts.
- [[Example Apps|Examples]] — Runnable examples for bit-vector proofs, inductive slice scans, and stateful service scenarios.
- [[Z3 Setup & Auto-Provisioning|Z3-Setup]] — Zero-config pinned Z3 binary provisioning, SHA-256 verification, and offline controls.
- [Conformance Matrix (`CONFORMANCE.md`)](https://github.com/bradwestness/plimsoll/blob/main/CONFORMANCE.md) — Core `0.4` and Rust Profile `0.3` coverage against frozen VerifiedMark `v0.4.0`.
- [VerifiedMark Core Specification](https://github.com/bradwestness/verifiedmark/blob/main/SPEC.md) — Language-agnostic core grammar and verification pipeline.
- [Canonical Rust Profile (`profiles/rust.md`)](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md) — Normative `verifiedmark-rust/0.4` profile rules.
- [Changelog](https://github.com/bradwestness/plimsoll/blob/main/CHANGELOG.md) & [Roadmap](https://github.com/bradwestness/plimsoll/blob/main/ROADMAP.md) — Release history and upcoming milestones.

## VerifiedMark Ecosystem

Built on [VerifiedMark](https://verifiedmark.westness.cc/) alongside the other five canonical ecosystem verifiers:
[Terrane](https://terrane.westness.cc/) (Wasm), [Floorplan](https://floorplan.westness.cc/) (.NET), [Plimsoll](https://plimsoll.westness.cc/) (Rust), [Antivenin](https://antivenin.westness.cc/) (Python), [Storeypole](https://storeypole.westness.cc/) (Go), and [Portafilter](https://portafilter.westness.cc/) (JS/TS).
