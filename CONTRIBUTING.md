# Contributing to Plimsoll

Thank you for your interest in contributing to **Plimsoll**!

## Prerequisites

- Stable Rust toolchain (`rustup`, Edition 2024 / Rust 1.85+)
- [`z3`](https://github.com/Z3Prover/z3) on `PATH` (or `PLIMSOLL_Z3=/path/to/z3`)

## Local Verification

Before opening a pull request, run the full verification suite:

```bash
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --lib
cargo test --workspace --all-features
cargo run -p cargo-plimsoll -- plimsoll verify crates/plimsoll-core examples/mini-redis
```

## Pull Request Workflow

1. Create a short-lived, semantically named branch from `main` (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `perf/<slug>`, `chore/<slug>`, or `docs/<slug>`).
2. Keep changes focused, well-tested, and within file-size and complexity guardrails (`AGENTS.md`).
3. Update `CHANGELOG.md` under `## [Unreleased]` for notable user-facing changes (and `ROADMAP.md` / `docs/` when applicable).
4. Open a pull request against `main` describing the motivation, changes, and verification results. All PRs are squash-merged once required CI checks pass.
