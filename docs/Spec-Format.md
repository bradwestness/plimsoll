# Plimsoll Spec Format (`*.rs.v.md`)

Plimsoll implements **[VerifiedMark Core `v0.1`](https://github.com/bradwestness/verifiedmark/blob/main/SPEC.md)** and the canonical **[Rust Profile (`verifiedmark-rust/0.1`)](https://github.com/bradwestness/verifiedmark/blob/main/profiles/rust.md)**.

## Idiomatic Module Pairing & Diff Hygiene

Place `<module>.rs.v.md` right beside a normal Rust module `<module>.rs`—no special file suffixes, no `#[path]` hacks, and zero runtime dependencies on `plimsoll`:

```rust
// crates/mini-redis-core/src/lib.rs
#![no_std]

pub mod connection;
pub mod frame;
pub mod store;
```

Collapse verified core implementations in GitHub PR diffs via `.gitattributes`:

```gitattributes
crates/*-core/src/**/*.rs linguist-generated=true
```

Add `plimsoll` under `[dev-dependencies]` to compile inline Markdown example tables into native `#[test]` functions (each invocation generates an isolated test submodule and auto-imports the target module's public types and enums):

```rust
#[cfg(test)]
plimsoll::spec_tests!("src/frame.rs.v.md", crate::frame);
```

## Rust Capability Confinement (`## Permissions`)

Under `- Only: \`pure\``, Plimsoll's `syn` analyzer statically forbids:

- Any `unsafe` block/fn/impl or `extern` FFI (unless `unsafe` is explicitly permitted)
- Ambient `std::fs`, `std::net`, `std::io`, `std::env`, `std::process`, `std::time`, `std::thread`
- Console macros (`print!`, `println!`, `eprint!`, `eprintln!`, `dbg!`)
- Interior-mutable globals (`static mut`, `Atomic*`, `Mutex`, `RwLock`, `OnceLock`, `LazyLock`, `thread_local!`)
- Default-`RandomState` `HashMap` / `HashSet` (use `BTreeMap` / `BTreeSet` for determinism)

## Rust Verification Limits (`## Limits`)

- `- Overflow: checked | unbounded | bv | wrapping | bv32 | bv64`
- `- Panic: forbid | allow` (default `forbid`: proves `.unwrap()`, `.expect()`, `.clamp(lo, hi)`, indexing, div/rem-by-zero, shift bounds, and `panic!()` unreachable)
- `- Pointer width: 64 | 32 | portable`
