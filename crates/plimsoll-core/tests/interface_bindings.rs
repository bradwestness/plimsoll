//! Integration and adversarial soundness tests for `## Interface` & `## Bindings`
//! Z3 behavioral subtyping (`SPEC.md` §10, `verifiedmark-rust/0.2` §6).

use std::path::Path;

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use tempfile::TempDir;

fn verify_dir(dir: &Path) -> plimsoll_core::spec::VerifyReport {
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        check_only: false,
        ..VerifyOptions::default()
    };
    verify_paths(&[dir.to_path_buf()], &opts).expect("verify_paths should not I/O fail")
}

fn write_crate_scaffold(root: &Path, name: &str) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    )
    .unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    )
    .unwrap();
}

fn write_trait_policy_fixtures(root: &Path) {
    std::fs::write(
        root.join("src/policy_iface.rs.v.md"),
        r"# sub/policy_iface

## Permissions
- Only: `pure`

## Interface

### `Policy::discount(&self, subtotal: u64) -> u64`

- Given `subtotal <= 100000`
- When `subtotal == 0`, returns `result == 0`
- Returns `result <= subtotal`
",
    )
    .unwrap();
    std::fs::write(
        root.join("src/impls.rs.v.md"),
        r"# sub/impls

## Permissions
- Only: `pure`

## Invariants
- `PctPolicy`: `pct <= 50`

## Behavior

### `PctPolicy::discount(&self, subtotal: u64) -> u64`

- Given `subtotal <= 100000`
- When `self.pct == 10 and subtotal == 1000`, returns `result == 100`
- Returns `result <= subtotal`

### `ZeroPolicy::discount(&self, subtotal: u64) -> u64`

- When `subtotal == 0`, returns `result == 0`
- When `subtotal >= 1`, returns `result == 1`
",
    )
    .unwrap();
    std::fs::write(
        root.join("src/impls.rs"),
        r"
pub trait Policy {
    fn discount(&self, subtotal: u64) -> u64;
}

pub struct PctPolicy {
    pub pct: u8,
}

impl Policy for PctPolicy {
    fn discount(&self, subtotal: u64) -> u64 {
        (subtotal * u64::from(self.pct)) / 100
    }
}

pub struct ZeroPolicy;

impl Policy for ZeroPolicy {
    fn discount(&self, subtotal: u64) -> u64 {
        if subtotal >= 1 { 1 } else { 0 }
    }
}
",
    )
    .unwrap();
}

#[test]
fn trait_binding_and_h1_title_module_binding_both_prove_behavioral_subtyping() {
    let dir = TempDir::new().unwrap();
    write_crate_scaffold(dir.path(), "sub-ok");

    std::fs::write(
        dir.path().join("_crate.rs.v.md"),
        r"# sub/ok

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Bindings
- `policy_iface` = `impls::PctPolicy`
- `payments/cap_iface` = `payments/cap_impl`
",
    )
    .unwrap();

    write_trait_policy_fixtures(dir.path());

    // 2. Module-level `## Interface` resolved by H1 title (`payments/cap_iface`).
    std::fs::write(
        dir.path().join("src/cap_iface.rs.v.md"),
        r"# payments/cap_iface

## Permissions
- Only: `pure`

## Interface

### `clamp_fee(amount: u64) -> u64`

- Returns `result <= 500`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/cap_impl.rs.v.md"),
        r"# payments/cap_impl

## Permissions
- Only: `pure`

## Behavior

### `clamp_fee(amount: u64) -> u64`

- Returns `result <= 250`
- When `amount <= 250`, returns `result == amount`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/cap_impl.rs"),
        "pub fn clamp_fee(amount: u64) -> u64 { if amount > 250 { 250 } else { amount } }\n",
    )
    .unwrap();

    let report = verify_dir(dir.path());
    assert!(
        report.passed,
        "valid trait & module bindings should pass: {:?}",
        report.diagnostics
    );
    assert!(
        report.summary.proofs_proved >= 5,
        "expected behavior + binding proofs, got {}",
        report.summary.proofs_proved
    );
}

#[test]
fn catches_postcondition_violation_and_liskov_precondition_strengthening() {
    // 1. Concrete impl satisfies its own stricter `Given x <= 50`, but violates interface's
    //    weaker `Given x <= 100` (overflowing `u8` at `x * 3` when `x = 100`!).
    let dir = TempDir::new().unwrap();
    write_crate_scaffold(dir.path(), "liskov-pre");

    std::fs::write(
        dir.path().join("_crate.rs.v.md"),
        r"# liskov/pre

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Bindings
- `scaler_iface` = `scaler_impl`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/scaler_iface.rs.v.md"),
        r"# liskov/scaler_iface

## Permissions
- Only: `pure`

## Interface

### `scale(x: u8) -> u8`

- Given `x <= 100`
- Returns `result >= x`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/scaler_impl.rs.v.md"),
        r"# liskov/scaler_impl

## Permissions
- Only: `pure`

## Behavior

### `scale(x: u8) -> u8`

- Given `x <= 50`
- Returns `result >= x`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/scaler_impl.rs"),
        "pub fn scale(x: u8) -> u8 { x * 3 }\n",
    )
    .unwrap();

    let report = verify_dir(dir.path());
    assert!(
        !report.passed,
        "Liskov precondition strengthening (overflow on x=100) must be caught"
    );
    assert_eq!(report.stage, "proof");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("behavioral subtyping failed")),
        "expected behavioral subtyping error, got: {:?}",
        report.diagnostics
    );

    // 2. Concrete impl breaks interface postcondition (`result <= 100`, returns `x + 1` up to 101).
    std::fs::write(
        dir.path().join("src/scaler_iface.rs.v.md"),
        r"# liskov/scaler_iface

## Permissions
- Only: `pure`

## Interface

### `scale(x: u8) -> u8`

- Given `x <= 100`
- Returns `result <= 100`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/scaler_impl.rs.v.md"),
        r"# liskov/scaler_impl

## Permissions
- Only: `pure`

## Behavior

### `scale(x: u8) -> u8`

- Given `x <= 100`
- Returns `result <= 101`
",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/scaler_impl.rs"),
        "pub fn scale(x: u8) -> u8 { x + 1 }\n",
    )
    .unwrap();
    let r2 = verify_dir(dir.path());
    assert!(!r2.passed, "postcondition violation must be refuted");
    assert!(
        r2.diagnostics
            .iter()
            .any(|d| d.message.contains("behavioral subtyping failed")),
        "expected behavioral subtyping failure, got: {:?}",
        r2.diagnostics
    );
}

#[test]
fn rejects_permission_widening_limit_weakening_and_ambiguous_trait_impls() {
    // 1. Permission widening (`impl` has `alloc, io`, interface has `pure`).
    let d1 = TempDir::new().unwrap();
    write_crate_scaffold(d1.path(), "perm-wide");
    std::fs::write(
        d1.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `alloc, io`\n\n## Bindings\n- `iface` = `imp`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/iface.rs.v.md"),
        "# t/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/imp.rs.v.md"),
        "# t/imp\n\n## Permissions\n- Only: `alloc, io`\n\n## Behavior\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/imp.rs"),
        "pub fn f(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    let r1 = verify_dir(d1.path());
    assert!(!r1.passed, "permission widening must fail");
    assert_eq!(r1.stage, "capabilities");

    // 2. Limit weakening (`impl` sets `- Panic: allow`, interface requires `- Panic: forbid`).
    let d2 = TempDir::new().unwrap();
    write_crate_scaffold(d2.path(), "lim-weak");
    std::fs::write(
        d2.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- `iface` = `imp`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/iface.rs.v.md"),
        "# t/iface\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Panic: forbid\n\n## Interface\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/imp.rs.v.md"),
        "# t/imp\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Panic: allow\n\n## Behavior\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/imp.rs"),
        "pub fn f(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    let r2 = verify_dir(d2.path());
    assert!(!r2.passed, "weakening Panic: forbid must fail");
    assert_eq!(r2.stage, "proof");

    // 3. Ambiguous concrete trait impls when binding omits `::ConcreteType`.
    let d3 = TempDir::new().unwrap();
    write_crate_scaffold(d3.path(), "ambig-tr");
    std::fs::write(
        d3.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- `iface` = `imp`\n",
    )
    .unwrap();
    std::fs::write(
        d3.path().join("src/iface.rs.v.md"),
        "# t/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n\n### `P::calc(&self, x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d3.path().join("src/imp.rs.v.md"),
        "# t/imp\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `A::calc(&self, x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d3.path().join("src/imp.rs"),
        "pub trait P { fn calc(&self, x: u64) -> u64; }\npub struct A;\npub struct B;\nimpl P for A { fn calc(&self, x: u64) -> u64 { x } }\nimpl P for B { fn calc(&self, x: u64) -> u64 { x } }\n",
    )
    .unwrap();
    let r3 = verify_dir(d3.path());
    assert!(!r3.passed, "ambiguous trait impl binding must fail closed");
    assert!(
        r3.diagnostics
            .iter()
            .any(|d| d.message.contains("multiple types implement")),
        "expected ambiguity diagnostic, got: {:?}",
        r3.diagnostics
    );
}

#[test]
fn rejects_unbound_interface_dependency_and_allows_modular_call_when_bound() {
    let dir = TempDir::new().unwrap();
    write_crate_scaffold(dir.path(), "unbound-check");

    // Manifest initially has NO `## Bindings`.
    std::fs::write(
        dir.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n- Panic: forbid\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/cap_iface.rs.v.md"),
        "# t/cap_iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n\n### `cap(x: u64) -> u64`\n\n- Given `x <= 1000`\n- Returns `result <= x`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/cap_impl.rs.v.md"),
        "# t/cap_impl\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `cap(x: u64) -> u64`\n\n- Given `x <= 1000`\n- Returns `result <= x`\n- When `x == 10`, returns `result == 5`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/cap_impl.rs"),
        "pub fn cap(x: u64) -> u64 { x / 2 }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/consumer.rs.v.md"),
        "# t/consumer\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `remainder(x: u64) -> u64`\n\n- Given `x <= 1000`\n- Returns `1 <= result <= 1001`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/consumer.rs"),
        "use crate::cap_iface::cap;\npub fn remainder(x: u64) -> u64 { x - cap(x) + 1 }\n",
    )
    .unwrap();

    // Without binding -> MUST fail closed at stage `dependencies` (`SPEC.md` §10.2 Rule 3).
    let unbound = verify_dir(dir.path());
    assert!(
        !unbound.passed,
        "unbound interface dependency must fail closed"
    );
    assert_eq!(unbound.stage, "dependencies");
    assert!(
        unbound
            .diagnostics
            .iter()
            .any(|d| d.message.contains("unbound interface")),
        "expected unbound interface diagnostic, got: {:?}",
        unbound.diagnostics
    );

    // Add `## Bindings` to `_crate.rs.v.md` -> BOTH binding subtyping & consumer modular proof pass!
    std::fs::write(
        dir.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n- Panic: forbid\n\n## Bindings\n- `cap_iface` = `cap_impl`\n",
    )
    .unwrap();
    let bound = verify_dir(dir.path());
    assert!(
        bound.passed,
        "bound interface + modular consumer call should pass: {:?}",
        bound.diagnostics
    );
}

#[test]
fn rejects_wrong_binding_kinds_duplicate_bindings_and_malformed_bullets() {
    // 1. LHS is Behavior (not Interface) + duplicate binding + malformed bullet.
    let d1 = TempDir::new().unwrap();
    write_crate_scaffold(d1.path(), "bad-kind");
    std::fs::write(
        d1.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- `beh_a` = `beh_b`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/beh_a.rs.v.md"),
        "# t/beh_a\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/beh_a.rs"),
        "pub fn f(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/beh_b.rs.v.md"),
        "# t/beh_b\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/beh_b.rs"),
        "pub fn f(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    let r1 = verify_dir(d1.path());
    assert!(!r1.passed, "binding Behavior on LHS must fail");
    assert_eq!(r1.stage, "dependencies");

    // 2. Duplicate binding for the same interface in one manifest.
    let d2 = TempDir::new().unwrap();
    write_crate_scaffold(d2.path(), "dup-bind");
    std::fs::write(
        d2.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- `iface` = `imp`\n- `iface` = `imp`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/iface.rs.v.md"),
        "# t/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/imp.rs.v.md"),
        "# t/imp\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `f(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/imp.rs"),
        "pub fn f(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    let r2 = verify_dir(d2.path());
    assert!(!r2.passed, "duplicate interface binding must fail");
    assert!(
        r2.diagnostics
            .iter()
            .any(|d| d.stage == "parse" && d.message.contains("duplicate '## Bindings'")),
        "expected duplicate binding diagnostic, got: {:?}",
        r2.diagnostics
    );

    // 3. Malformed binding bullet fails closed at parse stage.
    let d3 = TempDir::new().unwrap();
    write_crate_scaffold(d3.path(), "bad-bullet");
    std::fs::write(
        d3.path().join("_crate.rs.v.md"),
        "# t/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- missing_equals_sign\n",
    )
    .unwrap();
    let r3 = verify_dir(d3.path());
    assert!(!r3.passed, "malformed binding bullet must fail at parse");
    assert_eq!(r3.stage, "parse");
}
