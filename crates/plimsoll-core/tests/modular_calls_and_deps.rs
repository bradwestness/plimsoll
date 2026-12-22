//! Integration and adversarial soundness tests for intra-module/cross-module verified spec calls,
//! cross-module `impl From<Src> for Dst`, and Stage 8/9 local path dependency harness linking.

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

#[test]
fn intra_module_modular_call_proves_valid_and_enforces_precondition_and_congruence() {
    let dir = TempDir::new().unwrap();
    let spec = r"# test/intra

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `half_bounded(x: u64) -> u64`

- Given `x <= 1000`
- Returns `result <= x`
- When `x == 10`, returns `result == 5`

### `caller_ok(x: u64) -> u64`

- Given `x <= 1000`
- Returns `result <= 1000`
- When `x == 10`, returns `result == 5`

### `congruence_ok(x: u64) -> u64`

- Given `x <= 1000`
- Returns `result == 1`
";
    let rs = r"
pub fn half_bounded(x: u64) -> u64 {
    x / 2
}

pub fn caller_ok(x: u64) -> u64 {
    let h = half_bounded(x);
    x - h
}

pub fn congruence_ok(x: u64) -> u64 {
    if half_bounded(x) == half_bounded(x) { 1 } else { 0 }
}
";
    std::fs::write(dir.path().join("intra.rs.v.md"), spec).unwrap();
    std::fs::write(dir.path().join("intra.rs"), rs).unwrap();

    let report = verify_dir(dir.path());
    assert!(
        report.passed,
        "valid intra-module modular call + congruence should pass: {:?}",
        report.diagnostics
    );
    assert_eq!(report.summary.proofs_proved, 3);

    // Now break caller_ok by removing its `Given x <= 1000` precondition so callee's `Given` fails.
    let bad_spec = spec.replace(
        "### `caller_ok(x: u64) -> u64`\n\n- Given `x <= 1000`",
        "### `caller_ok(x: u64) -> u64`",
    );
    std::fs::write(dir.path().join("intra.rs.v.md"), bad_spec).unwrap();
    let bad_report = verify_dir(dir.path());
    assert!(!bad_report.passed, "missing callee precondition must fail");
    assert_eq!(bad_report.stage, "proof");
    assert!(
        bad_report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("precondition of 'half_bounded'")),
        "expected precondition failure diagnostic, got: {:?}",
        bad_report.diagnostics
    );
}

#[test]
fn rejects_self_recursion_mutual_recursion_and_vacuous_postcondition_circularity() {
    // 1. Self-recursion must fail closed.
    let d1 = TempDir::new().unwrap();
    std::fs::write(
        d1.path().join("rec.rs.v.md"),
        "# t/rec\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `loop_fn(x: u64) -> u64`\n\n- Returns `result == 0`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("rec.rs"),
        "pub fn loop_fn(x: u64) -> u64 { loop_fn(x) }\n",
    )
    .unwrap();
    let r1 = verify_dir(d1.path());
    assert!(!r1.passed, "self-recursion must be rejected");
    assert!(
        r1.diagnostics
            .iter()
            .any(|d| d.message.contains("recursive")),
        "expected recursion error: {:?}",
        r1.diagnostics
    );

    // 2. Intra-module mutual recursion must fail closed.
    let d2 = TempDir::new().unwrap();
    std::fs::write(
        d2.path().join("mut_rec.rs.v.md"),
        "# t/mut_rec\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `ping(x: u64) -> u64`\n\n- Returns `result == 0`\n\n### `pong(x: u64) -> u64`\n\n- Returns `result == 0`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("mut_rec.rs"),
        "pub fn ping(x: u64) -> u64 { pong(x) }\npub fn pong(x: u64) -> u64 { ping(x) }\n",
    )
    .unwrap();
    let r2 = verify_dir(d2.path());
    assert!(!r2.passed, "mutual recursion must be rejected");
    assert!(
        r2.diagnostics
            .iter()
            .any(|d| d.message.contains("mutually recursive")),
        "expected mutual recursion error: {:?}",
        r2.diagnostics
    );

    // 3. Anti-circularity watermark: a callee with an unsatisfiable `Given` (and therefore
    //    vacuously proved `Returns false`) MUST NOT leak `false` while discharging its own
    //    precondition at the call site!
    let d3 = TempDir::new().unwrap();
    std::fs::write(
        d3.path().join("circ.rs.v.md"),
        r"# t/circ

## Permissions
- Only: `pure`

## Behavior

### `vacuous(x: u64) -> u64`

- Given `x > 10 and x < 5`
- Returns `result == 1 and result == 2`

### `exploit(x: u64) -> u64`

- Returns `result == 999`
",
    )
    .unwrap();
    std::fs::write(
        d3.path().join("circ.rs"),
        "pub fn vacuous(x: u64) -> u64 { x }\npub fn exploit(x: u64) -> u64 { vacuous(x) }\n",
    )
    .unwrap();
    let r3 = verify_dir(d3.path());
    assert!(
        !r3.passed,
        "vacuous callee postcondition must NEVER discharge its own false precondition"
    );
    assert!(
        r3.diagnostics
            .iter()
            .any(|d| d.message.contains("precondition of 'vacuous'")),
        "expected vacuous precondition failure, got: {:?}",
        r3.diagnostics
    );
}

fn write_dep_math_crate(dep: &Path) {
    std::fs::create_dir_all(dep.join("src")).unwrap();
    std::fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname = \"dep-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(dep.join("src/lib.rs"), "pub mod math;\n").unwrap();
    std::fs::write(
        dep.join("src/math.rs.v.md"),
        r"# dep/math

## Permissions
- Only: `pure`

## Constants
- `MAX_AMOUNT = 100000`

## Invariants
- `FeeReceipt`: `fee <= amount and amount <= MAX_AMOUNT`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `compute_fee(amount: u64) -> Result<u64, SmallErr>`

- When `amount > MAX_AMOUNT`, returns `result == Err(SmallErr::TooBig)`
- Returns `not (result is Ok) or unwrap(result) <= amount`
",
    )
    .unwrap();
    std::fs::write(
        dep.join("src/math.rs"),
        r"
const MAX_AMOUNT: u64 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmallErr {
    TooBig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppErr {
    Fee(SmallErr),
}

impl From<SmallErr> for AppErr {
    fn from(e: SmallErr) -> Self {
        Self::Fee(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeReceipt {
    pub amount: u64,
    pub fee: u64,
}

pub fn compute_fee(amount: u64) -> Result<u64, SmallErr> {
    if amount > MAX_AMOUNT {
        return Err(SmallErr::TooBig);
    }
    Ok(amount / 10)
}
",
    )
    .unwrap();
}

#[test]
fn cross_crate_modular_call_from_impl_and_imported_struct_invariant() {
    let ws = TempDir::new().unwrap();
    let dep = ws.path().join("dep-core");
    let app = ws.path().join("app-core");
    write_dep_math_crate(&dep);
    std::fs::create_dir_all(app.join("src")).unwrap();

    std::fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndep-core = { path = \"../dep-core\" }\n",
    )
    .unwrap();
    std::fs::write(app.join("src/lib.rs"), "pub mod billing;\n").unwrap();
    std::fs::write(
        app.join("src/billing.rs.v.md"),
        r"# app/billing

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bill(amount: u64) -> Result<FeeReceipt, AppErr>`

- When `amount > 100000`, returns `result == Err(AppErr::Fee(SmallErr::TooBig))`
- Returns `not (result is Ok) or unwrap(result).fee <= amount`
",
    )
    .unwrap();
    std::fs::write(
        app.join("src/billing.rs"),
        r"
use dep_core::math::{AppErr, FeeReceipt, compute_fee};

pub fn bill(amount: u64) -> Result<FeeReceipt, AppErr> {
    if amount > 100_000 {
        let e = compute_fee(amount)?;
        return Ok(FeeReceipt { amount: 0, fee: e });
    }
    let fee = compute_fee(amount)?;
    Ok(FeeReceipt { amount, fee })
}
",
    )
    .unwrap();

    // Verify `app` alone — it must automatically discover and verify `dep-core/src/math.rs.v.md`!
    let report = verify_dir(&app);
    assert!(
        report.passed,
        "cross-crate modular call + cross-crate From + imported invariant should pass: {:?}",
        report.diagnostics
    );

    // Now make `billing.rs` violate `dep-core`'s `FeeReceipt` invariant (`fee > amount`)!
    std::fs::write(
        app.join("src/billing.rs"),
        r"
use dep_core::math::{AppErr, FeeReceipt, compute_fee};

pub fn bill(amount: u64) -> Result<FeeReceipt, AppErr> {
    if amount > 100_000 {
        let e = compute_fee(amount)?;
        return Ok(FeeReceipt { amount: 0, fee: e });
    }
    let fee = compute_fee(amount)?;
    Ok(FeeReceipt { amount, fee: fee + 100_001 })
}
",
    )
    .unwrap();
    let bad = verify_dir(&app);
    assert!(
        !bad.passed,
        "violating imported struct invariant must be refuted"
    );
}

#[test]
fn rejects_cross_module_cycles() {
    let cyc = TempDir::new().unwrap();
    std::fs::create_dir_all(cyc.path().join("src")).unwrap();
    std::fs::write(
        cyc.path().join("Cargo.toml"),
        "[package]\nname = \"cyc\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        cyc.path().join("src/a.rs.v.md"),
        "# c/a\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `fa(x: u64) -> u64`\n\n- Returns `result == 0`\n",
    )
    .unwrap();
    std::fs::write(
        cyc.path().join("src/a.rs"),
        "use crate::b::fb;\npub fn fa(x: u64) -> u64 { fb(x) }\n",
    )
    .unwrap();
    std::fs::write(
        cyc.path().join("src/b.rs.v.md"),
        "# c/b\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `fb(x: u64) -> u64`\n\n- Returns `result == 0`\n",
    )
    .unwrap();
    std::fs::write(
        cyc.path().join("src/b.rs"),
        "use crate::a::fa;\npub fn fb(x: u64) -> u64 { fa(x) }\n",
    )
    .unwrap();
    let r_cyc = verify_dir(cyc.path());
    assert!(!r_cyc.passed, "cross-module cycle must fail closed");
    assert!(
        r_cyc
            .diagnostics
            .iter()
            .any(|d| d.message.contains("cyclic verified module dependency")),
        "expected cycle diagnostic, got: {:?}",
        r_cyc.diagnostics
    );
}

#[test]
fn rejects_impure_callees_and_limit_mismatches() {
    let imp = TempDir::new().unwrap();
    std::fs::create_dir_all(imp.path().join("src")).unwrap();
    std::fs::write(
        imp.path().join("Cargo.toml"),
        "[package]\nname = \"imp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        imp.path().join("src/effect.rs.v.md"),
        "# i/effect\n\n## Permissions\n- Only: `alloc, io`\n\n## Behavior\n\n### `helper(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        imp.path().join("src/effect.rs"),
        "pub fn helper(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    std::fs::write(
        imp.path().join("src/pure_mod.rs.v.md"),
        "# i/pure\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `caller(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        imp.path().join("src/pure_mod.rs"),
        "use crate::effect::helper;\npub fn caller(x: u64) -> u64 { helper(x) }\n",
    )
    .unwrap();
    let r_imp = verify_dir(&imp.path().join("src/pure_mod.rs.v.md"));
    assert!(!r_imp.passed, "calling non-pure callee must fail closed");
    assert!(
        r_imp
            .diagnostics
            .iter()
            .any(|d| d.message.contains("non-pure")),
        "expected non-pure diagnostic, got: {:?}",
        r_imp.diagnostics
    );

    // 3. Incompatible `- Panic: allow` callee from `- Panic: forbid` caller must fail closed.
    let pan = TempDir::new().unwrap();
    std::fs::create_dir_all(pan.path().join("src")).unwrap();
    std::fs::write(
        pan.path().join("Cargo.toml"),
        "[package]\nname = \"pan\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        pan.path().join("src/lax.rs.v.md"),
        "# p/lax\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Panic: allow\n\n## Behavior\n\n### `lax_fn(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        pan.path().join("src/lax.rs"),
        "pub fn lax_fn(x: u64) -> u64 { x }\n",
    )
    .unwrap();
    std::fs::write(
        pan.path().join("src/strict.rs.v.md"),
        "# p/strict\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Panic: forbid\n\n## Behavior\n\n### `strict_fn(x: u64) -> u64`\n\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(
        pan.path().join("src/strict.rs"),
        "use crate::lax::lax_fn;\npub fn strict_fn(x: u64) -> u64 { lax_fn(x) }\n",
    )
    .unwrap();
    let r_pan = verify_dir(&pan.path().join("src/strict.rs.v.md"));
    assert!(
        !r_pan.passed,
        "calling Panic: allow callee from Panic: forbid caller must fail closed"
    );
    assert!(
        r_pan
            .diagnostics
            .iter()
            .any(|d| d.message.contains("Panic: allow")),
        "expected panic-mode mismatch diagnostic, got: {:?}",
        r_pan.diagnostics
    );
}

fn write_tag_service_fixture(service: &Path) {
    std::fs::create_dir_all(service.join("src")).unwrap();
    std::fs::write(
        service.join("Cargo.toml"),
        "[package]\nname = \"tag-service\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ntag-core = { path = \"../tag-core\" }\n",
    )
    .unwrap();
    std::fs::write(service.join("src/lib.rs"), "pub mod flow;\n").unwrap();
    std::fs::write(
        service.join("src/flow.rs.v.md"),
        r#"# tag/flow

## Permissions
- Only: `alloc, io`

## Behavior

### `accept_tag(host: &mut impl FlowHost, tag: &str) -> String`

#### Scenario: accepts valid tag via local path dep crate
- When `accept_tag("ok_42")`
- Then `returns == "accepted:ok_42"`
- Then `stdout == "ok_42\n"`

#### Scenario: rejects invalid tag via local path dep crate
- When `accept_tag("bad_1")`
- Then `returns == "rejected:bad_1"`

### `check_tag(tag: &str) -> bool`

| tag | returns |
| --- | --- |
| "ok_1" | true |
| "bad_1" | false |

#### Fuzz (16 runs, `tag`: ascii(0..=16))
- `result == starts_with(tag, "ok_")`
"#,
    )
    .unwrap();
    std::fs::write(
        service.join("src/flow.rs"),
        r#"
use tag_core::is_ok_tag;

pub trait FlowHost {
    fn write_stdout(&mut self, text: &str);
}

pub fn accept_tag(host: &mut impl FlowHost, tag: &str) -> String {
    if is_ok_tag(tag) {
        host.write_stdout(&format!("{tag}\n"));
        format!("accepted:{tag}")
    } else {
        format!("rejected:{tag}")
    }
}

pub fn check_tag(tag: &str) -> bool {
    is_ok_tag(tag)
}
"#,
    )
    .unwrap();
}

#[test]
fn stage8_scenario_and_fuzz_harness_links_local_path_dependencies() {
    let ws = TempDir::new().unwrap();
    let dep = ws.path().join("tag-core");
    let service = ws.path().join("tag-service");
    std::fs::create_dir_all(dep.join("src")).unwrap();

    let workspace_manifest = ws.path().join("Cargo.toml");
    let workspace = "[workspace]\nmembers = [\"tag-core\", \"tag-service\"]\nresolver = \"2\"\n\n[workspace.package]\nversion = \"0.1.0\"\n";
    std::fs::write(&workspace_manifest, workspace).unwrap();
    let dep_manifest = dep.join("Cargo.toml");
    let dependency = "[package]\nname = \"tag-core\"\nversion.workspace = true\nedition = \"2015\"\n\n[features]\ndefault = [\"checked\"]\nchecked = []\n";
    std::fs::write(&dep_manifest, dependency).unwrap();
    std::fs::write(
        dep.join("src/lib.rs"),
        r#"#![no_std]

fn gen() -> &'static str {
    if cfg!(feature = "checked") && env!("CARGO_PKG_VERSION") == "0.1.0" {
        "ok_"
    } else {
        "review_"
    }
}

pub fn is_ok_tag(s: &str) -> bool { s.starts_with(gen()) }
"#,
    )
    .unwrap();
    write_tag_service_fixture(&service);

    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(ws.path().join("cache")),
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let verify = || verify_paths(std::slice::from_ref(&service), &opts).unwrap();
    let report = verify();
    assert!(
        report.passed,
        "Stage 8 scenario & fuzz harness should compile and link local path dep: {:?}",
        report.diagnostics
    );
    assert_eq!(report.scenarios_passed(), 2);
    assert_eq!(report.summary.fuzz_runs, 16);

    for (dependency, workspace) in [
        (
            dependency.replace("[\"checked\"]", "[]"),
            workspace.to_owned(),
        ),
        (dependency.to_owned(), workspace.replace("0.1.0", "0.2.0")),
    ] {
        std::fs::write(&dep_manifest, dependency).unwrap();
        std::fs::write(&workspace_manifest, workspace).unwrap();
        let report = verify();
        assert_eq!(report.stage, "scenario", "{:?}", report.diagnostics);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("accepts valid tag via local path dep crate")
        }));
    }
}

#[test]
fn returned_invariants_do_not_assume_caller_local_or_colliding_imported_invariants() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"inv_scope\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub mod c;\npub mod d;\n",
    )
    .unwrap();

    // Module `a`: unconstrained `Token` and `zero() -> Token { v: 0 }`.
    std::fs::write(
        dir.path().join("src/a.rs.v.md"),
        "# inv/a\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `zero() -> Token`\n\n- Returns `result.v == 0`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/a.rs"),
        "pub struct Token { pub v: u32 }\npub fn zero() -> Token { Token { v: 0 } }\n",
    )
    .unwrap();

    // Module `c`: distinct `Token` with invariant `v > 0`.
    std::fs::write(
        dir.path().join("src/c.rs.v.md"),
        "# inv/c\n\n## Permissions\n- Only: `pure`\n\n## Invariants\n- `Token`: `v > 0`\n\n## Behavior\n\n### `one() -> Token`\n\n- Returns `result.v == 1`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/c.rs"),
        "pub struct Token { pub v: u32 }\npub fn one() -> Token { Token { v: 1 } }\n",
    )
    .unwrap();

    // Module `b`: caller-local invariant on `Token` must NOT be assumed on `a::zero()`'s return.
    std::fs::write(
        dir.path().join("src/b.rs.v.md"),
        "# inv/b\n\n## Permissions\n- Only: `pure`\n\n## Invariants\n- `Token`: `v > 0`\n\n## Behavior\n\n### `boom() -> u32`\n\n- Returns `result == 999`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/b.rs"),
        "use crate::a;\npub struct Token { pub v: u32 }\npub fn boom() -> u32 { let t = a::zero(); 1 / t.v }\n",
    )
    .unwrap();
    let rb = verify_dir(&dir.path().join("src/b.rs.v.md"));
    assert!(
        !rb.passed,
        "caller-local invariant must not be assumed on cross-module callee return"
    );

    // Module `d`: unrelated imported `c::Token` invariant must NOT be assumed on `a::zero()`'s return.
    std::fs::write(
        dir.path().join("src/d.rs.v.md"),
        "# inv/d\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `boom() -> u32`\n\n- Returns `result == 999`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/d.rs"),
        "use crate::a;\nuse crate::c;\npub fn boom() -> u32 { let _ = c::one(); let t = a::zero(); 1 / t.v }\n",
    )
    .unwrap();
    let rd = verify_dir(&dir.path().join("src/d.rs.v.md"));
    assert!(
        !rd.passed,
        "colliding imported invariant from c::Token must not be assumed on a::zero() return"
    );
}

#[test]
fn imported_invariants_fail_closed_on_incompatible_overflow_mode() {
    for (dep_mode, caller_mode) in [("bv", "checked"), ("unbounded", "checked")] {
        for (case_name, fn_spec, fn_impl) in [
            (
                "entry",
                "### `read(p: Port) -> u16`\n\n- Returns `result == p.n`\n",
                "pub fn read(p: Port) -> u16 { p.n }\n",
            ),
            (
                "mut_exit",
                "### `bump(p: &mut Port) -> ()`\n\n- Given `p.n < 100`\n- Returns `p.n == old(p.n) + 1`\n",
                "pub fn bump(p: &mut Port) { p.n += 1; }\n",
            ),
            (
                "ret_opt",
                "### `make() -> Option<Port>`\n\n- Returns `result is Some`\n",
                "pub fn make() -> Option<Port> { Some(Port { n: 1 }) }\n",
            ),
        ] {
            let dir = TempDir::new().unwrap();
            std::fs::create_dir_all(dir.path().join("src")).unwrap();
            std::fs::write(
                dir.path().join("Cargo.toml"),
                "[package]\nname = \"ovf_inv\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .unwrap();
            std::fs::write(
                dir.path().join("src/lib.rs"),
                "pub mod dep;\npub mod caller;\n",
            )
            .unwrap();
            std::fs::write(
                dir.path().join("src/dep.rs.v.md"),
                format!(
                    "# o/dep\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: {dep_mode}\n\n## Invariants\n- `Port`: `n > 0`\n\n## Behavior\n\n### `id(x: u16) -> u16`\n\n- Returns `result == x`\n"
                ),
            )
            .unwrap();
            std::fs::write(
                dir.path().join("src/dep.rs"),
                "pub struct Port { pub n: u16 }\npub fn id(x: u16) -> u16 { x }\n",
            )
            .unwrap();
            std::fs::write(
                dir.path().join("src/caller.rs.v.md"),
                format!(
                    "# o/caller\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: {caller_mode}\n\n## Behavior\n\n{fn_spec}"
                ),
            )
            .unwrap();
            std::fs::write(
                dir.path().join("src/caller.rs"),
                format!("use crate::dep::Port;\n{fn_impl}"),
            )
            .unwrap();
            let r = verify_dir(&dir.path().join("src/caller.rs.v.md"));
            assert!(
                !r.passed,
                "case {dep_mode}->{caller_mode} {case_name} must fail closed"
            );
            assert!(
                r.diagnostics
                    .iter()
                    .any(|d| d.message.contains("incompatible overflow mode")),
                "case {dep_mode}->{caller_mode} {case_name} expected incompatible overflow mode, got: {:?}",
                r.diagnostics
            );
        }
    }
}

fn setup_provenance_crate(c_overflow: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"prov_inv\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/lib.rs"),
        "pub mod a;\npub mod c;\npub mod caller;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/a.rs.v.md"),
        "# p/a\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `zero() -> Token`\n\n- Returns `result.v == 0`\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/a.rs"),
        "pub struct Token { pub v: u32 }\npub fn zero() -> Token { Token { v: 0 } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/c.rs.v.md"),
        format!(
            "# p/c\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: {c_overflow}\n\n## Invariants\n- `Token`: `v > 0`\n\n## Behavior\n\n### `one() -> Token`\n\n- Returns `result.v == 1`\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/c.rs"),
        "pub struct Token { pub v: u32 }\npub fn one() -> Token { Token { v: 1 } }\n",
    )
    .unwrap();
    dir
}

#[test]
fn imported_entry_and_exit_invariants_match_by_module_provenance() {
    // 1. Cross-module colliding `a::Token` must NOT inherit `c::Token`'s `v > 0` invariant.
    let d1 = setup_provenance_crate("checked");
    std::fs::write(
        d1.path().join("src/caller.rs.v.md"),
        "# p/caller\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `boom(t: crate::a::Token) -> u32`\n\n- Returns `result >= 0`\n",
    )
    .unwrap();
    std::fs::write(
        d1.path().join("src/caller.rs"),
        "use crate::a;\nuse crate::c;\npub fn boom(t: crate::a::Token) -> u32 { let _ = c::one(); let _ = a::zero(); 1 / t.v }\n",
    )
    .unwrap();
    assert!(
        !verify_dir(&d1.path().join("src/caller.rs.v.md")).passed,
        "crate::a::Token must not inherit crate::c::Token's entry invariant"
    );

    // 2. Local `Token` shadowing `use crate::c::*;` with `c` in `bv` mode must NOT
    //    spuriously fail with an overflow-mode mismatch or inherit `c::Token`'s invariant.
    let d2 = setup_provenance_crate("bv");
    std::fs::write(
        d2.path().join("src/caller.rs.v.md"),
        "# p/caller\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n\n## Behavior\n\n### `read(t: Token) -> u32`\n\n- Returns `result == t.v`\n\n### `zero_local() -> Token`\n\n- Returns `result.v == 0`\n\n### `clear_mut(t: &mut Token) -> ()`\n\n- Returns `t.v == 0`\n",
    )
    .unwrap();
    std::fs::write(
        d2.path().join("src/caller.rs"),
        "use crate::c::*;\npub struct Token { pub v: u32 }\npub fn read(t: Token) -> u32 { t.v }\npub fn zero_local() -> Token { Token { v: 0 } }\npub fn clear_mut(t: &mut Token) { t.v = 0; }\n",
    )
    .unwrap();
    let r2 = verify_dir(&d2.path().join("src/caller.rs.v.md"));
    assert!(
        r2.passed,
        "local Token shadowing glob import must not inherit c::Token invariant/overflow: {:?}",
        r2.diagnostics
    );

    // 3. Caller-local `Token` invariant must NOT trigger on returning `a::Token` from `a::zero()`.
    let d4 = setup_provenance_crate("checked");
    std::fs::write(
        d4.path().join("src/caller.rs.v.md"),
        "# p/caller\n\n## Permissions\n- Only: `pure`\n\n## Invariants\n- `Token`: `v > 0`\n\n## Behavior\n\n### `wrap() -> a::Token`\n\n- Returns `result.v == 0`\n",
    )
    .unwrap();
    std::fs::write(
        d4.path().join("src/caller.rs"),
        "use crate::a;\npub struct Token { pub v: u32 }\npub fn wrap() -> a::Token { a::zero() }\n",
    )
    .unwrap();
    let r4 = verify_dir(&d4.path().join("src/caller.rs.v.md"));
    assert!(
        r4.passed,
        "caller-local Token invariant must not apply to returned a::Token: {:?}",
        r4.diagnostics
    );
}

#[test]
fn aliased_imported_invariants_enforce_exit_and_overflow_checks() {
    let d3 = setup_provenance_crate("checked");
    std::fs::write(
        d3.path().join("src/caller.rs.v.md"),
        "# p/caller\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `bad_ret() -> CToken`\n\n- Returns `result.v == 0`\n",
    )
    .unwrap();
    std::fs::write(
        d3.path().join("src/caller.rs"),
        "use crate::c::Token as CToken;\npub fn bad_ret() -> CToken { CToken { v: 0 } }\n",
    )
    .unwrap();
    assert!(
        !verify_dir(&d3.path().join("src/caller.rs.v.md")).passed,
        "aliased return CToken must enforce crate::c::Token exit invariant"
    );
    std::fs::write(
        d3.path().join("src/caller.rs.v.md"),
        "# p/caller\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `bad_mut(t: &mut CToken) -> ()`\n\n- Returns `t.v == 0`\n",
    )
    .unwrap();
    std::fs::write(
        d3.path().join("src/caller.rs"),
        "use crate::c::Token as CToken;\npub fn bad_mut(t: &mut CToken) { t.v = 0; }\n",
    )
    .unwrap();
    assert!(
        !verify_dir(&d3.path().join("src/caller.rs.v.md")).passed,
        "aliased &mut CToken must enforce crate::c::Token exit invariant"
    );

    let d5 = setup_provenance_crate("bv");
    std::fs::write(
        d5.path().join("src/caller.rs.v.md"),
        "# p/caller\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n\n## Behavior\n\n### `make() -> CToken`\n\n- Returns `result.v == 1`\n",
    )
    .unwrap();
    std::fs::write(
        d5.path().join("src/caller.rs"),
        "use crate::c::Token as CToken;\npub fn make() -> CToken { CToken { v: 1 } }\n",
    )
    .unwrap();
    let r5 = verify_dir(&d5.path().join("src/caller.rs.v.md"));
    assert!(
        !r5.passed
            && r5
                .diagnostics
                .iter()
                .any(|d| d.message.contains("incompatible overflow mode")),
        "aliased CToken with incompatible overflow mode must fail closed: {:?}",
        r5.diagnostics
    );
}

#[test]
fn modular_calls_discharge_invariants_for_qualified_and_same_module_imported_args() {
    let mk = |caller_spec: &str, caller_rs: &str| {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"mod_inv\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub mod m;\npub mod caller;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/m.rs.v.md"),
            "# m\n\n## Permissions\n- Only: `pure`\n\n## Invariants\n- `Positive`: `x > 0`\n\n## Behavior\n\n### `use_pos(p: Positive) -> u32`\n\n- Returns `result == 1 / p.x`\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/m.rs"),
            "pub struct Positive { pub x: u32 }\npub fn use_pos(p: Positive) -> u32 { 1 / p.x }\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("src/caller.rs.v.md"), caller_spec).unwrap();
        std::fs::write(dir.path().join("src/caller.rs"), caller_rs).unwrap();
        verify_dir(&dir.path().join("src/caller.rs.v.md"))
    };

    // 1. Cross-module qualified argument `m::Positive { x: 0 }` must fail; `x: 1` must pass.
    let r_qual_bad = mk(
        "# c\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `bad() -> u32`\n\n- Returns `result >= 0`\n",
        "use crate::m;\npub fn bad() -> u32 { m::use_pos(m::Positive { x: 0 }) }\n",
    );
    assert!(
        !r_qual_bad.passed,
        "cross-module call with qualified invalid m::Positive must fail"
    );
    let r_qual_ok = mk(
        "# c\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `ok() -> u32`\n\n- Returns `result == 1`\n",
        "use crate::m;\npub fn ok() -> u32 { m::use_pos(m::Positive { x: 1 }) }\n",
    );
    assert!(
        r_qual_ok.passed,
        "cross-module call with qualified valid m::Positive should pass: {:?}",
        r_qual_ok.diagnostics
    );

    // 2. Same-module call with imported struct (`Positive`, `m::Positive`, `Pos` alias).
    for (import_line, ty_name) in [
        ("use crate::m::Positive;", "Positive"),
        ("use crate::m;", "m::Positive"),
        ("use crate::m::Positive as Pos;", "Pos"),
    ] {
        let spec = format!(
            "# c\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `helper(p: {ty_name}) -> u32`\n\n- Returns `result == 1 / p.x`\n\n### `bad() -> u32`\n\n- Returns `result == 1`\n"
        );
        let rs_bad = format!(
            "{import_line}\npub fn helper(p: {ty_name}) -> u32 {{ 1 / p.x }}\npub fn bad() -> u32 {{ helper({ty_name} {{ x: 0 }}) }}\n"
        );
        let rb = mk(&spec, &rs_bad);
        assert!(
            !rb.passed,
            "same-module call with invalid imported {ty_name} must fail"
        );
        let rs_ok = format!(
            "{import_line}\npub fn helper(p: {ty_name}) -> u32 {{ 1 / p.x }}\npub fn bad() -> u32 {{ helper({ty_name} {{ x: 1 }}) }}\n"
        );
        let ro = mk(&spec, &rs_ok);
        assert!(
            ro.passed,
            "same-module call with valid imported {ty_name} should pass: {:?}",
            ro.diagnostics
        );
    }
}
