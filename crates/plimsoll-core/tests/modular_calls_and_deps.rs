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

### `caller_ok(x: u64) -> u64`

- Given `x <= 1000`
- Returns `result <= 1000`

### `congruence_ok(x: u64) -> bool`

- Given `x <= 1000`
- Returns `result == true`
";
    let rs = r"
pub fn half_bounded(x: u64) -> u64 {
    x / 2
}

pub fn caller_ok(x: u64) -> u64 {
    let h = half_bounded(x);
    x - h
}

pub fn congruence_ok(x: u64) -> bool {
    half_bounded(x) == half_bounded(x)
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
    assert_eq!(report.summary.functions_proved, 3);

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

#[test]
fn stage8_scenario_and_fuzz_harness_links_local_path_dependencies() {
    let ws = TempDir::new().unwrap();
    let dep = ws.path().join("tag-core");
    let service = ws.path().join("tag-service");
    std::fs::create_dir_all(dep.join("src")).unwrap();
    std::fs::create_dir_all(service.join("src")).unwrap();

    std::fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname = \"tag-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        dep.join("src/lib.rs"),
        "#![no_std]\npub fn is_ok_tag(s: &str) -> bool { s.starts_with(\"ok_\") }\n",
    )
    .unwrap();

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

    let report = verify_dir(&service);
    assert!(
        report.passed,
        "Stage 8 scenario & fuzz harness should compile and link local path dep: {:?}",
        report.diagnostics
    );
    assert_eq!(report.summary.scenarios_passed, 2);
    assert_eq!(report.summary.fuzz_runs_passed, 16);
}
