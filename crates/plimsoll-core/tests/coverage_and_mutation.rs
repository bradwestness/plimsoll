//! Integration tests for optional Stage 10 (`coverage`) and Stage 11 (`mutation`)
//! completeness verification (`SPEC.md` §12, `ORACLE.md` §1.3 #4).

use std::path::PathBuf;

use plimsoll_core::completeness::completeness_pct;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::z3::Z3Config;
use plimsoll_core::spec::{CompletenessMetric, Severity};
use tempfile::TempDir;

fn write_pair(dir: &TempDir, name: &str, spec: &str, rs: &str) -> PathBuf {
    let spec_path = dir.path().join(format!("{name}.rs.v.md"));
    let rs_path = dir.path().join(format!("{name}.rs"));
    std::fs::write(&spec_path, spec).expect("write spec");
    std::fs::write(&rs_path, rs).expect("write rs");
    spec_path
}

fn no_cache_opts() -> VerifyOptions {
    VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    }
}

#[test]
fn default_verify_omits_coverage_and_mutation() {
    let dir = TempDir::new().unwrap();
    let spec = write_pair(
        &dir,
        "clamp",
        "\
# test/clamp

## Permissions
- Only: `pure`

## Behavior

### `clamp_pos(x: i64) -> i64`
- When `x < 0`, returns `result == 0`
- When `x >= 0`, returns `result == x`

| x | returns |
| --- | --- |
| -5 | 0 |
| 3 | 3 |
",
        "pub fn clamp_pos(x: i64) -> i64 { if x < 0 { 0 } else { x } }\n",
    );

    let report = verify_paths(&[spec], &no_cache_opts()).unwrap();
    assert!(
        report.passed,
        "unexpected failure: {:?}",
        report.diagnostics
    );
    assert!(report.summary.branch_coverage.is_none());
    assert!(report.summary.mutation_completeness.is_none());
    report.validate().expect("valid verifiedmark-report/0.2");
}

#[test]
fn coverage_measures_partial_and_full_branches_and_enforces_min_threshold() {
    let dir = TempDir::new().unwrap();
    let rs = "pub fn clamp_pos(x: i64) -> i64 { if x < 0 { 0 } else { x } }\n";

    // Only hits the `then` branch (1 of 2 branches = 50%).
    let partial_spec = write_pair(
        &dir,
        "partial",
        "\
# test/partial

## Permissions
- Only: `pure`

## Behavior

### `clamp_pos(x: i64) -> i64`
- When `x < 0`, returns `result == 0`
- When `x >= 0`, returns `result == x`

| x | returns |
| --- | --- |
| -5 | 0 |
",
        rs,
    );

    let mut opts = no_cache_opts();
    opts.coverage = true;
    let partial_report = verify_paths(std::slice::from_ref(&partial_spec), &opts).unwrap();
    assert!(
        partial_report.passed,
        "expected pass without min_coverage: {:?}",
        partial_report.diagnostics
    );
    assert_eq!(
        partial_report.summary.branch_coverage,
        Some(CompletenessMetric { count: 1, total: 2 })
    );
    assert_eq!(
        completeness_pct(partial_report.summary.branch_coverage.unwrap()),
        50
    );
    partial_report.validate().expect("valid report");

    // Enforcing --min-coverage 80 fails cleanly at stage "coverage".
    opts.min_coverage = Some(80);
    let fail_report = verify_paths(&[partial_spec], &opts).unwrap();
    assert!(!fail_report.passed);
    assert_eq!(fail_report.stage, "coverage");
    assert_eq!(
        fail_report.summary.branch_coverage,
        Some(CompletenessMetric { count: 1, total: 2 })
    );
    assert!(
        fail_report
            .diagnostics
            .iter()
            .any(|d| d.stage == "coverage" && d.severity == Severity::Error)
    );
    fail_report.validate().expect("valid failing report");

    // Covering both branches achieves 2/2 (100%) and passes --min-coverage 80.
    let full_spec = write_pair(
        &dir,
        "full",
        "\
# test/full

## Permissions
- Only: `pure`

## Behavior

### `clamp_pos(x: i64) -> i64`
- When `x < 0`, returns `result == 0`
- When `x >= 0`, returns `result == x`

| x | returns |
| --- | --- |
| -5 | 0 |
| 7 | 7 |
",
        rs,
    );
    let full_report = verify_paths(&[full_spec], &opts).unwrap();
    assert!(
        full_report.passed,
        "expected full coverage pass: {:?}",
        full_report.diagnostics
    );
    assert_eq!(
        full_report.summary.branch_coverage,
        Some(CompletenessMetric { count: 2, total: 2 })
    );
    full_report.validate().expect("valid report");
}

#[test]
fn coverage_handles_straight_line_match_case_fuzz_scenario_sequence_and_simulate() {
    let dir = TempDir::new().unwrap();
    let spec = write_pair(
        &dir,
        "multi",
        "\
# test/multi

## Permissions
- Only: `pure`

## Behavior

### `inc(x: i64) -> i64`
- Given `x < 100`
- Returns `result == x + 1`

#### Case: single
- `x`: `4`
- `returns`: `5`

### `sign_class(x: i64) -> i64`
- When `x < 0`, returns `result == -1`
- When `x == 0`, returns `result == 0`
- When `x > 0`, returns `result == 1`

#### Fuzz (32 runs, `x`: int(-10..=10))
- `result >= -1 and result <= 1`

### `tag_code(code: u8) -> u8`
- Given `code <= 2`
- Returns `result <= 20`

## Sequence

```mermaid
sequenceDiagram
    participant Client
    participant multi
    Client->>multi: tag_code(0)
    multi-->>Client: 10
    Client->>multi: tag_code(1)
    multi-->>Client: 20
```
",
        "\
pub fn inc(x: i64) -> i64 { x + 1 }

pub fn sign_class(x: i64) -> i64 {
    if x < 0 {
        -1
    } else if x == 0 {
        0
    } else {
        1
    }
}

pub fn tag_code(code: u8) -> u8 {
    match code {
        0 => 10,
        1 => 20,
        _ => 0,
    }
}
",
    );

    let mut opts = no_cache_opts();
    opts.coverage = true;
    let report = verify_paths(&[spec], &opts).unwrap();
    assert!(
        report.passed,
        "unexpected failure: {:?}",
        report.diagnostics
    );
    // inc: 1/1 (fn-entry via Case), sign_class: 3/3 (if/else-if/else via Fuzz),
    // tag_code: 2/3 (arms 0 and 1 via Sequence, arm `_` uncovered) => 6/7.
    assert_eq!(
        report.summary.branch_coverage,
        Some(CompletenessMetric { count: 6, total: 7 })
    );
    report.validate().expect("valid report");
}

#[test]
fn coverage_handles_simulate_and_scenario_host_functions() {
    let dir = TempDir::new().unwrap();
    let spec = write_pair(
        &dir,
        "simcov",
        "\
# test/simcov

## Permissions
- Allow: `io`, `clock`

## Behavior

### `greet(host: &mut SimHost, loud: bool) -> i64`

#### Scenario: quiet path
- Given `seed = 1`
- When `greet(false)`
- Then `returns == 1`
- Then `stdout == \"hi\"`

#### Simulate (2 seeds, seed_start: 1)
- `greet(true) == 2`
",
        "\
use plimsoll::sim::SimHost;

pub fn greet(host: &mut SimHost, loud: bool) -> i64 {
    if loud {
        host.write_stdout(\"HI\");
        2
    } else {
        host.write_stdout(\"hi\");
        1
    }
}
",
    );

    let mut opts = no_cache_opts();
    opts.coverage = true;
    opts.min_coverage = Some(100);
    let report = verify_paths(&[spec], &opts).unwrap();
    assert!(
        report.passed,
        "unexpected failure: {:?}",
        report.diagnostics
    );
    assert_eq!(
        report.summary.branch_coverage,
        Some(CompletenessMetric { count: 2, total: 2 })
    );
    report.validate().expect("valid report");
}

#[test]
fn mutation_kills_all_on_tight_spec_and_reports_surviving_mutant_with_witness() {
    let dir = TempDir::new().unwrap();

    // Tight spec: every mutant of `if x < 0 { 0 } else { x }` is killed by Z3.
    let tight_spec = write_pair(
        &dir,
        "tight",
        "\
# test/tight

## Permissions
- Only: `pure`

## Behavior

### `clamp_pos(x: i64) -> i64`
- When `x < 0`, returns `result == 0`
- When `x >= 0`, returns `result == x`
",
        "pub fn clamp_pos(x: i64) -> i64 { if x < 0 { 0 } else { x } }\n",
    );

    let mut opts = no_cache_opts();
    opts.mutation = true;
    opts.min_mutation = Some(100);
    let tight_report = verify_paths(&[tight_spec], &opts).unwrap();
    assert!(
        tight_report.passed,
        "tight spec should kill all non-equivalent mutants: {:?}",
        tight_report.diagnostics
    );
    let tight_metric = tight_report.summary.mutation_completeness.unwrap();
    assert!(tight_metric.total >= 1);
    assert_eq!(tight_metric.count, tight_metric.total);
    assert_eq!(tight_report.diagnostics, Vec::new());
    tight_report.validate().expect("valid report");

    // Weak spec: `Returns result >= 2` refutes stub `0`, while leaving `x >= 1` -> `x > 1` surviving at x == 1!
    let weak_spec = write_pair(
        &dir,
        "weak",
        "\
# test/weak

## Permissions
- Only: `pure`

## Behavior

### `nonneg_bump(x: i64) -> i64`
- Given `x > -100 and x < 100`
- Returns `result >= 2`
",
        "\
pub fn nonneg_bump(x: i64) -> i64 {
    if x >= 1 {
        x + 2
    } else {
        2
    }
}
",
    );

    let mut warn_opts = no_cache_opts();
    warn_opts.mutation = true;
    let warn_report = verify_paths(std::slice::from_ref(&weak_spec), &warn_opts).unwrap();
    assert!(
        warn_report.passed,
        "without --min-mutation, surviving mutants emit warnings only: {:?}",
        warn_report.diagnostics
    );
    let weak_metric = warn_report.summary.mutation_completeness.unwrap();
    assert!(weak_metric.count < weak_metric.total);
    let surviving_diag = warn_report
        .diagnostics
        .iter()
        .find(|d| d.stage == "mutation" && d.severity == Severity::Warning)
        .expect("expected surviving mutant warning");
    let witness = surviving_diag
        .witness
        .as_ref()
        .expect("expected distinguishing mutation witness");
    assert_eq!(witness.kind.as_deref(), Some("mutation"));
    assert!(witness.contains_key("x"));
    warn_report.validate().expect("valid warning report");

    // With --min-mutation 100, fails cleanly at stage "mutation".
    let mut strict_opts = no_cache_opts();
    strict_opts.min_mutation = Some(100);
    let fail_report = verify_paths(&[weak_spec], &strict_opts).unwrap();
    assert!(!fail_report.passed);
    assert_eq!(fail_report.stage, "mutation");
    assert!(
        fail_report
            .diagnostics
            .iter()
            .any(|d| d.stage == "mutation" && d.severity == Severity::Error)
    );
    fail_report.validate().expect("valid failing report");
}

#[test]
fn mutation_filters_equivalent_mutants_and_obeys_spec_section_12_concrete_kill_note() {
    let dir = TempDir::new().unwrap();
    let rs = "pub fn double_odd(n: i64) -> i64 { (n + n) | 1 }\n";

    // 1. Only proof domain `Given n == 0` and concrete row `n = 0 -> 1`:
    //    `(n + n) | 1` and `(n - n) | 1` agree on BOTH proof domain and all concrete cases => equivalent (filtered).
    let equiv_spec = write_pair(
        &dir,
        "equiv_only",
        "\
# test/equiv_only

## Permissions
- Only: `pure`

## Limits
- Overflow: bv

## Behavior

### `double_odd(n: i64) -> i64`
- Given `n == 0`
- Returns `result == 1`

| n | returns |
| --- | --- |
| 0 | 1 |
",
        rs,
    );

    let mut opts = no_cache_opts();
    opts.mutation = true;
    let equiv_report = verify_paths(&[equiv_spec], &opts).unwrap();
    assert!(
        equiv_report.passed,
        "unexpected failure: {:?}",
        equiv_report.diagnostics
    );
    assert_eq!(
        equiv_report.summary.mutation_completeness,
        Some(CompletenessMetric { count: 0, total: 0 })
    );
    assert_eq!(equiv_report.diagnostics, Vec::new());
    equiv_report.validate().expect("valid report");

    // 2. SPEC.md §12 mutation note:
    //    With `Given n == 0`, `(n + n) | 1` and `(n - n) | 1` agree for proofs,
    //    but an example row with `n = 1` and expected return `3` still distinguishes them
    //    and MUST count as a kill (count = 1, total = 1)!
    let note_spec = write_pair(
        &dir,
        "spec_note",
        "\
# test/spec_note

## Permissions
- Only: `pure`

## Limits
- Overflow: bv

## Behavior

### `double_odd(n: i64) -> i64`
- Given `n == 0`
- Returns `result == 1`

| n | returns |
| --- | --- |
| 1 | 3 |
",
        rs,
    );

    let note_report = verify_paths(&[note_spec], &opts).unwrap();
    assert!(
        note_report.passed,
        "unexpected failure: {:?}",
        note_report.diagnostics
    );
    assert_eq!(
        note_report.summary.mutation_completeness,
        Some(CompletenessMetric { count: 1, total: 1 })
    );
    assert_eq!(note_report.diagnostics, Vec::new());
    note_report.validate().expect("valid report");
}

#[test]
fn expect_failure_supports_coverage_and_mutation_stages() {
    let dir = TempDir::new().unwrap();

    let cov_ef = write_pair(
        &dir,
        "ef_cov",
        "\
# test/ef_cov

## Permissions
- Only: `pure`

## Behavior

### `clamp_pos(x: i64) -> i64`
- When `x < 0`, returns `result == 0`
- When `x >= 0`, returns `result == x`

| x | returns |
| --- | --- |
| -1 | 0 |

## Expect Failure
- Stage: `coverage`
- Contains: `below required minimum`
",
        "pub fn clamp_pos(x: i64) -> i64 { if x < 0 { 0 } else { x } }\n",
    );

    let mut cov_opts = no_cache_opts();
    cov_opts.min_coverage = Some(100);
    let cov_report = verify_paths(&[cov_ef], &cov_opts).unwrap();
    assert!(
        cov_report.passed,
        "expected Expect Failure(coverage) to pass: {:?}",
        cov_report.diagnostics
    );
    cov_report.validate().expect("valid report");

    let mut_ef = write_pair(
        &dir,
        "ef_mut",
        "\
# test/ef_mut

## Permissions
- Only: `pure`

## Behavior

### `nonneg_bump(x: i64) -> i64`
- Given `x > -100 and x < 100`
- Returns `result >= 2`

## Expect Failure
- Stage: `mutation`
- Contains: `below required minimum`
",
        "pub fn nonneg_bump(x: i64) -> i64 { if x >= 1 { x + 2 } else { 2 } }\n",
    );

    let mut mut_opts = no_cache_opts();
    mut_opts.min_mutation = Some(100);
    let mut_report = verify_paths(&[mut_ef], &mut_opts).unwrap();
    assert!(
        mut_report.passed,
        "expected Expect Failure(mutation) to pass: {:?}",
        mut_report.diagnostics
    );
    mut_report.validate().expect("valid report");
}
