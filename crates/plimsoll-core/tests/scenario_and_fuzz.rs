//! End-to-end integration tests for Stage 8 (`#### Scenario:` against `SimHost` and bounded `#### Fuzz`).

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::VerifyReport;
use tempfile::TempDir;

fn run_pair(spec_md: &str, impl_rs: &str) -> VerifyReport {
    let dir = TempDir::new().expect("temp dir");
    let spec_path = dir.path().join("module.rs.v.md");
    let impl_path = dir.path().join("module.rs");
    std::fs::write(&spec_path, spec_md).expect("write spec");
    std::fs::write(&impl_path, impl_rs).expect("write impl");
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(dir.path().join(".cache")),
            ..Z3Config::default()
        },
        check_only: false,
    };
    verify_paths(&[spec_path], &opts).expect("verify")
}

#[test]
fn executes_multistep_stateful_scenario_with_sim_host() {
    let spec = r#"# shop/orders

## Permissions
- Allow: `db`, `fs`, `http`, `clock`, `io`, `rng`

## Behavior

### `pay_order(host: &mut SimHost, order_id: &str) -> String`

#### Scenario: paying an unpaid order persists paid=true, advances clock, and rejects double-pay
- Given `seed = 42`
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["order:ord1"] = '{"id":"ord1","cents":2500,"paid":false}'`
- Given `db["audit:ord1"] is absent`
- Given `fs["config/currency.txt"] = "USD"`
- Given `fs["tmp/lock"] is absent`
- Given `http POST "https://pay.test/charge" -> 200 '{"ok":true}'`
- Given `http GET "https://fraud.test/check" -> timeout`
- When `pay_order("ord1")`
- Then `returns contains '"paid":true'`
- Then `stdout == "charged ord1 USD\n"`
- Then `stdout contains "ord1"`
- Then `db["order:ord1"] == '{"id":"ord1","cents":2500,"paid":true}'`
- Then `fs["receipts/ord1.txt"] == "paid@1767225600000"`
- Then `fs["tmp/lock"] is absent`
- Then `http POST "https://pay.test/charge" was called`
- Then `http POST "https://pay.test/charge" was called with '{"order":"ord1","currency":"USD"}'`
- Then `http GET "https://fraud.test/check" was called`
- Then `http DELETE "https://pay.test/refund" was not called`
- When `advance_clock(6m)`
- When `pay_order("ord1")`
- Then `returns == "already paid@1767225960000"`
- Then `stdout == "skip ord1\n"`
- Then `db["audit:ord1"] is absent`

#### Scenario: second scenario starts from isolated virtual host state
- Given `db["order:ord1"] is absent`
- Given `fs["receipts/ord1.txt"] is absent`
- When `pay_order("ord1")`
- Then `returns == "not found"`
- Then `http POST "https://pay.test/charge" was not called`
"#;

    let imp = r#"use plimsoll::sim::SimHost;

pub fn pay_order(host: &mut SimHost, order_id: &str) -> String {
    let key = format!("order:{order_id}");
    let Some(raw) = host.db_get(&key) else {
        return "not found".to_string();
    };
    let text = String::from_utf8_lossy(raw).into_owned();
    if text.contains("\"paid\":true") {
        host.write_stdout(&format!("skip {order_id}\n"));
        return format!("already paid@{}", host.now_millis());
    }
    let currency = host
        .fs_read("config/currency.txt")
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "ERR".to_string());
    let _ = host.http_request("GET", "https://fraud.test/check", b"");
    let body = format!("{{\"order\":\"{order_id}\",\"currency\":\"{currency}\"}}");
    let resp = host
        .http_request("POST", "https://pay.test/charge", body.as_bytes())
        .expect("charge");
    if resp.status == 200 {
        let updated = text.replace("\"paid\":false", "\"paid\":true");
        host.db_put(&key, updated.as_bytes());
        host.fs_write(
            &format!("receipts/{order_id}.txt"),
            format!("paid@{}", host.now_millis()).as_bytes(),
        );
        host.write_stdout(&format!("charged {order_id} {currency}\n"));
        return updated;
    }
    "failed".to_string()
}
"#;

    let report = run_pair(spec, imp);
    assert!(report.passed, "diags: {:?}", report.diagnostics);
    assert_eq!(report.summary.scenarios_passed, 2);
}

#[test]
fn executes_zero_dependency_local_host_trait_scenario() {
    let spec = r#"# sessions/cache

## Permissions
- Allow: `db`, `http`, `clock`, `io`

## Behavior

### `check_token(host: &mut impl SessionHost, token: &str) -> String`

#### Scenario: zero-dep trait host bridges seamlessly to SimHost
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["tok:abc"] = "1767225900000"`
- Given `http GET "https://auth.test/ping" -> 200 "pong"`
- When `check_token("abc")`
- Then `returns == "valid"`
- Then `stdout contains "abc"`
- Then `http GET "https://auth.test/ping" was called`
- When `advance_clock(6m)`
- When `check_token("abc")`
- Then `returns == "expired"`
- Then `db["tok:abc"] is absent`
"#;

    let imp = r#"pub trait SessionHost {
    fn now_millis(&self) -> i64;
    fn db_get(&self, key: &str) -> Option<&[u8]>;
    fn db_delete(&mut self, key: &str);
    fn write_stdout(&mut self, text: &str);
    fn http_request(&mut self, method: &str, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String>;
}

pub fn check_token(host: &mut impl SessionHost, token: &str) -> String {
    let key = format!("tok:{token}");
    let Some(raw) = host.db_get(&key) else {
        return "missing".to_string();
    };
    let exp: i64 = String::from_utf8_lossy(raw).parse().unwrap_or(0);
    if host.now_millis() >= exp {
        host.db_delete(&key);
        return "expired".to_string();
    }
    let _ = host.http_request("GET", "https://auth.test/ping", b"");
    host.write_stdout(&format!("ok:{token}\n"));
    "valid".to_string()
}
"#;

    let report = run_pair(spec, imp);
    assert!(report.passed, "diags: {:?}", report.diagnostics);
    assert_eq!(report.summary.scenarios_passed, 1);
}

#[test]
fn executes_bounded_seeded_fuzz_generators_and_roundtrips() {
    let spec = r"# crypto/xor

## Permissions
- Only: `pure`

## Behavior

### `xor_bytes(data: &[u8], key: u8) -> Vec<u8>`

#### Fuzz (40 runs, `data`: bytes(0..=32), `key`: int(1..=255))
- `xor_bytes(&xor_bytes(data, key), key) == data`
- `len(result) == len(data)`

### `echo_ascii(text: &str, flag: bool) -> String`

#### Fuzz (25 runs, `text`: ascii(0..=24), `flag`: bool)
- `len(result) == len(text)`
- `flag or not flag`

### `sum_i64(nums: &[i64]) -> i64`

#### Fuzz (20 runs, `nums`: buf(0..=16, -50..=50))
- `result >= -800 and result <= 800`
- `not result == 9999`
";

    let imp = r"pub fn xor_bytes(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|b| b ^ key).collect()
}

pub fn echo_ascii(text: &str, flag: bool) -> String {
    let _ = flag;
    text.to_string()
}

pub fn sum_i64(nums: &[i64]) -> i64 {
    nums.iter().copied().sum()
}
";

    let report = run_pair(spec, imp);
    assert!(report.passed, "diags: {:?}", report.diagnostics);
    assert_eq!(report.summary.fuzz_runs_passed, 85);
}

#[test]
fn fuzz_refutation_reports_deterministic_seed_and_witness() {
    let spec = r"# test/buggy_fuzz

## Permissions
- Only: `pure`

## Behavior

### `buggy_cap(x: u32) -> u32`

#### Fuzz (30 runs, `x`: int(0..=100))
- `result <= 99`
";
    let imp = "pub fn buggy_cap(x: u32) -> u32 { x }";

    let first = run_pair(spec, imp);
    let second = run_pair(spec, imp);
    assert!(!first.passed);
    assert_eq!(first.stage, "scenario");
    assert_eq!(first.diagnostics.len(), 1);
    let diag = &first.diagnostics[0];
    let witness = diag.witness.as_ref().expect("concrete witness");
    // Run index 1 (seed 2) always covers the upper endpoint `hi = 100`.
    assert_eq!(witness.get("seed").map(String::as_str), Some("2"));
    assert_eq!(witness.get("x").map(String::as_str), Some("100"));
    assert_eq!(first.diagnostics[0].witness, second.diagnostics[0].witness);
}

#[test]
fn fuzz_and_scenario_capture_panics_and_support_expect_failure() {
    let fuzz_panic_spec = r"# test/fuzz_panic

## Permissions
- Only: `pure`

## Behavior

### `boom(x: i64) -> i64`

#### Fuzz (10 runs, `x`: int(0..=10))
- `boom(x) >= 0`
";
    let fuzz_panic_imp = "pub fn boom(x: i64) -> i64 { if x == 10 { panic!(\"kaboom\"); } x }";
    let report = run_pair(fuzz_panic_spec, fuzz_panic_imp);
    assert!(!report.passed);
    assert_eq!(report.stage, "scenario");
    let d = &report.diagnostics[0];
    assert!(d.message.contains("kaboom"), "got: {}", d.message);
    assert_eq!(
        d.witness
            .as_ref()
            .and_then(|w| w.get("seed"))
            .map(String::as_str),
        Some("2")
    );

    let expect_fail_spec = r#"# test/scenario_expect_fail

## Permissions
- Allow: `db`

## Behavior

### `noop(host: &mut SimHost) -> String`

#### Scenario: deliberately fails db check
- When `noop()`
- Then `db["missing"] == "expected"`

## Expect Failure
- Stage: `scenario`
- Contains: `db["missing"]`
"#;
    let expect_fail_imp = "use plimsoll::sim::SimHost;\npub fn noop(host: &mut SimHost) -> String { let _ = host; String::new() }";
    let expected = run_pair(expect_fail_spec, expect_fail_imp);
    assert!(expected.passed, "diags: {:?}", expected.diagnostics);
}

#[test]
fn rejects_invalid_scenario_and_fuzz_specifications_fail_closed() {
    let cases = [
        (
            "inverted fuzz int range",
            "# t/a\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i64) -> i64`\n#### Fuzz (5 runs, `x`: int(10..=5))\n- `f(x) == x`\n",
            "pub fn f(x: i64) -> i64 { x }",
            "scenario",
        ),
        (
            "excessive fuzz bytes length",
            "# t/a\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(b: &[u8]) -> usize`\n#### Fuzz (5 runs, `b`: bytes(0..=5000))\n- `f(b) >= 0`\n",
            "pub fn f(b: &[u8]) -> usize { b.len() }",
            "scenario",
        ),
        (
            "fuzz int range overflowing u8 parameter",
            "# t/a\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: u8) -> u8`\n#### Fuzz (5 runs, `x`: int(0..=300))\n- `f(x) == x`\n",
            "pub fn f(x: u8) -> u8 { x }",
            "scenario",
        ),
        (
            "Then returns before any When step",
            "# t/a\n## Permissions\n- Only: `pure`\n## Behavior\n### `f() -> u32`\n#### Scenario: bad order\n- Then `returns == 1`\n",
            "pub fn f() -> u32 { 1 }",
            "scenario",
        ),
        (
            "invalid RFC3339 clock in Scenario",
            "# t/a\n## Permissions\n- Allow: `clock`\n## Behavior\n### `f(host: &mut SimHost) -> i64`\n#### Scenario: bad clock\n- Given `clock = \"2026-02-29T00:00:00Z\"`\n- When `f()`\n",
            "use plimsoll::sim::SimHost;\npub fn f(host: &mut SimHost) -> i64 { host.now_millis() }",
            "scenario",
        ),
        (
            "unknown When callee",
            "# t/a\n## Permissions\n- Only: `pure`\n## Behavior\n### `f() -> u32`\n#### Scenario: bad callee\n- When `ghost()`\n",
            "pub fn f() -> u32 { 1 }",
            "scenario",
        ),
        (
            "malformed Fuzz generator syntax at parse stage",
            "# t/a\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i64) -> i64`\n#### Fuzz (5 runs, bogus_entry)\n- `f(x) == x`\n",
            "pub fn f(x: i64) -> i64 { x }",
            "parse",
        ),
    ];

    for (label, spec, imp, expected_stage) in cases {
        let report = run_pair(spec, imp);
        assert!(!report.passed, "case `{label}` unexpectedly passed");
        assert_eq!(
            report.stage, expected_stage,
            "case `{label}` failed at wrong stage: {:?}",
            report.diagnostics
        );
    }
}

#[test]
fn sim_host_and_embedded_runtime_rfc3339_parity() {
    let mut host = plimsoll::sim::SimHost::new(7);
    let ms = host
        .set_clock_rfc3339("2026-01-01T00:00:00Z")
        .expect("parse");
    assert_eq!(ms, 1_767_225_600_000);
    assert_eq!(
        host.advance_duration("6m").expect("advance"),
        1_767_225_960_000
    );
}

#[test]
fn executes_multiseed_simulate_with_prestate_and_local_host_trait() {
    let spec = r#"# broker/sim

## Permissions
- Allow: `db`, `clock`, `rng`, `io`

## Behavior

### `run_trial(host: &mut impl SimTrialHost, rounds: u32) -> u32`

#### Simulate (25 seeds, seed_start: 100)
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["quota"] = "10"`
- `run_trial(5) == 5`
- `run_trial(3) >= 3`
"#;

    let imp = r#"pub trait SimTrialHost {
    fn now_millis(&self) -> i64;
    fn next_u64(&mut self) -> u64;
    fn db_get(&self, key: &str) -> Option<&[u8]>;
    fn db_put(&mut self, key: &str, value: &[u8]);
    fn write_stdout(&mut self, text: &str);
}

pub fn run_trial(host: &mut impl SimTrialHost, rounds: u32) -> u32 {
    let base: u64 = host
        .db_get("quota")
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut done = 0u32;
    for _ in 0..rounds {
        let roll = host.next_u64() % (base.max(1));
        host.write_stdout(&format!("{}:{roll}\n", host.now_millis()));
        host.db_put("last", roll.to_string().as_bytes());
        done += 1;
    }
    done
}
"#;

    let report = run_pair(spec, imp);
    assert!(report.passed, "diags: {:?}", report.diagnostics);
    assert_eq!(report.summary.simulate_seeds_passed, 25);
}

#[test]
fn simulate_reports_failing_seed_and_catches_replay_nondeterminism() {
    // 1. Deterministic failure on a specific seed reports exact witness["seed"].
    let seed_fail_spec = r"# test/sim_fail

## Permissions
- Allow: `rng`

## Behavior

### `draw_mod(host: &mut SimHost) -> u64`

#### Simulate (50 seeds, seed_start: 10)
- `draw_mod() != 0`
";
    let seed_fail_imp = "\
use plimsoll::sim::SimHost;
pub fn draw_mod(host: &mut SimHost) -> u64 {
    host.next_u64() % 5
}
";
    let fail = run_pair(seed_fail_spec, seed_fail_imp);
    assert!(!fail.passed);
    assert_eq!(fail.stage, "simulate");
    let failing_seed = fail.diagnostics[0]
        .witness
        .as_ref()
        .and_then(|w| w.get("seed"))
        .cloned()
        .expect("failing seed witness");
    let seed_num: u64 = failing_seed.parse().expect("numeric seed");
    assert!(
        (10..60).contains(&seed_num),
        "seed out of range: {seed_num}"
    );

    // 2. Replay determinism gate catches non-deterministic state even when the property itself
    // passes on both runs of `seed_start`.
    let nondet_spec = r"# test/sim_nondet

## Permissions
- Allow: `rng`

## Behavior

### `nondet_counter() -> u64`

#### Simulate (5 seeds, seed_start: 7)
- `nondet_counter() >= 0`
";
    let nondet_imp = "\
use std::sync::atomic::{AtomicU64, Ordering};
static COUNTER: AtomicU64 = AtomicU64::new(0);
pub fn nondet_counter() -> u64 {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}
";
    let nondet = run_pair(nondet_spec, nondet_imp);
    assert!(!nondet.passed);
    assert_eq!(nondet.stage, "simulate");
    assert!(
        nondet.diagnostics[0]
            .message
            .contains("replay determinism violation on seed 7"),
        "got: {:?}",
        nondet.diagnostics
    );
    assert_eq!(
        nondet.diagnostics[0]
            .witness
            .as_ref()
            .and_then(|w| w.get("seed"))
            .map(String::as_str),
        Some("7")
    );

    // 3. `## Expect Failure` matches `stage = "simulate"`.
    let expect_spec = r"# test/sim_expect

## Permissions
- Allow: `rng`

## Behavior

### `always_bad(host: &mut SimHost) -> bool`

#### Simulate (3 seeds, seed_start: 1)
- `always_bad() == true`

## Expect Failure
- Stage: `simulate`
- Contains: `seed 1`
";
    let expect_imp = "use plimsoll::sim::SimHost;\npub fn always_bad(host: &mut SimHost) -> bool { let _ = host.next_u64(); false }";
    let exp = run_pair(expect_spec, expect_imp);
    assert!(exp.passed, "diags: {:?}", exp.diagnostics);
}
