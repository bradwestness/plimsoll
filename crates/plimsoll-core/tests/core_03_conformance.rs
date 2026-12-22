//! VerifiedMark Core 0.3, Report 0.3, and Rust Profile 0.3 conformance & runtime tests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::{
    ArtifactBinding, EffectivePermissions, EffectivePolicy, OverflowMode, PermissionMode, ToolInfo,
    VerificationEvidence, VerifyReport, VerifySummary, parse_document,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn opts_no_cache() -> VerifyOptions {
    VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    }
}

fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, content).expect("write file");
    path
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::from("sha256:");
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn make_wasm_receipt(spec_digest: &str, ev: VerificationEvidence) -> VerifyReport {
    let mut digests = BTreeMap::new();
    digests.insert("native.wasm.v.md".to_string(), spec_digest.to_string());
    VerifyReport {
        schema_version: "verifiedmark-report/0.3".to_string(),
        profile: "verifiedmark-wasm/0.3".to_string(),
        tool: Some(ToolInfo {
            name: "terrane".to_string(),
            version: "0.5.0".to_string(),
        }),
        passed: true,
        stage: "ok".to_string(),
        message: Some("ok".to_string()),
        summary: VerifySummary::default(),
        diagnostics: Vec::new(),
        reports: None,
        digests: Some(digests),
        evidence: Some(vec![ev]),
        extensions: None,
    }
}

// =========================================================================
// 1. Report 0.3 & Federation `evidence[]` (#42, #50)
// =========================================================================

#[test]
fn report_emits_v03_evidence_and_respects_eligibility() {
    let tmp = TempDir::new().unwrap();
    write_file(tmp.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write_file(
        tmp.path(),
        "Cargo.toml",
        "[package]\nname = \"evdemo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
    );
    write_file(tmp.path(), "src/lib.rs", "#![no_std]\npub mod calc;\n");
    write_file(
        tmp.path(),
        "_crate.rs.v.md",
        "# evdemo\n\n## Permissions\n- Only: `pure`\n",
    );
    let spec = write_file(
        tmp.path(),
        "src/calc.rs.v.md",
        "# evdemo/calc\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n- Panic: forbid\n- Pointer width: portable\n\n## Behavior\n\n### `inc(x: i64) -> i64`\n- Given `x < 100`\n- Returns `result == x + 1`\n",
    );
    write_file(
        tmp.path(),
        "src/calc.rs",
        "pub fn inc(x: i64) -> i64 { x + 1 }\n",
    );

    // Full verification -> eligible == true, checked_inputs includes .rs and _crate.rs.v.md.
    let rep = verify_paths(std::slice::from_ref(&spec), &opts_no_cache()).unwrap();
    assert!(rep.passed, "rep: {rep:?}");
    assert_eq!(rep.schema_version, "verifiedmark-report/0.5");
    assert_eq!(rep.profile, "verifiedmark-rust/0.5");
    assert!(rep.validate().is_ok());
    let ev = rep.evidence.as_ref().expect("evidence[] present");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].core, "verifiedmark-core/0.5");
    assert_eq!(ev[0].profile, "verifiedmark-rust/0.5");
    assert!(ev[0].eligible);
    assert_eq!(ev[0].effective_policy.overflow, OverflowMode::Checked);
    assert_eq!(
        ev[0].effective_policy.permissions.mode,
        PermissionMode::Only
    );
    assert_eq!(
        ev[0].effective_policy.permissions.capabilities,
        vec!["pure".to_string()]
    );
    let limits = ev[0].effective_policy.limits.as_ref().expect("limits");
    assert_eq!(limits.get("Panic").map(String::as_str), Some("forbid"));
    assert_eq!(
        limits.get("Pointer width").map(String::as_str),
        Some("portable")
    );
    assert!(
        ev[0].checked_inputs.keys().any(|k| k.ends_with("calc.rs")),
        "checked_inputs should include calc.rs: {:?}",
        ev[0].checked_inputs
    );
    assert!(
        ev[0]
            .checked_inputs
            .keys()
            .any(|k| k.ends_with("_crate.rs.v.md")),
        "checked_inputs should include ancestor _crate.rs.v.md: {:?}",
        ev[0].checked_inputs
    );

    // Partial check_only run -> eligible == false.
    let check_opts = VerifyOptions {
        check_only: true,
        ..opts_no_cache()
    };
    let check_rep = verify_paths(std::slice::from_ref(&spec), &check_opts).unwrap();
    assert!(check_rep.passed);
    assert!(!check_rep.evidence.as_ref().unwrap()[0].eligible);

    // Filtered single-function run -> eligible == false.
    let mut filter = std::collections::BTreeSet::new();
    filter.insert("inc".to_string());
    let filt_opts = VerifyOptions {
        function_filter: Some(filter),
        ..opts_no_cache()
    };
    let filt_rep = verify_paths(&[spec], &filt_opts).unwrap();
    assert!(filt_rep.passed);
    assert!(!filt_rep.evidence.as_ref().unwrap()[0].eligible);
}

#[test]
fn cross_profile_evidence_enforces_eligibility_policy_checked_inputs_and_artifact() {
    let tmp = TempDir::new().unwrap();
    let foreign_spec = write_file(
        tmp.path(),
        "native.wasm.v.md",
        "# foreign/native\n\n## Permissions\n- Only: `pure`\n",
    );
    let foreign_src = write_file(tmp.path(), "native.trn", "(module native)\n");
    let foreign_art = write_file(tmp.path(), "native.wasm", "\x00asm\x01\x00\x00\x00");
    let consumer = write_file(
        tmp.path(),
        "consumer.rs.v.md",
        "# app/consumer\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n\n## Imports\n- `native` from `native.wasm.v.md` (allow: `pure`)\n\n## Behavior\n\n### `id(x: i64) -> i64`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "consumer.rs",
        "pub fn id(x: i64) -> i64 { x }\n",
    );

    let spec_digest = sha256_prefixed(&std::fs::read(&foreign_spec).unwrap());
    let src_digest = sha256_prefixed(&std::fs::read(&foreign_src).unwrap());
    let art_digest = sha256_prefixed(&std::fs::read(&foreign_art).unwrap());

    let mut checked_inputs = BTreeMap::new();
    checked_inputs.insert("native.trn".to_string(), src_digest);
    let base_ev = VerificationEvidence {
        spec: "native.wasm.v.md".to_string(),
        spec_digest: spec_digest.clone(),
        core: "verifiedmark-core/0.3".to_string(),
        profile: "verifiedmark-wasm/0.3".to_string(),
        effective_policy: EffectivePolicy {
            permissions: EffectivePermissions {
                mode: PermissionMode::Only,
                capabilities: vec!["pure".to_string()],
                denied: Vec::new(),
            },
            overflow: OverflowMode::Checked,
            limits: None,
        },
        checked_inputs,
        artifact: Some(ArtifactBinding {
            path: "native.wasm".to_string(),
            digest: art_digest,
            abi: "wasm-core-v1".to_string(),
        }),
        eligible: true,
    };

    let sidecar = tmp.path().join("native.wasm.v.md.verified.json");
    let write_sidecar = |r: &VerifyReport| {
        std::fs::write(&sidecar, serde_json::to_string_pretty(r).unwrap()).unwrap();
    };

    // Valid receipt passes.
    write_sidecar(&make_wasm_receipt(&spec_digest, base_ev.clone()));
    let ok = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(ok.passed, "expected pass: {ok:?}");

    // 1. Ineligible evidence rejected at dependencies.
    let mut bad = base_ev.clone();
    bad.eligible = false;
    write_sidecar(&make_wasm_receipt(&spec_digest, bad));
    let r = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");

    // 2. Incompatible effective_policy.overflow rejected at dependencies.
    let mut bad = base_ev.clone();
    bad.effective_policy.overflow = OverflowMode::Unbounded;
    write_sidecar(&make_wasm_receipt(&spec_digest, bad));
    let r = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");

    // 3. Widening effective_policy.permissions rejected at dependencies even though spec says pure.
    let mut bad = base_ev.clone();
    bad.effective_policy.permissions.capabilities = vec!["net".to_string()];
    write_sidecar(&make_wasm_receipt(&spec_digest, bad));
    let r = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");

    // 4. Wrong core version rejected at dependencies.
    let mut bad = base_ev.clone();
    bad.core = "verifiedmark-core/0.2".to_string();
    write_sidecar(&make_wasm_receipt(&spec_digest, bad));
    let r = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");

    // 5. Missing evidence array rejected at dependencies.
    let mut no_ev = make_wasm_receipt(&spec_digest, base_ev.clone());
    no_ev.evidence = None;
    write_sidecar(&no_ev);
    let r = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");

    // 6. Stale checked_inputs detected at dependencies.
    write_sidecar(&make_wasm_receipt(&spec_digest, base_ev));
    std::fs::write(&foreign_src, "(module native mutated)\n").unwrap();
    let r = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");
    assert!(r.diagnostics[0].message.contains("checked_inputs"));
    std::fs::write(&foreign_src, "(module native)\n").unwrap();

    // 7. Substituted artifact rejected at dependencies.
    std::fs::write(&foreign_art, "\x00asm\x02\x00\x00\x00").unwrap();
    let r = verify_paths(&[consumer], &opts_no_cache()).unwrap();
    assert!(!r.passed && r.stage == "dependencies", "got: {r:?}");
    assert!(
        r.diagnostics[0]
            .message
            .to_lowercase()
            .contains("artifact digest")
    );
}

// =========================================================================
// 2. #43 1-run fuzz endpoint counts with ## Constants substitution
// =========================================================================

#[test]
fn fuzz_one_run_endpoint_count_checks_constants_and_executes_singleton() {
    // Reject varying 1-run generators across int, bytes, ascii, and buf (including constants).
    let invalid = [
        "# T\n## Behavior\n### `f(x: i64) -> bool`\n#### Fuzz (1 runs, `x`: int(1..=2))\n- `f(x)`\n",
        "# T\n## Behavior\n### `f(b: &[u8]) -> bool`\n#### Fuzz (1 runs, `b`: bytes(0..=4))\n- `f(b)`\n",
        "# T\n## Behavior\n### `f(s: &str) -> bool`\n#### Fuzz (1 runs, `s`: ascii(1..=3))\n- `f(s)`\n",
        "# T\n## Behavior\n### `f(v: &[i64]) -> bool`\n#### Fuzz (1 runs, `v`: buf(1..=1, 7..=MAX))\n- `f(v)`\n## Constants\n- `MAX = 9`\n",
    ];
    for doc in invalid {
        let parsed = parse_document(doc, None);
        assert!(!parsed.passed(), "should reject 1-run varying:\n{doc}");
        assert_eq!(parsed.diagnostics[0].stage, "parse");
    }

    // Accept singleton 1-run with constant declared AFTER ## Behavior, and execute end-to-end!
    let tmp = TempDir::new().unwrap();
    let spec = write_file(
        tmp.path(),
        "single.rs.v.md",
        "# demo/single\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `is_seven(x: i64) -> bool`\n- Returns `result == (x == 7)`\n\n#### Fuzz (1 runs, `x`: int(7..=LIMIT))\n- `is_seven(x) == true`\n\n## Constants\n- `LIMIT = 7`\n",
    );
    write_file(
        tmp.path(),
        "single.rs",
        "pub fn is_seven(x: i64) -> bool { x == 7 }\n",
    );
    let rep = verify_paths(&[spec], &opts_no_cache()).unwrap();
    assert!(rep.passed, "expected singleton 1-run fuzz to pass: {rep:?}");
    assert_eq!(rep.summary.fuzz_runs, 1);
}

// =========================================================================
// 3. #67 Scoped HTTP request counts in #### Scenario:
// =========================================================================

#[test]
fn scenario_scoped_http_counts_cover_cumulative_last_call_timeouts_and_clock() {
    // Parse-time rejection of negative, non-integer, and malformed counts.
    let bad_parse = [
        "# T\n## Permissions\n- Allow: `http`\n## Behavior\n### `f() -> bool`\n#### Scenario: neg\n- When `f()`\n- Then `http GET \"https://a.test/x\" was called -1 times`\n",
        "# T\n## Permissions\n- Allow: `http`\n## Behavior\n### `f() -> bool`\n#### Scenario: alpha\n- When `f()`\n- Then `http GET \"https://a.test/x\" was called two times`\n",
        "# T\n## Permissions\n- Allow: `http`\n## Behavior\n### `f() -> bool`\n#### Scenario: float\n- When `f()`\n- Then `http GET \"https://a.test/x\" was called 1.5 times in last call`\n",
    ];
    for doc in bad_parse {
        let p = parse_document(doc, None);
        assert!(!p.passed(), "expected parse error for:\n{doc}");
        assert_eq!(p.diagnostics[0].stage, "parse");
    }

    let tmp = TempDir::new().unwrap();
    let spec = write_file(
        tmp.path(),
        "retry_http.rs.v.md",
        r#"# demo/retry_http

## Permissions
- Only: `alloc`, `http`, `clock`

## Behavior

### `send_attempts(host: &mut SimHost, attempts: i64) -> i64`

#### Scenario: counts attempts including timeouts and preserves last call across advance_clock
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `http POST "https://pay.test/charge" -> timeout`
- Then `http POST "https://pay.test/charge" was called 0 times`
- When `send_attempts(2)`
- Then `returns == 2`
- Then `http POST "https://pay.test/charge" was called 2 times in last call`
- Then `http POST "https://pay.test/charge" was called 2 times`
- When `advance_clock(30s)`
- Then `http POST "https://pay.test/charge" was called 2 times in last call`
- Given `http POST "https://pay.test/charge" -> 200 'ok'`
- When `send_attempts(1)`
- Then `returns == 1`
- Then `http POST "https://pay.test/charge" was called 1 times in last call`
- Then `http POST "https://pay.test/charge" was called 3 times`
- When `send_attempts(0)`
- Then `http POST "https://pay.test/charge" was called 0 times in last call`
- Then `http POST "https://pay.test/charge" was called 3 times`
"#,
    );
    write_file(
        tmp.path(),
        "retry_http.rs",
        r#"use plimsoll::sim::SimHost;
pub fn send_attempts(host: &mut SimHost, attempts: i64) -> i64 {
    let mut done = 0;
    for _ in 0..attempts {
        let _ = host.http_request("POST", "https://pay.test/charge", b"{}");
        done += 1;
    }
    done
}
"#,
    );
    let rep = verify_paths(&[spec], &opts_no_cache()).unwrap();
    assert!(rep.passed, "expected HTTP count scenario to pass: {rep:?}");
    assert_eq!(rep.scenarios_passed(), 1);

    // `in last call` before any call has run must fail at scenario stage.
    let no_call_spec = write_file(
        tmp.path(),
        "no_call.rs.v.md",
        r#"# demo/no_call

## Permissions
- Only: `alloc`, `http`

## Behavior

### `noop(host: &mut SimHost) -> i64`

#### Scenario: last call before any when
- Then `http POST "https://pay.test/charge" was called 0 times in last call`
"#,
    );
    write_file(
        tmp.path(),
        "no_call.rs",
        "use plimsoll::sim::SimHost;\npub fn noop(_host: &mut SimHost) -> i64 { 0 }\n",
    );
    let rep_nc = verify_paths(&[no_call_spec], &opts_no_cache()).unwrap();
    assert!(!rep_nc.passed);
    assert_eq!(rep_nc.stage, "scenario");
}

// =========================================================================
// 4. #68 Modeled invocation failure assertions (`fails with`)
// =========================================================================

#[test]
fn scenario_fails_with_settles_modeled_faults_and_rejects_disallowed_failures() {
    // Parse-time rejections of malformed `fails with`.
    let bad_parse = [
        "# T\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- When `f()`\n- Then `fails`\n",
        "# T\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- When `f()`\n- Then `fails with`\n",
        "# T\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- When `f()`\n- Then `fails with \"\"`\n",
        "# T\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- When `f()`\n- Then `fails with bare_word`\n",
        "# T\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- When `f()`\n- Then `fails with \"a\" trailing`\n",
    ];
    for doc in bad_parse {
        let p = parse_document(doc, None);
        assert!(!p.passed(), "expected parse error for:\n{doc}");
        assert_eq!(p.diagnostics[0].stage, "parse");
    }

    let tmp = TempDir::new().unwrap();
    let spec = write_file(
        tmp.path(),
        "faults.rs.v.md",
        r#"# demo/faults

## Permissions
- Only: `alloc`, `http`, `db`

## Limits
- Panic: allow

## Behavior

### `charge(host: &mut SimHost, order_id: i64) -> bool`

#### Scenario: modeled failure settles and continues to host checks and next When
- Given `http POST "https://pay.test/charge" -> 503 'retry'`
- When `charge(1)`
- Then `fails with "service_unavailable"`
- Then `http POST "https://pay.test/charge" was called 1 times in last call`
- Then `db["last_order"] == "1"`
- Given `http POST "https://pay.test/charge" -> 200 'ok'`
- When `charge(2)`
- Then `returns == true`
- Then `http POST "https://pay.test/charge" was called 1 times in last call`
- Then `http POST "https://pay.test/charge" was called 2 times`
- Then `db["last_order"] == "2"`

### `soft_err(flag: bool) -> Result<i64, i64>`

#### Scenario: Result::Err remains a typed return value, not a modeled failure
- When `soft_err(false)`
- Then `returns == Err(42)`
"#,
    );
    write_file(
        tmp.path(),
        "faults.rs",
        r#"use plimsoll::sim::SimHost;
pub fn charge(host: &mut SimHost, order_id: i64) -> bool {
    host.db_put("last_order", order_id.to_string().as_bytes());
    let resp = host.http_request("POST", "https://pay.test/charge", b"{}");
    match resp {
        Ok(r) if r.status == 200 => true,
        _ => panic!("service_unavailable"),
    }
}
pub fn soft_err(flag: bool) -> Result<i64, i64> {
    if flag { Ok(1) } else { Err(42) }
}
"#,
    );
    let rep = verify_paths(&[spec], &opts_no_cache()).unwrap();
    assert!(rep.passed, "expected fails with scenario to pass: {rep:?}");
    assert_eq!(rep.scenarios_passed(), 2);

    // Single-quoted fault literal works.
    let sq_spec = write_file(
        tmp.path(),
        "sq_fault.rs.v.md",
        r"# demo/sq_fault

## Permissions
- Only: `pure`

## Limits
- Panic: allow

## Behavior

### `fail_str() -> i64`

#### Scenario: single-quoted fails with
- When `fail_str()`
- Then `fails with 'boom_single'`
",
    );
    write_file(
        tmp.path(),
        "sq_fault.rs",
        "pub fn fail_str() -> i64 { panic!(\"boom_single\") }\n",
    );
    let rep_sq = verify_paths(&[sq_spec], &opts_no_cache()).unwrap();
    assert!(
        rep_sq.passed,
        "single-quoted fails with should pass: {rep_sq:?}"
    );
}

#[test]
fn scenario_fails_with_rejects_unresolved_precondition_err_and_non_string_panics() {
    let tmp = TempDir::new().unwrap();

    // Unresolved HTTP effect (unmocked route) MUST NOT satisfy `fails with`.
    let unmocked_spec = write_file(
        tmp.path(),
        "unmocked.rs.v.md",
        r#"# demo/unmocked

## Permissions
- Only: `alloc`, `http`

## Limits
- Panic: allow

## Behavior

### `call_unmocked(host: &mut SimHost) -> bool`

#### Scenario: unmocked route cannot satisfy fails with
- When `call_unmocked()`
- Then `fails with "service_unavailable"`
"#,
    );
    write_file(
        tmp.path(),
        "unmocked.rs",
        r#"use plimsoll::sim::SimHost;
pub fn call_unmocked(host: &mut SimHost) -> bool {
    let _ = host.http_request("GET", "https://missing.test/x", b"");
    panic!("service_unavailable");
}
"#,
    );
    let rep_unmocked = verify_paths(&[unmocked_spec], &opts_no_cache()).unwrap();
    assert!(!rep_unmocked.passed);
    assert_eq!(rep_unmocked.stage, "scenario");
    assert!(
        rep_unmocked.diagnostics[0]
            .message
            .contains("unresolved effect"),
        "got: {:?}",
        rep_unmocked.diagnostics
    );

    // Violated `- Given` precondition MUST NOT satisfy `fails with`.
    let precond_spec = write_file(
        tmp.path(),
        "precond.rs.v.md",
        r#"# demo/precond

## Permissions
- Only: `pure`

## Limits
- Panic: allow

## Behavior

### `positive_only(x: i64) -> i64`
- Given `x > 0`
- Returns `result == x`

#### Scenario: violated precondition cannot satisfy fails with
- When `positive_only(-1)`
- Then `fails with "bad_input"`
"#,
    );
    write_file(
        tmp.path(),
        "precond.rs",
        "pub fn positive_only(x: i64) -> i64 { if x <= 0 { panic!(\"bad_input\"); } x }\n",
    );
    let rep_pre = verify_paths(&[precond_spec], &opts_no_cache()).unwrap();
    assert!(!rep_pre.passed);
    assert_eq!(rep_pre.stage, "scenario");
    assert!(
        rep_pre.diagnostics[0]
            .message
            .contains("violated precondition"),
        "got: {:?}",
        rep_pre.diagnostics
    );
}

#[test]
fn scenario_fails_with_rejects_err_return_and_non_string_panics() {
    let tmp = TempDir::new().unwrap();

    // Returning Result::Err does NOT satisfy `fails with`.
    let err_ret_spec = write_file(
        tmp.path(),
        "err_ret.rs.v.md",
        r#"# demo/err_ret

## Permissions
- Only: `pure`

## Behavior

### `soft_err() -> Result<i64, i64>`

#### Scenario: Result::Err must not satisfy fails with
- When `soft_err()`
- Then `fails with "boom"`
"#,
    );
    write_file(
        tmp.path(),
        "err_ret.rs",
        "pub fn soft_err() -> Result<i64, i64> { Err(99) }\n",
    );
    let rep_err = verify_paths(&[err_ret_spec], &opts_no_cache()).unwrap();
    assert!(!rep_err.passed);
    assert_eq!(rep_err.stage, "scenario");

    // Non-string panic cannot satisfy `fails with`.
    let non_str_spec = write_file(
        tmp.path(),
        "non_str_panic.rs.v.md",
        r#"# demo/non_str_panic

## Permissions
- Only: `pure`

## Limits
- Panic: allow

## Behavior

### `fail_num() -> i64`

#### Scenario: non-string panic cannot satisfy fails with
- When `fail_num()`
- Then `fails with "non-string panic"`
"#,
    );
    write_file(
        tmp.path(),
        "non_str_panic.rs",
        "pub fn fail_num() -> i64 { std::panic::panic_any(42u32) }\n",
    );
    let rep_ns = verify_paths(&[non_str_spec], &opts_no_cache()).unwrap();
    assert!(!rep_ns.passed);
    assert_eq!(rep_ns.stage, "scenario");
    assert!(rep_ns.diagnostics[0].message.contains("non-string panic"));
}

// =========================================================================
// 5. #70 Immutable `let <ident> = <expr>` in #### Simulate
// =========================================================================

#[test]
fn simulate_let_invokes_once_per_seed_handles_non_copy_and_enforces_parse_rules() {
    // Parse-time rejections.
    let bad_parse = [
        "# T\n## Behavior\n### `f() -> i64`\n#### Simulate (2 seeds)\n- `let result = f()`\n- `result >= 0`\n",
        "# T\n## Behavior\n### `f() -> i64`\n#### Simulate (2 seeds)\n- `let a = f()`\n- `let a = f()`\n- `a >= 0`\n",
        "# T\n## Behavior\n### `f() -> i64`\n#### Simulate (2 seeds)\n- `let a = f()`\n- Given `clock = \"2026-01-01T00:00:00Z\"`\n- `a >= 0`\n",
        "# T\n## Behavior\n### `f() -> i64`\n#### Simulate (2 seeds)\n- `let a = f()`\n",
    ];
    for doc in bad_parse {
        let p = parse_document(doc, None);
        assert!(!p.passed(), "expected parse error for:\n{doc}");
        assert_eq!(p.diagnostics[0].stage, "parse");
    }

    // Runtime test proving `let` invokes the stateful callee ONCE per seed,
    // supports non-Copy String values reused across multiple properties, and
    // preserves lexical order with a second explicit call incrementing state to 2.
    let tmp = TempDir::new().unwrap();
    let spec = write_file(
        tmp.path(),
        "sim_let.rs.v.md",
        r#"# demo/sim_let

## Permissions
- Only: `alloc`, `db`, `rng`

## Behavior

### `tick_tag(host: &mut SimHost) -> String`

#### Simulate (6 seeds, seed_start: 100)
- Given `db["count"] = "0"`
- `let first = tick_tag()`
- `first == "call-1"`
- `first != "call-2"`
- `get_count() == 1`
- `let second = tick_tag()`
- `second == "call-2"`
- `get_count() == 2`

### `get_count(host: &SimHost) -> i64`

#### Scenario: reads initial zero count and stored value
- When `get_count()`
- Then `returns == 0`
- Given `db["count"] = "3"`
- When `get_count()`
- Then `returns == 3`
"#,
    );
    write_file(
        tmp.path(),
        "sim_let.rs",
        r#"use plimsoll::sim::SimHost;
pub fn tick_tag(host: &mut SimHost) -> String {
    let _ = host.next_u64();
    let cur = get_count(host) + 1;
    host.db_put("count", cur.to_string().as_bytes());
    format!("call-{cur}")
}
pub fn get_count(host: &SimHost) -> i64 {
    host.db_get("count")
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
}
"#,
    );
    let rep = verify_paths(&[spec], &opts_no_cache()).unwrap();
    assert!(rep.passed, "expected simulate let test to pass: {rep:?}");
    assert_eq!(rep.summary.simulations_run, 6);
}

// =========================================================================
// 6. #45 Explicit multi-receiver Mermaid sequence participants
// =========================================================================

#[test]
fn sequence_explicit_multi_receiver_binding_and_error_stages() {
    // Duplicate alias rejected at parse (even when target matches).
    let dup = "# T\n## Permissions\n- Only: `pure`\n## Sequence: dup\n```mermaid\nsequenceDiagram\n    participant A as demo/a\n    participant A as demo/a\n    A->>A: f()\n```\n";
    let parsed_dup = parse_document(dup, None);
    assert!(!parsed_dup.passed());
    assert_eq!(parsed_dup.diagnostics[0].stage, "parse");

    // Multi-receiver sequence across two workspace modules with unbound external caller & nested returns.
    let tmp = TempDir::new().unwrap();
    write_file(tmp.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write_file(
        tmp.path(),
        "billing/ledger.rs.v.md",
        "# billing/ledger\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `record(order_id: i64) -> bool`\n- Returns `result == (order_id > 0)`\n",
    );
    write_file(
        tmp.path(),
        "billing/ledger.rs",
        "pub fn record(order_id: i64) -> bool { order_id > 0 }\n",
    );
    let gateway_spec = write_file(
        tmp.path(),
        "checkout/gateway.rs.v.md",
        r"# checkout/gateway

## Permissions
- Only: `pure`

## Behavior

### `dispatch(order_id: i64) -> bool`
- Returns `result == (order_id > 0)`

## Sequence: Multi-receiver checkout
```mermaid
sequenceDiagram
    actor Customer as External Buyer
    participant Gateway as checkout/gateway
    participant Ledger as billing/ledger
    Customer->>Gateway: dispatch(7)
    Gateway->>Ledger: record(7)
    Ledger-->>Gateway: true
    Gateway-->>Customer: true
```
",
    );
    write_file(
        tmp.path(),
        "checkout/gateway.rs",
        "pub fn dispatch(order_id: i64) -> bool { order_id > 0 }\n",
    );
    let rep_ok = verify_paths(&[gateway_spec], &opts_no_cache()).unwrap();
    assert!(
        rep_ok.passed,
        "multi-receiver sequence should pass: {rep_ok:?}"
    );
}

#[test]
fn sequence_rejects_ambiguous_stem_at_dependencies() {
    let amb_tmp = TempDir::new().unwrap();
    write_file(amb_tmp.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write_file(
        amb_tmp.path(),
        "a/shared.rs.v.md",
        "# team_a/shared\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `ping() -> bool`\n- Returns `result == true`\n",
    );
    write_file(
        amb_tmp.path(),
        "a/shared.rs",
        "pub fn ping() -> bool { true }\n",
    );
    write_file(
        amb_tmp.path(),
        "b/shared.rs.v.md",
        "# team_b/shared\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `ping() -> bool`\n- Returns `result == true`\n",
    );
    write_file(
        amb_tmp.path(),
        "b/shared.rs",
        "pub fn ping() -> bool { true }\n",
    );
    let amb_caller = write_file(
        amb_tmp.path(),
        "caller.rs.v.md",
        r"# app/caller

## Permissions
- Only: `pure`

## Behavior
### `ok() -> bool`
- Returns `result == true`

## Sequence: ambiguous stem
```mermaid
sequenceDiagram
    participant Client
    participant Svc as shared
    Client->>Svc: ping()
    Svc-->>Client: true
```
",
    );
    write_file(
        amb_tmp.path(),
        "caller.rs",
        "pub fn ok() -> bool { true }\n",
    );
    let rep_amb = verify_paths(&[amb_caller], &opts_no_cache()).unwrap();
    assert!(!rep_amb.passed);
    assert_eq!(rep_amb.stage, "dependencies");
    assert!(
        rep_amb.diagnostics[0].message.contains("ambiguously"),
        "got: {:?}",
        rep_amb.diagnostics
    );
}
