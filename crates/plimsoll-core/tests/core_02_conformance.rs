//! Integration tests for VerifiedMark Core 0.2 conformance:
//! - `## Expect Failure` vs inconclusive Z3 verdicts and `Stage: parse` (§11.2)
//! - `## Tests` execution, signature validation, and production export exclusion (§11.1)
//! - `## Topology` closed-world dependency, capability, and cycle checks (§9.3)
//! - `## Sequence` / `#### Sequence` participant binding, ambiguity, returns, and stdout notes (§9.2)
//! - Report `digests` emission and cross-profile `## Imports` receipts (`<spec>.verified.json` & `--attestations`) (§10.4)

use std::collections::BTreeMap;
use std::path::Path;

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::{Diagnostic, ToolInfo, VerifyReport, VerifySummary};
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

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::from("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn write_file(dir: &Path, rel: &str, content: &str) -> std::path::PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, content).unwrap();
    path
}

// =========================================================================
// 1. `## Expect Failure` vs inconclusive solver & `Stage: parse` (Core §11.2)
// =========================================================================

#[test]
fn expect_failure_handles_matching_wrong_unexpected_pass_parse_and_inconclusive() {
    let tmp = TempDir::new().unwrap();

    // (a) Matching stage (`proof`) with `Contains` passes.
    let spec_match = write_file(
        tmp.path(),
        "ef_match.rs.v.md",
        "# t/ef_match\n\n## Permissions\n- Only: `pure`\n\n## Expect Failure\n- Stage: `proof`\n- Contains: `broken`\n\n## Behavior\n### `broken(x: i32) -> i32`\n- Returns `result > x`\n",
    );
    write_file(
        tmp.path(),
        "ef_match.rs",
        "pub fn broken(x: i32) -> i32 { x }\n",
    );
    let rep = verify_paths(&[spec_match], &opts_no_cache()).unwrap();
    assert!(rep.passed, "matching Expect Failure should pass: {rep:?}");
    assert!(rep.validate().is_ok());

    // (b) Wrong stage (`export` when actual failure is `proof`) fails.
    let spec_wrong = write_file(
        tmp.path(),
        "ef_wrong.rs.v.md",
        "# t/ef_wrong\n\n## Permissions\n- Only: `pure`\n\n## Expect Failure\n- Stage: `export`\n\n## Behavior\n### `broken(x: i32) -> i32`\n- Returns `result > x`\n",
    );
    write_file(
        tmp.path(),
        "ef_wrong.rs",
        "pub fn broken(x: i32) -> i32 { x }\n",
    );
    let rep_wrong = verify_paths(&[spec_wrong], &opts_no_cache()).unwrap();
    assert!(!rep_wrong.passed, "wrong Expect Failure stage must fail");

    // (c) Unexpected pass fails.
    let spec_pass = write_file(
        tmp.path(),
        "ef_pass.rs.v.md",
        "# t/ef_pass\n\n## Permissions\n- Only: `pure`\n\n## Expect Failure\n- Stage: `proof`\n\n## Behavior\n### `ok_fn(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "ef_pass.rs",
        "pub fn ok_fn(x: i32) -> i32 { x }\n",
    );
    let rep_pass = verify_paths(&[spec_pass], &opts_no_cache()).unwrap();
    assert!(!rep_pass.passed, "unexpected pass must fail Expect Failure");

    // (d) `Stage: parse` is evaluated even when `parse_document` returns `spec: None`.
    let spec_parse_ok = write_file(
        tmp.path(),
        "ef_parse_ok.rs.v.md",
        "# t/ef_parse_ok\n\n## Expect Failure\n- Stage: `parse`\n- Contains: `overflow`\n\n## Limits\n- Overflow: bogus_mode\n",
    );
    let rep_parse_ok = verify_paths(&[spec_parse_ok], &opts_no_cache()).unwrap();
    assert!(
        rep_parse_ok.passed,
        "Expect Failure at Stage: parse should pass on matching parse error: {rep_parse_ok:?}"
    );

    let spec_parse_wrong_contains = write_file(
        tmp.path(),
        "ef_parse_mismatch.rs.v.md",
        "# t/ef_parse_mismatch\n\n## Expect Failure\n- Stage: `parse`\n- Contains: `nonexistent_needle`\n\n## Limits\n- Overflow: bogus_mode\n",
    );
    let rep_parse_bad = verify_paths(&[spec_parse_wrong_contains], &opts_no_cache()).unwrap();
    assert!(
        !rep_parse_bad.passed,
        "Expect Failure at Stage: parse with non-matching Contains must fail"
    );

    // (e) Inconclusive solver verdict (`unknown` / `timeout`) MUST NEVER satisfy `## Expect Failure`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for verdict in ["unknown", "timeout"] {
            let fake_z3 = tmp.path().join(format!("fake_z3_{verdict}.sh"));
            std::fs::write(&fake_z3, format!("#!/bin/sh\necho {verdict}\n")).unwrap();
            let mut perms = std::fs::metadata(&fake_z3).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&fake_z3, perms).unwrap();

            let spec_inc = write_file(
                tmp.path(),
                &format!("ef_inc_{verdict}.rs.v.md"),
                "# t/ef_inc\n\n## Permissions\n- Only: `pure`\n\n## Expect Failure\n- Stage: `proof`\n\n## Behavior\n### `check(x: i32) -> i32`\n- Returns `result == x`\n",
            );
            write_file(
                tmp.path(),
                &format!("ef_inc_{verdict}.rs"),
                "pub fn check(x: i32) -> i32 { x }\n",
            );
            let opts = VerifyOptions {
                z3: Z3Config {
                    binary: fake_z3,
                    cache_dir: None,
                    timeout_secs: 5,
                },
                ..VerifyOptions::default()
            };
            let rep_inc = verify_paths(&[spec_inc], &opts).unwrap();
            assert!(
                !rep_inc.passed,
                "inconclusive Z3 '{verdict}' MUST NOT satisfy Expect Failure: {rep_inc:?}"
            );
            assert!(
                rep_inc.diagnostics[0].message.contains("inconclusive"),
                "expected inconclusive diagnostic message, got: {:?}",
                rep_inc.diagnostics
            );
            assert_eq!(rep_inc.diagnostics[0].code.as_deref(), Some("inconclusive"));
        }
    }
}

// =========================================================================
// 2. `## Tests` execution & production export exclusion (Core §11.1)
// =========================================================================

#[test]
fn tests_section_executes_valid_tests_catches_failures_and_enforces_exclusion() {
    let tmp = TempDir::new().unwrap();

    // (a) Passing zero-arg `-> bool` (private `fn`) and `-> ()` (`pub fn`) tests.
    let ok_spec = write_file(
        tmp.path(),
        "math_tests.rs.v.md",
        "# tests/math\n\n## Permissions\n- Only: `pure`\n\n## Tests\n\n### `test_add() -> bool`\n\n### `test_unit() -> unit`\n",
    );
    write_file(
        tmp.path(),
        "math_tests.rs",
        "fn test_add() -> bool { 2 + 2 == 4 }\npub fn test_unit() { assert_eq!(3 * 3, 9); }\n",
    );
    let rep_ok = verify_paths(&[ok_spec], &opts_no_cache()).unwrap();
    assert!(rep_ok.passed, "passing ## Tests should succeed: {rep_ok:?}");
    assert_eq!(rep_ok.scenarios_passed(), 2);

    // (b) Failing `-> bool` (returns false) and panicking `-> ()` report `stage: "scenario"`.
    let fail_spec = write_file(
        tmp.path(),
        "fail_tests.rs.v.md",
        "# tests/fail\n\n## Permissions\n- Only: `pure`\n\n## Tests\n\n### `test_false() -> bool`\n\n### `test_panic() -> ()`\n",
    );
    write_file(
        tmp.path(),
        "fail_tests.rs",
        "fn test_false() -> bool { false }\nfn test_panic() { panic!(\"boom\"); }\n",
    );
    let rep_fail = verify_paths(&[fail_spec], &opts_no_cache()).unwrap();
    assert!(!rep_fail.passed);
    assert_eq!(rep_fail.stage, "scenario");
    assert!(rep_fail.diagnostics.iter().any(|d| {
        d.stage == "scenario"
            && d.target.as_deref() == Some("test_false")
            && d.message.contains("returned false")
    }));
    assert!(rep_fail.diagnostics.iter().any(|d| {
        d.stage == "scenario"
            && d.target.as_deref() == Some("test_panic")
            && d.message.contains("boom")
    }));

    // (c) Invalid test signatures (parameters or non-bool/unit return) fail at `stage: "export"`.
    let bad_sig_spec = write_file(
        tmp.path(),
        "bad_sig_tests.rs.v.md",
        "# tests/bad_sig\n\n## Permissions\n- Only: `pure`\n\n## Tests\n\n### `test_arg(x: i32) -> bool`\n\n### `test_int() -> i32`\n",
    );
    write_file(
        tmp.path(),
        "bad_sig_tests.rs",
        "fn test_arg(x: i32) -> bool { x > 0 }\nfn test_int() -> i32 { 42 }\n",
    );
    let rep_sig = verify_paths(&[bad_sig_spec], &opts_no_cache()).unwrap();
    assert!(!rep_sig.passed);
    assert_eq!(rep_sig.stage, "export");

    // (d) Production `## Behavior` cannot `## Imports` a `## Tests` spec.
    let prod_spec = write_file(
        tmp.path(),
        "prod.rs.v.md",
        "# prod/mod\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `t` from `math_tests.rs.v.md`\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(tmp.path(), "prod.rs", "pub fn id(x: i32) -> i32 { x }\n");
    let rep_prod = verify_paths(&[prod_spec], &opts_no_cache()).unwrap();
    assert!(!rep_prod.passed);
    assert_eq!(rep_prod.stage, "dependencies");
    assert!(rep_prod.diagnostics[0].message.contains("## Tests"));

    // (e) `## Tests` module exposed via `pub mod` in a Cargo library crate fails at `stage: "export"`.
    let crate_dir = tmp.path().join("pkg");
    write_file(
        &crate_dir,
        "Cargo.toml",
        "[package]\nname = \"demo_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(&crate_dir, "src/lib.rs", "pub mod leaked_tests;\n");
    let leaked_spec = write_file(
        &crate_dir,
        "src/leaked_tests.rs.v.md",
        "# demo_pkg/leaked_tests\n\n## Permissions\n- Only: `pure`\n\n## Tests\n### `test_ok() -> bool`\n",
    );
    write_file(
        &crate_dir,
        "src/leaked_tests.rs",
        "pub fn test_ok() -> bool { true }\n",
    );
    let rep_leaked = verify_paths(&[leaked_spec], &opts_no_cache()).unwrap();
    assert!(!rep_leaked.passed);
    assert_eq!(rep_leaked.stage, "export");
    assert!(
        rep_leaked.diagnostics[0]
            .message
            .contains("excluded from production")
    );
}

// =========================================================================
// 3. `## Topology` verification (Core §9.3 & §12 stage 2)
// =========================================================================

#[test]
fn topology_checks_parity_forbidden_capabilities_and_cycles() {
    let tmp = TempDir::new().unwrap();

    write_file(
        tmp.path(),
        "helper.rs.v.md",
        "# app/helper\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `inc(x: i32) -> i32`\n- Given `x < 1000`\n- Returns `result == x + 1`\n",
    );
    write_file(
        tmp.path(),
        "helper.rs",
        "pub fn inc(x: i32) -> i32 { x + 1 }\n",
    );

    // (a) Valid topology matching `## Imports`.
    let valid_spec = write_file(
        tmp.path(),
        "caller.rs.v.md",
        "# app/caller\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `helper` from `helper.rs.v.md`\n\n## Topology\n```mermaid\nflowchart LR\n    caller -->|pure| helper\n```\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(tmp.path(), "caller.rs", "pub fn id(x: i32) -> i32 { x }\n");
    let rep_ok = verify_paths(&[valid_spec], &opts_no_cache()).unwrap();
    assert!(rep_ok.passed, "valid topology should pass: {rep_ok:?}");

    // (b) Missing edge for declared `## Imports` fails at `stage: "dependencies"`.
    let missing_spec = write_file(
        tmp.path(),
        "missing_edge.rs.v.md",
        "# app/missing_edge\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `helper` from `helper.rs.v.md`\n\n## Topology\n```mermaid\nflowchart LR\n```\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "missing_edge.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );
    let rep_missing = verify_paths(&[missing_spec], &opts_no_cache()).unwrap();
    assert!(!rep_missing.passed);
    assert_eq!(rep_missing.stage, "dependencies");
    assert!(rep_missing.diagnostics[0].message.contains("missing"));

    // (c) Forbidden capability on edge fails at `stage: "dependencies"`.
    let cap_spec = write_file(
        tmp.path(),
        "forbid_cap.rs.v.md",
        "# app/forbid_cap\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `helper` from `helper.rs.v.md`\n\n## Topology\n```mermaid\nflowchart LR\n    forbid_cap -->|io| helper\n```\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "forbid_cap.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );
    let rep_cap = verify_paths(&[cap_spec], &opts_no_cache()).unwrap();
    assert!(!rep_cap.passed);
    assert_eq!(rep_cap.stage, "dependencies");
    assert!(
        rep_cap.diagnostics[0]
            .message
            .contains("forbidden capability")
    );

    // (d) Cycle in topology fails at `stage: "dependencies"`.
    let cyc_spec = write_file(
        tmp.path(),
        "cycle_topo.rs.v.md",
        "# app/cycle_topo\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `helper` from `helper.rs.v.md`\n\n## Topology\n```mermaid\nflowchart LR\n    cycle_topo -->|pure| helper\n    helper -->|pure| cycle_topo\n```\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "cycle_topo.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );
    let rep_cyc = verify_paths(&[cyc_spec], &opts_no_cache()).unwrap();
    assert!(!rep_cyc.passed);
    assert_eq!(rep_cyc.stage, "dependencies");
    assert!(rep_cyc.diagnostics[0].message.contains("cyclic"));
}

// =========================================================================
// 4. `## Sequence` verification (Core §9.2)
// =========================================================================

#[test]
fn sequence_verifies_returns_and_stdout_notes() {
    let tmp = TempDir::new().unwrap();

    // (a) Valid sequence with wildcard `_` and `Note ...: stdout "..."`.
    let ok_spec = write_file(
        tmp.path(),
        "orders.rs.v.md",
        r#"# Orders/Lifecycle

## Permissions
- Only: `alloc`, `io`

## Behavior

### `greet(host: &mut SimHost, code: i32) -> i32`

| code | returns |
| --- | --- |
| 1 | 2 |

## Sequence: happy path
- Seed: 7
```mermaid
sequenceDiagram
    participant Client
    participant Orders
    Client->>Orders: greet(1)
    Orders-->>Client: 2
    Note right of Orders: stdout "code=1\n"
    Client->>Orders: greet(5)
    Orders-->>Client: _
```
"#,
    );
    write_file(
        tmp.path(),
        "orders.rs",
        r#"use plimsoll::sim::SimHost;
pub fn greet(host: &mut SimHost, code: i32) -> i32 {
    host.write_stdout(&format!("code={code}\n"));
    code + 1
}
"#,
    );
    let rep_ok = verify_paths(&[ok_spec], &opts_no_cache()).unwrap();
    assert!(rep_ok.passed, "valid sequence should pass: {rep_ok:?}");

    // (b) Wrong return value fails at `stage: "scenario"`.
    let bad_ret_spec = write_file(
        tmp.path(),
        "orders_bad_ret.rs.v.md",
        r"# Orders/BadRet

## Permissions
- Only: `pure`

## Behavior

### `double(x: i32) -> i32`
- Given `-1000 <= x <= 1000`
- Returns `result == x * 2`

## Sequence: wrong return
```mermaid
sequenceDiagram
    participant Client
    participant Orders
    Client->>Orders: double(4)
    Orders-->>Client: 9
```
",
    );
    write_file(
        tmp.path(),
        "orders_bad_ret.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\n",
    );
    let rep_bad = verify_paths(&[bad_ret_spec], &opts_no_cache()).unwrap();
    assert!(!rep_bad.passed);
    assert_eq!(rep_bad.stage, "scenario");
    assert!(rep_bad.diagnostics[0].message.contains("return mismatch"));
}

#[test]
fn sequence_rejects_ambiguous_participants_and_supports_enum_variants() {
    let tmp = TempDir::new().unwrap();

    // (a) Unqualified enum variants in sequence calls & return values work cleanly.
    let enum_spec = write_file(
        tmp.path(),
        "lifecycle.rs.v.md",
        r"# Orders/Lifecycle

## Permissions
- Only: `pure`

## Behavior

### `step_order(state: OrderState, event: OrderEvent) -> TransitionResult`

| state | event | returns |
| --- | --- | --- |
| OrderState::Pending | OrderEvent::Authorize | TransitionResult::Applied(OrderState::Authorized) |

## Sequence: enum path
```mermaid
sequenceDiagram
    participant Client
    participant Orders
    Client->>Orders: step_order(Pending, Authorize)
    Orders-->>Client: Applied(Authorized)
```
",
    );
    write_file(
        tmp.path(),
        "lifecycle.rs",
        r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderState { Pending, Authorized }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderEvent { Authorize }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionResult { Applied(OrderState) }
pub fn step_order(_state: OrderState, _event: OrderEvent) -> TransitionResult {
    TransitionResult::Applied(OrderState::Authorized)
}
",
    );
    let rep_enum = verify_paths(&[enum_spec], &opts_no_cache()).unwrap();
    assert!(rep_enum.passed, "enum sequence should pass: {rep_enum:?}");

    // (b) Multi-receiver sequence with unbound receiver fails at `dependencies` (Core 0.3 #45).
    write_file(
        tmp.path(),
        "other_calc.rs.v.md",
        "# calc/other\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `compute(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "other_calc.rs",
        "pub fn compute(x: i32) -> i32 { x }\n",
    );
    let ambig_spec = write_file(
        tmp.path(),
        "local_calc.rs.v.md",
        r"# calc/local

## Permissions
- Only: `pure`

## Imports
- `other` from `other_calc.rs.v.md`

## Behavior
### `compute(x: i32) -> i32`
- Returns `result == x`

## Sequence: unbound multi-receiver
```mermaid
sequenceDiagram
    participant Client
    participant Local as calc/local
    participant Mystery
    Client->>Local: compute(1)
    Local-->>Client: 1
    Client->>Mystery: compute(2)
    Mystery-->>Client: 2
```
",
    );
    write_file(
        tmp.path(),
        "local_calc.rs",
        "pub fn compute(x: i32) -> i32 { x }\n",
    );
    let rep_ambig = verify_paths(&[ambig_spec], &opts_no_cache()).unwrap();
    assert!(!rep_ambig.passed);
    assert_eq!(rep_ambig.stage, "dependencies");
    assert!(rep_ambig.diagnostics[0].message.contains("explicit"));
}

// =========================================================================
// 5. Report `digests` & cross-profile `## Imports` receipts (Core §10.4)
// =========================================================================

fn make_foreign_receipt(profile: &str, passed: bool, spec_key: &str, digest: &str) -> VerifyReport {
    use plimsoll_core::spec::{
        EffectivePermissions, EffectivePolicy, OverflowMode, PermissionMode, VerificationEvidence,
    };
    let mut digests = BTreeMap::new();
    digests.insert(spec_key.to_string(), digest.to_string());
    VerifyReport {
        schema_version: "verifiedmark-report/0.3".to_string(),
        profile: profile.to_string(),
        tool: Some(ToolInfo {
            name: "foreign-verifier".to_string(),
            version: "0.3.0".to_string(),
        }),
        passed,
        stage: if passed {
            "ok".to_string()
        } else {
            "proof".to_string()
        },
        message: Some("foreign verification".to_string()),
        summary: VerifySummary::default(),
        diagnostics: if passed {
            Vec::new()
        } else {
            vec![Diagnostic::error("proof", "foreign proof failed")]
        },
        reports: None,
        digests: Some(digests),
        evidence: Some(vec![VerificationEvidence {
            spec: spec_key.to_string(),
            spec_digest: digest.to_string(),
            core: "verifiedmark-core/0.3".to_string(),
            profile: profile.to_string(),
            effective_policy: EffectivePolicy {
                permissions: EffectivePermissions {
                    mode: PermissionMode::Only,
                    capabilities: vec!["pure".to_string()],
                    denied: Vec::new(),
                },
                overflow: OverflowMode::Checked,
                limits: None,
            },
            checked_inputs: BTreeMap::new(),
            artifact: None,
            eligible: passed,
        }]),
        extensions: None,
    }
}

#[test]
fn report_emits_digests_and_validates_cross_profile_receipts() {
    let tmp = TempDir::new().unwrap();

    let simple_spec = write_file(
        tmp.path(),
        "simple.rs.v.md",
        "# demo/simple\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(tmp.path(), "simple.rs", "pub fn id(x: i32) -> i32 { x }\n");
    let rep = verify_paths(std::slice::from_ref(&simple_spec), &opts_no_cache()).unwrap();
    assert!(rep.passed);
    assert!(rep.validate().is_ok());
    let expected_digest = sha256_prefixed(&std::fs::read(&simple_spec).unwrap());
    let digests = rep.digests.as_ref().expect("digests must be populated");
    assert!(
        digests.values().any(|v| v == &expected_digest),
        "expected digest {expected_digest} in {digests:?}"
    );

    let foreign_cs = write_file(
        tmp.path(),
        "pricing.cs.v.md",
        "# foreign/pricing\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `calc(x: int) -> int`\n- Returns `result == x`\n",
    );
    let consumer = write_file(
        tmp.path(),
        "consumer.rs.v.md",
        "# app/consumer\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `pricing` from `pricing.cs.v.md` (allow: `pure`)\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "consumer.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );

    let rep_missing = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!rep_missing.passed);
    assert_eq!(rep_missing.stage, "dependencies");

    let cs_digest = sha256_prefixed(&std::fs::read(&foreign_cs).unwrap());
    let sidecar_path = tmp.path().join("pricing.cs.v.md.verified.json");
    let valid_receipt = make_foreign_receipt(
        "verifiedmark-dotnet/0.3",
        true,
        "pricing.cs.v.md",
        &cs_digest,
    );
    std::fs::write(
        &sidecar_path,
        serde_json::to_string_pretty(&valid_receipt).unwrap(),
    )
    .unwrap();
    let rep_sidecar = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(
        rep_sidecar.passed,
        "valid sidecar receipt should pass: {rep_sidecar:?}"
    );

    std::fs::remove_file(&sidecar_path).unwrap();
    let att_file = tmp.path().join("receipts.json");
    let att_json = serde_json::json!([{ "spec": "pricing.cs.v.md", "report": valid_receipt }]);
    std::fs::write(&att_file, serde_json::to_string_pretty(&att_json).unwrap()).unwrap();
    let opts_att = VerifyOptions {
        attestations_path: Some(att_file),
        ..opts_no_cache()
    };
    let rep_att = verify_paths(&[consumer], &opts_att).unwrap();
    assert!(
        rep_att.passed,
        "valid --attestations receipt should pass: {rep_att:?}"
    );
}

#[test]
fn cross_profile_receipts_reject_stale_wrong_profile_and_failing_reports() {
    let tmp = TempDir::new().unwrap();
    let foreign_cs = write_file(
        tmp.path(),
        "pricing.cs.v.md",
        "# foreign/pricing\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `calc(x: int) -> int`\n- Returns `result == x`\n",
    );
    let consumer = write_file(
        tmp.path(),
        "consumer.rs.v.md",
        "# app/consumer\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `pricing` from `pricing.cs.v.md` (allow: `pure`)\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "consumer.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );

    let cs_digest = sha256_prefixed(&std::fs::read(&foreign_cs).unwrap());
    let sidecar_path = tmp.path().join("pricing.cs.v.md.verified.json");
    let valid_receipt = make_foreign_receipt(
        "verifiedmark-dotnet/0.3",
        true,
        "pricing.cs.v.md",
        &cs_digest,
    );
    std::fs::write(
        &sidecar_path,
        serde_json::to_string_pretty(&valid_receipt).unwrap(),
    )
    .unwrap();

    std::fs::write(
        &foreign_cs,
        "# foreign/pricing\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `calc(x: int) -> int`\n- Returns `result == x`\n\n",
    )
    .unwrap();
    let rep_stale = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!rep_stale.passed);
    assert_eq!(rep_stale.stage, "dependencies");
    assert!(rep_stale.diagnostics[0].message.contains("digest mismatch"));

    std::fs::write(
        &foreign_cs,
        "# foreign/pricing\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `calc(x: int) -> int`\n- Returns `result == x`\n",
    )
    .unwrap();
    let wrong_prof =
        make_foreign_receipt("verifiedmark-rust/0.3", true, "pricing.cs.v.md", &cs_digest);
    std::fs::write(
        &sidecar_path,
        serde_json::to_string_pretty(&wrong_prof).unwrap(),
    )
    .unwrap();
    let rep_prof = verify_paths(std::slice::from_ref(&consumer), &opts_no_cache()).unwrap();
    assert!(!rep_prof.passed);
    assert_eq!(rep_prof.stage, "dependencies");
    assert!(rep_prof.diagnostics[0].message.contains("profile"));

    let failed_receipt = make_foreign_receipt(
        "verifiedmark-dotnet/0.3",
        false,
        "pricing.cs.v.md",
        &cs_digest,
    );
    std::fs::write(
        &sidecar_path,
        serde_json::to_string_pretty(&failed_receipt).unwrap(),
    )
    .unwrap();
    let rep_failed = verify_paths(&[consumer], &opts_no_cache()).unwrap();
    assert!(!rep_failed.passed);
    assert_eq!(rep_failed.stage, "dependencies");
}

#[test]
fn cross_profile_receipts_reject_capability_widening_and_cycles() {
    let tmp = TempDir::new().unwrap();

    let io_foreign = write_file(
        tmp.path(),
        "io_mod.wasm.v.md",
        "# foreign/io\n\n## Permissions\n- Only: `io`\n",
    );
    let io_digest = sha256_prefixed(&std::fs::read(&io_foreign).unwrap());
    let io_receipt = make_foreign_receipt(
        "verifiedmark-wasm/0.3",
        true,
        "io_mod.wasm.v.md",
        &io_digest,
    );
    std::fs::write(
        tmp.path().join("io_mod.wasm.v.md.verified.json"),
        serde_json::to_string_pretty(&io_receipt).unwrap(),
    )
    .unwrap();
    let pure_consumer = write_file(
        tmp.path(),
        "pure_consumer.rs.v.md",
        "# app/pure_consumer\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `io_mod.wasm.v.md` (allow: `pure`)\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "pure_consumer.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );
    let rep_widen = verify_paths(&[pure_consumer], &opts_no_cache()).unwrap();
    assert!(!rep_widen.passed);
    assert_eq!(rep_widen.stage, "dependencies");

    let cyc_foreign = write_file(
        tmp.path(),
        "cyc_b.cs.v.md",
        "# foreign/cyc_b\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `cyc_a.rs.v.md`\n",
    );
    let cyc_digest = sha256_prefixed(&std::fs::read(&cyc_foreign).unwrap());
    let cyc_receipt = make_foreign_receipt(
        "verifiedmark-dotnet/0.3",
        true,
        "cyc_b.cs.v.md",
        &cyc_digest,
    );
    std::fs::write(
        tmp.path().join("cyc_b.cs.v.md.verified.json"),
        serde_json::to_string_pretty(&cyc_receipt).unwrap(),
    )
    .unwrap();
    let cyc_a = write_file(
        tmp.path(),
        "cyc_a.rs.v.md",
        "# app/cyc_a\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `cyc_b.cs.v.md`\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(tmp.path(), "cyc_a.rs", "pub fn id(x: i32) -> i32 { x }\n");
    let rep_cyc = verify_paths(&[cyc_a], &opts_no_cache()).unwrap();
    assert!(!rep_cyc.passed);
    assert_eq!(rep_cyc.stage, "dependencies");
    assert!(rep_cyc.diagnostics[0].message.contains("cyclic"));
}
