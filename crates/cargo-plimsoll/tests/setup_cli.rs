//! CLI integration tests for `cargo plimsoll setup`.

use std::process::Command;

fn cargo_plimsoll_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cargo-plimsoll")
}

#[test]
fn version_flag_works_both_directly_and_via_cargo_subcommand() {
    let expected = env!("CARGO_PKG_VERSION");
    for args in [&["--version"][..], &["plimsoll", "--version"][..]] {
        let out = Command::new(cargo_plimsoll_bin())
            .args(args)
            .output()
            .expect("run cargo-plimsoll");
        assert!(
            out.status.success(),
            "args {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected),
            "expected version {expected} in stdout for {args:?}, got: {stdout}"
        );
    }
}

#[test]
fn setup_rejects_conflicting_check_and_force_flags() {
    let out = Command::new(cargo_plimsoll_bin())
        .args(["plimsoll", "setup", "--check", "--force"])
        .output()
        .expect("run cargo-plimsoll");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot be used with") || stderr.contains("--force"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn setup_json_fails_closed_when_plimsoll_z3_is_missing() {
    let out = Command::new(cargo_plimsoll_bin())
        .args(["plimsoll", "setup", "--check", "--json"])
        .env("PLIMSOLL_Z3", "/definitely/nonexistent/plimsoll-z3-bin")
        .output()
        .expect("run cargo-plimsoll");
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["success"], serde_json::json!(false));
    assert_eq!(parsed["source"], serde_json::json!("environment_variable"));
    assert_eq!(parsed["pinned_version"], serde_json::json!("5.4.1"));
    assert!(
        parsed["error"]
            .as_str()
            .unwrap_or("")
            .contains("missing file")
    );
}

#[test]
fn verify_json_fails_closed_with_report_when_plimsoll_z3_is_missing() {
    let out = Command::new(cargo_plimsoll_bin())
        .args(["plimsoll", "verify", "--json", "--no-download", "."])
        .env("PLIMSOLL_Z3", "/definitely/nonexistent/plimsoll-z3-bin")
        .output()
        .expect("run cargo-plimsoll");
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(
        parsed["schema_version"],
        serde_json::json!("verifiedmark-report/0.3")
    );
    assert_eq!(parsed["passed"], serde_json::json!(false));
    assert_eq!(parsed["stage"], serde_json::json!("tool"));
}

#[test]
fn verify_cli_accepts_attestations_flag_and_emits_digests() {
    let dir = std::env::temp_dir().join(format!("plimsoll-cli-att-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let foreign = dir.join("foreign.cs.v.md");
    std::fs::write(
        &foreign,
        "# foreign/calc\n\n## Permissions\n- Only: `pure`\n",
    )
    .unwrap();
    let consumer = dir.join("consumer.rs.v.md");
    std::fs::write(
        &consumer,
        "# app/consumer\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `calc` from `foreign.cs.v.md` (allow: `pure`)\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    )
    .unwrap();
    std::fs::write(dir.join("consumer.rs"), "pub fn id(x: i32) -> i32 { x }\n").unwrap();

    // First run without --attestations -> fails closed at `dependencies`.
    let fail_out = Command::new(cargo_plimsoll_bin())
        .args(["plimsoll", "verify", "--json", "--no-cache"])
        .arg(&consumer)
        .output()
        .expect("run cargo-plimsoll");
    assert!(!fail_out.status.success());
    let fail_json: serde_json::Value =
        serde_json::from_slice(&fail_out.stdout).expect("valid JSON");
    assert_eq!(fail_json["stage"], serde_json::json!("dependencies"));

    // Compute exact sha256 via verifiedmark's receipt contract using a blake3 empty-free check or
    // run `cargo plimsoll verify --json` on a sibling spec; here use known sha256 of foreign bytes.
    // Known sha256 of "# foreign/calc\n\n## Permissions\n- Only: `pure`\n" computed via helper:
    let receipts_file = dir.join("receipts.json");
    let foreign_bytes = std::fs::read(&foreign).unwrap();
    let foreign_digest = sha256_hex_for_test(&foreign_bytes);
    let receipts = serde_json::json!([{
        "spec": "foreign.cs.v.md",
        "report": {
            "schema_version": "verifiedmark-report/0.3",
            "profile": "verifiedmark-dotnet/0.3",
            "passed": true,
            "stage": "ok",
            "diagnostics": [],
            "digests": { "foreign.cs.v.md": format!("sha256:{foreign_digest}") },
            "evidence": [{
                "spec": "foreign.cs.v.md",
                "spec_digest": format!("sha256:{foreign_digest}"),
                "core": "verifiedmark-core/0.3",
                "profile": "verifiedmark-dotnet/0.3",
                "effective_policy": {
                    "permissions": { "mode": "only", "capabilities": ["pure"] },
                    "overflow": "checked"
                },
                "checked_inputs": {},
                "eligible": true
            }]
        }
    }]);
    std::fs::write(&receipts_file, serde_json::to_string(&receipts).unwrap()).unwrap();

    let ok_out = Command::new(cargo_plimsoll_bin())
        .args([
            "plimsoll",
            "verify",
            "--json",
            "--no-cache",
            "--attestations",
        ])
        .arg(&receipts_file)
        .arg(&consumer)
        .output()
        .expect("run cargo-plimsoll");
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).expect("valid JSON");
    assert!(ok_out.status.success(), "expected pass: {ok_json}");
    assert_eq!(ok_json["passed"], serde_json::json!(true));
    assert!(ok_json["digests"].is_object());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_cli_supports_coverage_and_mutation_flags_and_thresholds() {
    let dir = std::env::temp_dir().join(format!("plimsoll-cli-comp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let spec = dir.join("calc.rs.v.md");
    std::fs::write(
        &spec,
        "\
# app/calc

## Permissions
- Only: `pure`

## Behavior

### `nonneg_bump(x: i64) -> i64`
- Given `x > -100 and x < 100`
- Returns `result >= 0`

| x | returns |
| --- | --- |
| 5 | 6 |
",
    )
    .unwrap();
    std::fs::write(
        dir.join("calc.rs"),
        "pub fn nonneg_bump(x: i64) -> i64 { if x >= 0 { x + 1 } else { -x } }\n",
    )
    .unwrap();

    // Passing run with --coverage and --mutation populates both completeness metrics.
    let ok_out = Command::new(cargo_plimsoll_bin())
        .args([
            "plimsoll",
            "verify",
            "--json",
            "--no-cache",
            "--coverage",
            "--mutation",
        ])
        .arg(&spec)
        .output()
        .expect("run cargo-plimsoll");
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).expect("valid JSON");
    assert!(ok_out.status.success(), "expected pass: {ok_json}");
    assert_eq!(ok_json["passed"], serde_json::json!(true));
    assert_eq!(
        ok_json["summary"]["branch_coverage"],
        serde_json::json!({ "count": 1, "total": 2 })
    );
    assert!(
        ok_json["summary"]["mutation_completeness"]["total"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // --min-coverage 80 fails at stage "coverage".
    let cov_fail = Command::new(cargo_plimsoll_bin())
        .args([
            "plimsoll",
            "verify",
            "--json",
            "--no-cache",
            "--min-coverage",
            "80",
        ])
        .arg(&spec)
        .output()
        .expect("run cargo-plimsoll");
    assert!(!cov_fail.status.success());
    let cov_json: serde_json::Value = serde_json::from_slice(&cov_fail.stdout).expect("valid JSON");
    assert_eq!(cov_json["stage"], serde_json::json!("coverage"));

    // --min-mutation 100 fails at stage "mutation".
    let mut_fail = Command::new(cargo_plimsoll_bin())
        .args([
            "plimsoll",
            "verify",
            "--json",
            "--no-cache",
            "--min-mutation",
            "100",
        ])
        .arg(&spec)
        .output()
        .expect("run cargo-plimsoll");
    assert!(!mut_fail.status.success());
    let mut_json: serde_json::Value = serde_json::from_slice(&mut_fail.stdout).expect("valid JSON");
    assert_eq!(mut_json["stage"], serde_json::json!("mutation"));

    let _ = std::fs::remove_dir_all(&dir);
}

fn sha256_hex_for_test(bytes: &[u8]) -> String {
    // Use Plimsoll's own report digest emission by running check on a temp copy or standard command.
    let tmp = std::env::temp_dir().join(format!("plimsoll-hash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let spec = tmp.join("h.rs.v.md");
    std::fs::write(&spec, bytes).unwrap();
    let out = Command::new(cargo_plimsoll_bin())
        .args(["plimsoll", "check", "--json"])
        .arg(&spec)
        .output()
        .expect("run cargo-plimsoll check");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let _ = std::fs::remove_dir_all(&tmp);
    parsed["digests"]
        .as_object()
        .and_then(|m| m.values().next())
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.strip_prefix("sha256:"))
        .expect("check --json emits sha256 digest")
        .to_string()
}
