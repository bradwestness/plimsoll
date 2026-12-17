//! CLI integration tests for `cargo plimsoll setup`.

use std::process::Command;

fn cargo_plimsoll_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cargo-plimsoll")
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
        serde_json::json!("verifiedmark-report/0.1")
    );
    assert_eq!(parsed["passed"], serde_json::json!(false));
    assert_eq!(parsed["stage"], serde_json::json!("proof"));
}
