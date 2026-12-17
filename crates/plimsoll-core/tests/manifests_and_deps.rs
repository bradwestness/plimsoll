//! End-to-end integration tests for monotonic `_crate.rs.v.md` / `_mod.rs.v.md` manifests,
//! crate-level `#![no_std]` / `#![forbid(unsafe_code)]`, and `## Dependencies` (`Cargo.toml`/`Cargo.lock`) auditing.

use std::path::Path;

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use tempfile::TempDir;

fn verify_dir(dir: &Path) -> plimsoll_core::spec::VerifyReport {
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(dir.join(".cache")),
            ..Z3Config::default()
        },
        check_only: false,
        ..VerifyOptions::default()
    };
    verify_paths(&[dir.to_path_buf()], &opts).expect("verify")
}

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(path, content).expect("write");
}

#[test]
fn enforces_monotonic_permission_inheritance_and_narrowing() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
    );
    write(&dir.path().join("src/lib.rs"), "pub mod sub;\n");
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# demo/crate\n\n## Permissions\n- Only: `clock, db`\n\n## Limits\n- Overflow: checked\n- Panic: forbid\n",
    );
    write(
        &dir.path().join("src/sub/_mod.rs.v.md"),
        "# demo/sub\n\n## Permissions\n- Only: `clock`\n",
    );
    write(
        &dir.path().join("src/sub/leaf.rs.v.md"),
        "# demo/sub/leaf\n\n## Behavior\n\n### `inc(x: u32) -> Option<u32>`\n\n- Returns `true`\n",
    );
    write(
        &dir.path().join("src/sub/leaf.rs"),
        "pub fn inc(x: u32) -> Option<u32> { x.checked_add(1) }\n",
    );

    // Narrowing `clock, db` -> `clock` -> omitted leaf inherits `clock` and passes.
    let ok = verify_dir(dir.path());
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // Leaf attempting to widen to `fs` must fail monotonically at `parse`.
    write(
        &dir.path().join("src/sub/leaf.rs.v.md"),
        "# demo/sub/leaf\n\n## Permissions\n- Allow: `fs`\n\n## Behavior\n\n### `inc(x: u32) -> Option<u32>`\n\n- Returns `true`\n",
    );
    let widened = verify_dir(dir.path());
    assert!(!widened.passed);
    assert_eq!(widened.stage, "parse");
    assert!(
        widened
            .diagnostics
            .iter()
            .any(|d| d.message.contains("monotonic permission violation")),
        "got: {:?}",
        widened.diagnostics
    );

    // Omitting `## Permissions` on leaf while violating inherited pure/clock ceiling with `std::fs` fails `capabilities`.
    write(
        &dir.path().join("src/sub/leaf.rs.v.md"),
        "# demo/sub/leaf\n\n## Behavior\n\n### `inc(x: u32) -> Option<u32>`\n\n- Returns `true`\n",
    );
    write(
        &dir.path().join("src/sub/leaf.rs"),
        "pub fn inc(x: u32) -> Option<u32> { let _ = std::fs::read(\"x\"); x.checked_add(1) }\n",
    );
    let cap_fail = verify_dir(dir.path());
    assert!(!cap_fail.passed);
    assert_eq!(cap_fail.stage, "capabilities");
}

#[test]
fn enforces_monotonic_limits_for_panic_overflow_and_pointer_width() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# demo/limits\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n- Panic: forbid\n- Pointer width: portable\n",
    );
    write(
        &dir.path().join("leaf.rs"),
        "pub fn id(x: u32) -> u32 { x }\n",
    );

    for (label, limit_line) in [
        ("weakens Panic: allow", "- Panic: allow"),
        ("weakens Overflow: unbounded", "- Overflow: unbounded"),
        ("weakens Pointer width: 64", "- Pointer width: 64"),
    ] {
        write(
            &dir.path().join("leaf.rs.v.md"),
            &format!(
                "# demo/leaf\n\n## Limits\n{limit_line}\n\n## Behavior\n\n### `id(x: u32) -> u32`\n\n- Returns `result == x`\n"
            ),
        );
        let report = verify_dir(dir.path());
        assert!(!report.passed, "case `{label}` unexpectedly passed");
        assert_eq!(
            report.stage, "parse",
            "case `{label}` failed at wrong stage: {:?}",
            report.diagnostics
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("monotonic limit violation")),
            "case `{label}` diags: {:?}",
            report.diagnostics
        );
    }

    // Inheriting limits when omitted passes cleanly.
    write(
        &dir.path().join("leaf.rs.v.md"),
        "# demo/leaf\n\n## Behavior\n\n### `id(x: u32) -> u32`\n\n- Returns `result == x`\n",
    );
    let inherited = verify_dir(dir.path());
    assert!(inherited.passed, "diags: {:?}", inherited.diagnostics);
}

#[test]
fn enforces_crate_no_std_and_forbid_unsafe_including_workspace_lints() {
    let ws = TempDir::new().expect("temp dir");
    write(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core\"]\n\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
    );
    let core = ws.path().join("crates/core");
    write(
        &core.join("Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[lints]\nworkspace = true\n",
    );
    write(
        &core.join("_crate.rs.v.md"),
        "# demo/core\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Only: `none`\n",
    );
    write(&core.join("src/lib.rs"), "#![no_std]\n");

    // Passes via `#![no_std]` + inherited workspace `unsafe_code = "forbid"`.
    let ok = verify_dir(&core);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // Removing `#![no_std]` fails capabilities stage.
    write(&core.join("src/lib.rs"), "// missing no_std\n");
    let no_std_fail = verify_dir(&core);
    assert!(!no_std_fail.passed);
    assert_eq!(no_std_fail.stage, "capabilities");
    assert!(
        no_std_fail
            .diagnostics
            .iter()
            .any(|d| d.message.contains("#![no_std]")),
        "got: {:?}",
        no_std_fail.diagnostics
    );

    // Removing workspace lint inheritance without `#![forbid(unsafe_code)]` fails capabilities stage.
    write(
        &core.join("Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
    );
    write(&core.join("src/lib.rs"), "#![no_std]\n");
    let unsafe_fail = verify_dir(&core);
    assert!(!unsafe_fail.passed);
    assert_eq!(unsafe_fail.stage, "capabilities");
    assert!(
        unsafe_fail
            .diagnostics
            .iter()
            .any(|d| d.message.contains("forbid(unsafe_code)")),
        "got: {:?}",
        unsafe_fail.diagnostics
    );

    // Adding `#![forbid(unsafe_code)]` directly in `src/lib.rs` satisfies the check.
    write(
        &core.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    let direct_ok = verify_dir(&core);
    assert!(direct_ok.passed, "diags: {:?}", direct_ok.diagnostics);
}

#[test]
fn audits_cargo_toml_and_cargo_lock_dependency_ceilings() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# demo/deps\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Only: `none`\n",
    );
    // `[dev-dependencies]` are excluded from runtime dependency ceilings.
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dev-dependencies]\nplimsoll = \"0.1\"\n",
    );
    let zero_dep_ok = verify_dir(dir.path());
    assert!(zero_dep_ok.passed, "diags: {:?}", zero_dep_ok.diagnostics);

    // Adding a runtime dependency (including renamed `package = ...`) must fail `dependencies`.
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nmy_tls = { package = \"openssl\", version = \"0.10\" }\n",
    );
    let dep_fail = verify_dir(dir.path());
    assert!(!dep_fail.passed);
    assert_eq!(dep_fail.stage, "dependencies");
    assert!(
        dep_fail
            .diagnostics
            .iter()
            .any(|d| d.message.contains("openssl")),
        "got: {:?}",
        dep_fail.diagnostics
    );

    // Transitive `Cargo.lock` audit catches forbidden transitive crate (`wrapper -> helper -> openssl`)
    // and enforces `- Transitive: forbid`.
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# demo/deps\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- `wrapper`: `pure`\n- Deny: `openssl`\n",
    );
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nwrapper = \"1.0\"\n",
    );
    write(
        &dir.path().join("Cargo.lock"),
        "\
[[package]]
name = \"wrapper\"
version = \"1.0.0\"
dependencies = [
 \"helper 0.2.0\",
]

[[package]]
name = \"helper\"
version = \"0.2.0\"
dependencies = [
 \"openssl 0.10.0\",
]

[[package]]
name = \"openssl\"
version = \"0.10.0\"
",
    );
    let trans_fail = verify_dir(dir.path());
    assert!(!trans_fail.passed);
    assert_eq!(trans_fail.stage, "dependencies");
    assert!(
        trans_fail.diagnostics.iter().any(|d| d
            .message
            .contains("transitive runtime dependency 'openssl'")),
        "got: {:?}",
        trans_fail.diagnostics
    );

    // Dependency capability exceeding crate `## Permissions` ceiling fails `dependencies`.
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# demo/deps\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- `wrapper`: `http`\n",
    );
    let cap_exceed = verify_dir(dir.path());
    assert!(!cap_exceed.passed);
    assert_eq!(cap_exceed.stage, "dependencies");
    assert!(
        cap_exceed
            .diagnostics
            .iter()
            .any(|d| d.message.contains("capability 'http'")),
        "got: {:?}",
        cap_exceed.diagnostics
    );
}

#[test]
fn rejects_manifest_file_declaring_behavior_section() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("_mod.rs.v.md"),
        "# demo/bad_manifest\n\n## Behavior\n\n### `f() -> u32`\n\n- Returns `result == 1`\n",
    );
    let report = verify_dir(dir.path());
    assert!(!report.passed);
    assert_eq!(report.stage, "parse");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("manifest file")),
        "got: {:?}",
        report.diagnostics
    );
}

#[test]
fn catches_target_subtable_dotted_rename_and_deny_unsafe_widening() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# demo/hardened\n\n## Permissions\n- Deny: `fs`\n\n## Dependencies\n- Deny: `bad_crate`\n",
    );
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[target.'cfg(unix)'.dependencies.bad-crate]\nversion = \"0.1\"\n",
    );
    let target_dep_fail = verify_dir(dir.path());
    assert!(!target_dep_fail.passed);
    assert_eq!(target_dep_fail.stage, "dependencies");

    // Dotted key rename in `[dependencies]` must also be caught under hyphen/underscore normalization.
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nalias.package = \"bad-crate\"\nalias.version = \"0.1\"\n",
    );
    let dotted_fail = verify_dir(dir.path());
    assert!(!dotted_fail.passed);
    assert_eq!(dotted_fail.stage, "dependencies");

    // Child trying to grant `unsafe` under parent `- Deny: fs` must fail monotonically at `parse`.
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write(
        &dir.path().join("src/leaf.rs.v.md"),
        "# demo/leaf\n\n## Permissions\n- Allow: `unsafe`\n\n## Behavior\n\n### `f() -> u32`\n\n- Returns `result == 1`\n",
    );
    write(&dir.path().join("src/leaf.rs"), "pub fn f() -> u32 { 1 }\n");
    let unsafe_widen = verify_dir(dir.path());
    assert!(!unsafe_widen.passed);
    assert_eq!(unsafe_widen.stage, "parse");
    assert!(
        unsafe_widen
            .diagnostics
            .iter()
            .any(|d| d.message.contains("monotonic permission violation")),
        "got: {:?}",
        unsafe_widen.diagnostics
    );
}
