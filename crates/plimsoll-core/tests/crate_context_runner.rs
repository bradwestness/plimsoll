//! Executable specs for modules with Cargo crate context.

use std::path::Path;

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::VerifyReport;
use tempfile::TempDir;

fn write(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
    std::fs::write(path, text).expect("write fixture");
}

fn verify(root: &Path, spec: &str) -> VerifyReport {
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(root.join("cache")),
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    verify_paths(&[root.join(spec)], &opts).expect("verify fixture")
}

#[test]
fn executes_scenarios_fuzz_and_simulate_in_the_crate_module_tree() {
    let fixture = TempDir::new().expect("temp dir");
    let workspace = fixture.path();
    write(
        workspace,
        "Cargo.toml",
        "[workspace]\nmembers = [\"station\"]\nresolver = \"2\"\n",
    );
    write(workspace, "README.md", "Fixture station.\n");
    let package = workspace.join("station");
    let root = package.as_path();
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"readings\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [lib]\nname = \"station\"\npath = \"code/root.rs\"\n",
    );
    write(
        root,
        "code/root.rs",
        r#"
#![doc = include_str!("../../README.md")]
#![deny(missing_docs)]
const LIMIT: u8 = 3;
mod logs; pub(crate) const COLUMN: u32 = column!();
"#,
    );
    write(
        root,
        "code/logs/mod.rs",
        "mod policy;\n#[path = \"record.rs\"]\nmod sensor;\n",
    );
    write(
        root,
        "code/logs/policy.rs",
        "pub(super) fn cap(sample: u8) -> u8 { sample.min(crate::LIMIT) }\n",
    );
    write(
        root,
        "code/logs/record.rs",
        r#"
use super::policy;

pub trait Clock {
    fn now_millis(&self) -> i64;
}

pub fn sample(host: &mut impl Clock, raw: u8) -> u8 {
    if host.now_millis() < 0 { 0 } else { policy::cap(raw) }
}

pub fn cap(raw: u8) -> u8 {
    policy::cap(raw)
}

pub fn stable_source() -> bool {
    file!() == "station/code/logs/record.rs" && crate::COLUMN == 42
}
"#,
    );
    write(
        root,
        "code/logs/record.rs.v.md",
        r#"# readings/sensor

## Permissions
- Only: `clock`

## Behavior

### `sample(host: &mut impl Clock, raw: u8) -> u8`

#### Scenario: use the crate limit
- Given `clock = "2026-01-01T00:00:00Z"`
- When `sample(10)`
- Then `returns == 3`

#### Simulate (4 seeds)
- Given `clock = "2026-01-01T00:00:00Z"`
- `sample(10) == 3`

### `cap(raw: u8) -> u8`

#### Fuzz (8 runs, `raw`: int(0..=255))
- `result == raw.min(3)`

### `stable_source() -> bool`

#### Fuzz (1 runs)
- `result == true`
"#,
    );

    let report = verify(root, "code/logs/record.rs.v.md");
    assert!(report.passed, "{:?}", report.diagnostics);
    assert_eq!(report.scenarios_passed(), 1);
    assert_eq!(report.summary.fuzz_runs, 9);
    assert_eq!(report.summary.simulations_run, 4);

    let crate_root = std::fs::read_to_string(root.join("code/root.rs")).expect("read fixture");
    write(root, "code/root.rs", &crate_root.replace("= 3;", "= 2;"));
    let report = verify(root, "code/logs/record.rs.v.md");
    assert_eq!(report.stage, "scenario");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diag| diag.message.contains("use the crate limit"))
    );
}

#[test]
fn uses_cargo_binary_library_edition_metadata_and_default_features() {
    let fixture = TempDir::new().expect("temp dir");
    let root = fixture.path();
    write(
        root,
        "Cargo.toml",
        r#"
[package]
name = "readings"
version = "3.0.0"
autobins = false

[features]
default = ["calibrated"]
calibrated = []

[[bin]]
name = "station"
path = "src/station.rs"
"#,
    );
    write(
        root,
        "src/lib.rs",
        r#"
pub fn gen() -> u8 {
    if cfg!(feature = "calibrated") { env!("CARGO_PKG_VERSION_MAJOR").as_bytes()[0] - b'0' } else { 0 }
}
"#,
    );
    write(root, "src/main.rs", "mod meter;\nfn main() {}\n");
    write(
        root,
        "src/station.rs",
        "extern crate readings;\n#[cfg(any())]\nmod inactive;\npub mod meter;\nfn main() {}\n",
    );
    write(
        root,
        "src/inactive.rs",
        "This file is outside the active Rust module tree.\n",
    );
    write(
        root,
        "src/meter.rs",
        "pub fn cap(raw: u8) -> u8 { raw.min(::readings::gen()) }\n",
    );
    write(
        root,
        "src/meter.rs.v.md",
        r"# readings/meter

## Permissions
- Only: `env`

## Behavior

### `cap(raw: u8) -> u8`

#### Fuzz (8 runs, `raw`: int(0..=255))
- `result == raw.min(3)`
",
    );
    let report = verify(root, "src/meter.rs.v.md");
    assert!(report.passed, "{:?}", report.diagnostics);
    assert_eq!(report.summary.fuzz_runs, 8);
}

#[test]
fn refuses_to_execute_a_reexport_in_place_of_the_checked_file() {
    let fixture = TempDir::new().expect("temp dir");
    let root = fixture.path();
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"readings\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write(
        root,
        "src/lib.rs",
        "#[cfg(any())]\npub mod meter;\npub mod fallback;\npub use fallback as meter;\n",
    );
    write(root, "src/fallback.rs", "pub fn value() -> u8 { 1 }\n");
    write(root, "src/meter.rs", "pub fn value() -> u8 { 42 }\n");
    write(
        root,
        "src/meter.rs.v.md",
        r"# readings/meter

## Permissions
- Only: `pure`

## Behavior

### `value() -> u8`

- Returns `result == 42`

#### Fuzz (1 runs)
- `result == 1`
",
    );
    let report = verify(root, "src/meter.rs.v.md");
    assert_eq!(report.stage, "scenario");
    assert_eq!(report.summary.fuzz_runs, 0);
    assert!(report.diagnostics.iter().any(|diag| {
        diag.message
            .contains("conditional or alternate Rust module declarations")
    }));
}

#[test]
fn checks_capabilities_in_the_sibling_before_executing_it() {
    let fixture = TempDir::new().expect("temp dir");
    let root = fixture.path();
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"readings\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write(root, "src/lib.rs", "pub mod meter;\nmod policy;\n");
    write(
        root,
        "src/meter.rs",
        "pub fn value() -> bool { matches!(crate::policy::value(), true) }\n",
    );
    write(
        root,
        "src/policy.rs",
        "pub fn value() -> bool { matches!(std::env::var_os(\"STATION_CONFIG\"), Some(_)) }\n",
    );
    write(
        root,
        "src/meter.rs.v.md",
        r"# readings/meter

## Permissions
- Only: `pure`

## Behavior

### `value() -> bool`

#### Fuzz (1 runs)
- `result or not result`
",
    );
    let report = verify(root, "src/meter.rs.v.md");
    assert_eq!(report.stage, "scenario");
    assert_eq!(report.summary.fuzz_runs, 0);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diag| diag.message.contains("policy.rs") && diag.message.contains("env"))
    );

    write(root, "src/meter.rs", "pub fn value() -> bool { true }\n");
    let report = verify(root, "src/meter.rs.v.md");
    assert!(report.passed, "{:?}", report.diagnostics);
}

#[test]
fn rejects_checked_exports_selected_by_rust_cfg() {
    let fixture = TempDir::new().expect("temp dir");
    let root = fixture.path();
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"readings\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\ndefault = [\"calibrated\"]\ncalibrated = []\n",
    );
    write(root, "src/lib.rs", "pub mod meter;\n");
    write(
        root,
        "src/meter.rs",
        r#"
#[cfg(feature = "calibrated")]
pub fn value() -> u8 { 1 }
#[cfg(not(feature = "calibrated"))]
pub fn value() -> u8 { 42 }
"#,
    );
    write(
        root,
        "src/meter.rs.v.md",
        r"# readings/meter

## Permissions
- Only: `pure`

## Behavior

### `value() -> u8`

- Returns `result == 42`

#### Fuzz (1 runs)
- `result == 1`
",
    );
    let report = verify(root, "src/meter.rs.v.md");
    assert_eq!(report.stage, "scenario");
    assert_eq!(report.summary.fuzz_runs, 0);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diag| diag.message.contains("conditional Rust items"))
    );
}

#[test]
fn checks_table_rows_after_proof_with_the_declared_seed() {
    let fixture = TempDir::new().expect("temp dir");
    let root = fixture.path();
    write(
        root,
        "limit.rs",
        "pub fn within_limit(value: i64) -> bool { value <= 7 }",
    );
    let markdown = r#"# Limit

## Permissions
- Only: `pure`

## Behavior

### `within_limit(value: i64) -> bool`

- Returns `result == (value <= 7)`

| seed | value | returns |
| --- | --- | --- |
| 524 | 7 | true |
"#;
    write(root, "limit.rs.v.md", markdown);
    let valid = verify(root, "limit.rs.v.md");
    assert!(valid.passed, "{:?}", valid.diagnostics);
    assert_eq!(valid.summary.examples_checked, 1);

    write(
        root,
        "limit.rs.v.md",
        &markdown.replace("| 524 | 7 | true |", "| 524 | 7 | false |"),
    );
    let invalid = verify(root, "limit.rs.v.md");
    assert!(!invalid.passed);
    assert_eq!(invalid.stage, "scenario");
    assert_eq!(invalid.summary.proofs_proved, 1);
    assert_eq!(invalid.summary.examples_checked, 0);
    let witness = invalid.diagnostics[0].witness.as_ref().expect("witness");
    assert_eq!(witness.kind.as_deref(), Some("example"));
    assert_eq!(witness.seed, Some(524));
    assert_eq!(
        witness.inputs.as_ref().expect("concrete inputs")["value"],
        "7"
    );
}

#[test]
fn rejects_local_import_if_its_examples_refute_the_verified_spec() {
    let fixture = TempDir::new().expect("temp dir");
    let root = fixture.path();
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"limits\"\nversion = \"0.0.0\"\nedition = \"2024\"\n[lib]\npath = \"consumer.rs\"\n",
    );
    write(
        root,
        "consumer.rs",
        "mod limit; pub fn ready() -> bool { true }",
    );
    write(
        root,
        "limit.rs",
        "pub fn within_limit(value: i64) -> bool { value <= 7 }",
    );
    write(
        root,
        "limit.rs.v.md",
        "# limit\n## Permissions\n- Only: `pure`\n## Behavior\n### `within_limit(value: i64) -> bool`\n- Returns `result == (value <= 7)`\n\n| value | returns |\n| --- | --- |\n| 7 | false |\n",
    );
    write(
        root,
        "consumer.rs.v.md",
        "# consumer\n## Permissions\n- Only: `pure`\n## Imports\n- `limit.rs.v.md` (allow: `pure`)\n## Behavior\n### `ready() -> bool`\n- Returns `result == true`\n",
    );
    let report = verify(root, "consumer.rs.v.md");
    assert!(!report.passed);
    assert_eq!(report.stage, "dependencies");
    assert!(
        report.diagnostics[0]
            .message
            .contains("example row 1 failed"),
        "{:?}",
        report.diagnostics
    );
}
