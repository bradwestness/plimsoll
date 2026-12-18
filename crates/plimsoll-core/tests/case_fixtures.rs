//! Executes file-backed example values and cases through the verification pipeline.

use std::fs;

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use tempfile::TempDir;

#[test]
fn executes_raw_file_fixtures_and_fenced_cases() {
    let workspace = TempDir::new().expect("temporary workspace");
    let root = workspace.path();
    let spec = root.join("echo.rs.v.md");
    fs::write(
        root.join("echo.rs"),
        "pub fn echo(data: &[u8]) -> &[u8] { data }",
    )
    .expect("implementation");
    fs::write(root.join("input.bin"), [0, 0xff, b'\n']).expect("input fixture");
    fs::write(root.join("result.bin"), [0, 0xff, b'\n']).expect("return fixture");
    fs::write(
        &spec,
        r#"# Byte echo

## Permissions
- Only: `pure`

## Behavior

### `echo(data: &[u8]) -> &[u8]`

| data | returns |
| --- | --- |
| `@file("input.bin")` | `@file("input.bin")` |

#### Case: binary file
- `data`: `@file("input.bin")`
- `returns`: `@file("result.bin")`

#### Case: fenced text
- `data`:
```text
first
second
```
- `returns`: `b"first\nsecond"`
"#,
    )
    .expect("spec");

    let options = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(root.join(".cache")),
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let report =
        verify_paths(std::slice::from_ref(&spec), &options).expect("verify three examples");
    assert!(report.passed, "{:?}", report.diagnostics);
    assert_eq!(report.summary.examples_checked, 3);

    fs::write(root.join("result.bin"), [0, 0xfe, b'\n']).expect("replace expected bytes");
    let report = verify_paths(&[spec], &options).expect("run the same examples again");
    assert!(!report.passed);
    assert_eq!(report.stage, "scenario");
    let failure = &report.diagnostics[0];
    assert!(failure.message.contains("binary file"), "{failure:?}");
    let witness = failure.witness.as_ref().expect("example witness");
    assert_eq!(witness.kind.as_deref(), Some("example"));
    assert!(witness.seed.is_some());
    assert!(
        witness
            .inputs
            .as_ref()
            .is_some_and(|inputs| inputs.contains_key("data"))
    );
}

#[test]
fn a_passing_case_cannot_replace_panic_proof() {
    let workspace = TempDir::new().expect("temporary workspace");
    let root = workspace.path();
    let spec = root.join("quotient.rs.v.md");
    fs::write(
        root.join("quotient.rs"),
        "pub fn quotient(value: i64) -> i64 { 20 / value }",
    )
    .expect("implementation");
    fs::write(
        &spec,
        r"# Quotient

## Limits
- Panic: forbid

## Behavior
### `quotient(value: i64) -> i64`

#### Case: concrete divisor
- `value`: `2`
- `returns`: `10`
",
    )
    .expect("spec");
    let options = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(root.join(".cache")),
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let report = verify_paths(&[spec], &options).expect("verify panic-freedom");
    assert!(!report.passed);
    assert_eq!(report.stage, "proof");
    assert_eq!(report.summary.examples_checked, 0);
}

#[test]
fn text_fixtures_require_utf8_and_case_bindings_require_a_value() {
    let workspace = TempDir::new().expect("temporary workspace");
    let root = workspace.path();
    let spec = root.join("text.rs.v.md");
    fs::write(
        root.join("text.rs"),
        "pub fn echo(data: &str) -> &str { data }",
    )
    .expect("implementation");
    let fixture = root.join("data.txt");
    fs::write(&fixture, "héllo\n").expect("file fixture");
    let markdown = r#"# Text echo

## Behavior
### `echo(data: & str) -> &str`

#### Case: UTF-8 fixture
- `data`: `@file("data.txt")`
- `returns`: `@file("data.txt")`
"#;
    fs::write(&spec, markdown).expect("spec");
    let options = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(root.join(".cache")),
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let report = verify_paths(std::slice::from_ref(&spec), &options).expect("verify text fixture");
    assert!(report.passed, "{:?}", report.diagnostics);
    assert_eq!(report.summary.examples_checked, 1);

    fs::write(&fixture, [0xff]).expect("invalid UTF-8 fixture");
    let report = verify_paths(std::slice::from_ref(&spec), &options).expect("verify bad text");
    assert_eq!(report.stage, "scenario");
    assert!(report.diagnostics[0].message.contains("not valid UTF-8"));

    for (binding, expected) in [
        ("- `stdout`:\n", "requires a fenced value"),
        (r#"- `stdout` "text""#, "named Case binding"),
    ] {
        fs::write(&spec, format!("{markdown}{binding}")).expect("spec with malformed binding");
        let report =
            verify_paths(std::slice::from_ref(&spec), &options).expect("verify bad binding");
        assert_eq!(report.stage, "parse");
        assert!(report.diagnostics[0].message.contains(expected));
    }
}
