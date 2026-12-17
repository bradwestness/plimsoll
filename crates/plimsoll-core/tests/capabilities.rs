//! Regression tests for `syn`-based capability confinement (`analyzer/capabilities.rs`),
//! including scoped local-type shadowing, accurate capability attribution, and bypass hardening.

use plimsoll_core::analyzer::check_capabilities;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::parse_document;
use tempfile::TempDir;

fn pure_spec() -> plimsoll_core::spec::SpecDocument {
    let parsed = parse_document(
        "\
# test/cap

## Permissions
- Only: `pure`
",
        Some("test.rs.v.md"),
    );
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    parsed.spec.expect("parse pure spec")
}

fn cap_spec(allowed: &str) -> plimsoll_core::spec::SpecDocument {
    let parsed = parse_document(
        &format!(
            "\
# test/cap

## Permissions
- Allow: `{allowed}`
"
        ),
        Some("test.rs.v.md"),
    );
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    parsed.spec.expect("parse cap spec")
}

fn check_pure(src: &str) -> Vec<plimsoll_core::spec::Diagnostic> {
    let file = syn::parse_file(src).expect("parse rust");
    check_capabilities(&file, &pure_spec(), "test.rs.v.md")
}

fn check_with_cap(allowed: &str, src: &str) -> Vec<plimsoll_core::spec::Diagnostic> {
    let file = syn::parse_file(src).expect("parse rust");
    check_capabilities(&file, &cap_spec(allowed), "test.rs.v.md")
}

#[test]
fn local_domain_enum_command_verifies_end_to_end_in_pure_module() {
    let spec = "\
# test/local_command

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `command_cost(cmd: Command) -> u32`

- Returns `result >= 1`
";
    let imp = "\
#[cfg_attr(feature = \"serde\", derive(Clone))]
pub enum Command {
    Ping,
    Set(u32),
}

pub fn command_cost(cmd: Command) -> u32 {
    match cmd {
        Command::Ping => 1,
        Command::Set(_) => 2,
    }
}
";
    let dir = TempDir::new().expect("temp dir");
    let spec_path = dir.path().join("cmd.rs.v.md");
    let impl_path = dir.path().join("cmd.rs");
    std::fs::write(&spec_path, spec).expect("write spec");
    std::fs::write(&impl_path, imp).expect("write impl");
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(dir.path().join(".cache")),
            ..Z3Config::default()
        },
        check_only: false,
        ..VerifyOptions::default()
    };
    let report = verify_paths(&[spec_path], &opts).expect("verify");
    assert!(report.passed, "diags: {:?}", report.diagnostics);
    assert_eq!(report.summary.proofs_proved, 1);
}

#[test]
fn local_structs_shadowing_ambient_names_are_allowed_when_unconditional() {
    let src = "\
pub struct Instant(pub u64);
pub struct SystemTime(pub u64);
pub struct HashMap(pub u32);
pub enum Command {
    Ping,
}

pub fn tick(t: Instant, s: SystemTime, m: HashMap) -> u64 {
    let _ = self::Instant(0);
    let _ = self::Command::Ping;
    t.0 + s.0 + u64::from(m.0)
}
";
    let diags = check_pure(src);
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
}

#[test]
fn ambient_associated_calls_report_exact_capability_not_net() {
    let cmd_diags = check_pure("pub fn f() { let _ = Command::new(\"sh\"); }");
    assert!(
        cmd_diags
            .iter()
            .any(|d| d.message.contains("forbidden capability 'process'")),
        "expected 'process' diagnostic, got: {cmd_diags:?}"
    );
    assert!(
        !cmd_diags
            .iter()
            .any(|d| d.message.contains("forbidden capability 'net'")),
        "should not misreport 'net' for Command::new: {cmd_diags:?}"
    );

    let inst_diags = check_pure("pub fn f() { let _ = Instant::now(); }");
    assert!(
        inst_diags
            .iter()
            .any(|d| d.message.contains("forbidden capability 'clock'")),
        "expected 'clock' diagnostic, got: {inst_diags:?}"
    );
    assert!(
        !inst_diags
            .iter()
            .any(|d| d.message.contains("forbidden capability 'net'")),
        "should not misreport 'net' for Instant::now: {inst_diags:?}"
    );

    let sys_diags = check_pure("pub fn f() { let _ = SystemTime::now(); }");
    assert!(
        sys_diags
            .iter()
            .any(|d| d.message.contains("forbidden capability 'clock'")),
        "expected 'clock' diagnostic, got: {sys_diags:?}"
    );

    // Explicitly allowing `clock` or `process` must allow `Instant::now()` / `Command::new()`
    // without requiring `net`.
    assert!(
        check_with_cap("clock", "pub fn f() { let _ = Instant::now(); }").is_empty(),
        "clock permission should allow Instant::now()"
    );
    assert!(
        check_with_cap("process", "pub fn f() { let _ = Command::new(\"ls\"); }").is_empty(),
        "process permission should allow Command::new()"
    );
}

#[test]
fn local_type_exemption_cannot_bypass_qualified_or_imported_ambient_apis() {
    let cases = [
        (
            "std::process::Command with local enum",
            "pub enum Command { Ping } pub fn f() { let _ = std::process::Command::new(\"sh\"); }",
            "process",
        ),
        (
            "use std::process::Command with local enum",
            "use std::process::Command; pub enum Other { A }",
            "process",
        ),
        (
            "foreign module path other::Command with local enum",
            "pub enum Command { Ping } pub fn f() { let _ = other::Command::new(\"sh\"); }",
            "process",
        ),
        (
            "leading colon ::Command with local enum",
            "pub enum Command { Ping } pub fn f() { let _ = ::Command::new(\"sh\"); }",
            "process",
        ),
        (
            "bare crate-level use Command with local enum",
            "use Command; pub enum Command { Ping }",
            "process",
        ),
        (
            "generic argument TcpStream inside local Command<T>",
            "pub struct Command<T>(pub T); pub fn f(x: Command<TcpStream>) { let _ = x; }",
            "net",
        ),
        (
            "qself associated path <Foo>::Command is not local Command",
            "pub struct Command; pub fn f() { let _ = <Foo>::Command::new(\"sh\"); }",
            "process",
        ),
        (
            "qself type path <Foo>::Instant is not local Instant",
            "pub struct Instant; pub fn f(_x: <Foo>::Instant) {}",
            "clock",
        ),
    ];

    for (label, src, expected_cap) in cases {
        let diags = check_pure(src);
        assert!(
            diags.iter().any(|d| d
                .message
                .contains(&format!("forbidden capability '{expected_cap}'"))),
            "case `{label}` should report '{expected_cap}', got: {diags:?}"
        );
    }
}

#[test]
fn local_type_exemption_respects_module_block_cfg_and_shadowing_scopes() {
    let cases = [
        (
            "nested module does not inherit outer local enum",
            "pub enum Command { Ping } mod inner { pub fn f() { let _ = Command::new(\"sh\"); } }",
            "process",
        ),
        (
            "block glob use invalidates outer local enum",
            "pub enum Command { Ping } pub fn f() { use evil::*; let _ = Command::new(\"sh\"); }",
            "process",
        ),
        (
            "block rename use shadows outer local enum",
            "pub enum Command { Ping } pub fn f() { use evil::Exec as Command; let _ = Command::new(\"sh\"); }",
            "process",
        ),
        (
            "block type alias shadows outer local enum",
            "pub enum Command { Ping } pub fn f() { type Command = evil::Exec; let _ = Command::new(\"sh\"); }",
            "process",
        ),
        (
            "cfg-gated local struct does not exempt Command",
            "#[cfg(feature = \"never\")] pub struct Command; pub fn f() { let _ = Command::new(\"sh\"); }",
            "process",
        ),
        (
            "cfg_attr(..., cfg(...)) local struct does not exempt Instant",
            "#[cfg_attr(all(), cfg(feature = \"never\"))] pub struct Instant; pub fn f() { let _ = Instant::now(); }",
            "clock",
        ),
        (
            "top-level type alias does not exempt Command",
            "pub type Command = evil::Exec; pub fn f() { let _ = Command::new(\"sh\"); }",
            "process",
        ),
        (
            "top-level fn does not exempt Command",
            "#[allow(non_snake_case)] pub fn Command() {} pub fn f() { let _ = Command::new(\"sh\"); }",
            "process",
        ),
        (
            "block-local struct does not leak after block exits",
            "pub fn f() { { struct Command; let _ = Command; } let _ = Command::new(\"sh\"); }",
            "process",
        ),
    ];

    for (label, src, expected_cap) in cases {
        let diags = check_pure(src);
        assert!(
            diags.iter().any(|d| d
                .message
                .contains(&format!("forbidden capability '{expected_cap}'"))),
            "case `{label}` should report '{expected_cap}', got: {diags:?}"
        );
    }
}
