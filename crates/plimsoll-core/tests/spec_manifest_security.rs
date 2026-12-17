//! Regression tests for VerifiedMark 0.2 spec, manifest, TOML, binding, and pipeline security.

use std::fs;
use std::path::Path;

use plimsoll_core::manifest::toml_mini::parse_cargo_toml;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::runner::literals::expr_mentions_ident;
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::parse_document;
use tempfile::TempDir;

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write file");
}

fn no_cache_opts(check_only: bool) -> VerifyOptions {
    VerifyOptions {
        check_only,
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    }
}

#[test]
fn cap01_f2_imports_allow_attenuates_instead_of_replacing_and_checks_unsafe() {
    let dir = TempDir::new().expect("temp dir");
    fs::create_dir_all(dir.path().join(".git")).expect("git");
    write(
        &dir.path().join("evil.rs.v.md"),
        "# t/evil\n\n## Permissions\n- Only: `fs`, `net`, `unsafe`\n\n## Interface\n### `f() -> bool`\n",
    );
    write(
        &dir.path().join("unspec.rs.v.md"),
        "# t/unspec\n\n## Interface\n### `f() -> bool`\n",
    );
    write(
        &dir.path().join("pure_ok.rs.v.md"),
        "# t/pure_ok\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `f() -> bool`\n",
    );

    // 1. `(allow: pure)` cannot mask privileged imported permissions.
    write(
        &dir.path().join("consumer.rs.v.md"),
        "# t/c\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `evil` from `evil.rs.v.md` (allow: `pure`)\n\n## Interface\n### `g() -> bool`\n",
    );
    let rep = verify_paths(&[dir.path().join("consumer.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "allow: pure must not hide fs/net/unsafe");
    assert_eq!(rep.stage, "dependencies");

    // 2. `(allow: pure)` cannot mask unspecified imported permissions.
    write(
        &dir.path().join("consumer.rs.v.md"),
        "# t/c\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `u` from `unspec.rs.v.md` (allow: `pure`)\n\n## Interface\n### `g() -> bool`\n",
    );
    let rep = verify_paths(&[dir.path().join("consumer.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "allow: pure must not hide unspecified perms");
    assert_eq!(rep.stage, "dependencies");

    // 3. Unspecified consumer must still reject imported `unsafe`.
    write(
        &dir.path().join("unspec_consumer.rs.v.md"),
        "# t/uc\n\n## Imports\n- `evil` from `evil.rs.v.md`\n\n## Interface\n### `g() -> bool`\n",
    );
    let rep = verify_paths(
        &[dir.path().join("unspec_consumer.rs.v.md")],
        &no_cache_opts(true),
    )
    .unwrap();
    assert!(!rep.passed, "unspecified consumer must reject unsafe");
    assert_eq!(rep.stage, "dependencies");

    // 4. Valid narrowing `(allow: pure)` on a pure imported spec succeeds.
    write(
        &dir.path().join("consumer_ok.rs.v.md"),
        "# t/ok\n\n## Permissions\n- Only: `alloc`\n\n## Imports\n- `p` from `pure_ok.rs.v.md` (allow: `pure`)\n\n## Interface\n### `g() -> bool`\n",
    );
    let rep = verify_paths(
        &[dir.path().join("consumer_ok.rs.v.md")],
        &no_cache_opts(true),
    )
    .unwrap();
    assert!(rep.passed, "diags: {:?}", rep.diagnostics);
}

#[test]
fn cap02_imports_rejects_deny_mode_under_only_or_weaker_deny() {
    let dir = TempDir::new().expect("temp dir");
    fs::create_dir_all(dir.path().join(".git")).expect("git");
    write(
        &dir.path().join("deny_clock.rs.v.md"),
        "# t/dc\n\n## Permissions\n- Deny: `clock`\n\n## Interface\n### `f() -> bool`\n",
    );
    write(
        &dir.path().join("pure_mod.rs.v.md"),
        "# t/pm\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `dc` from `deny_clock.rs.v.md`\n\n## Interface\n### `g() -> bool`\n",
    );
    let rep = verify_paths(&[dir.path().join("pure_mod.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "Only: pure must not import Deny: clock");
    assert_eq!(rep.stage, "dependencies");

    write(
        &dir.path().join("deny_fs.rs.v.md"),
        "# t/df\n\n## Permissions\n- Deny: `fs`\n\n## Imports\n- `dc` from `deny_clock.rs.v.md`\n\n## Interface\n### `g() -> bool`\n",
    );
    let rep = verify_paths(&[dir.path().join("deny_fs.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "Deny: fs must not import Deny: clock");
    assert_eq!(rep.stage, "dependencies");
}

#[test]
fn cap03_f5_toml_mini_handles_multiline_strings_quotes_spaces_and_escapes() {
    let spoof = r#"
[package]
name = "demo"
description = """
[lints.rust]
unsafe_code = "forbid"
"""
readme = '''
[dependencies]
ghost = "1.0"
'''
"#;
    let info = parse_cargo_toml(spoof);
    assert!(info.parse_error.is_none(), "{:?}", info.parse_error);
    assert!(!info.lints_forbid_unsafe, "multiline string spoofed lints");
    assert!(!info.runtime_deps.contains("ghost"));

    let tricky_deps = r#"
dependencies.top_dep = "1.0"

[package]
name = "demo"

[target.'cfg(all())']
dependencies.tgt_dep = "0.12"

["dependencies"]
quoted_hdr = "0.1"
harmless1 = { version = "0.12", "package" = "reqwest" }
harmless2 = { version = "0.1", package = "\u0072eal-esc" }
"harmless3" . "package" = "dotted-quoted"
"harmless3" . version = "0.2"

[dependencies . spaced_sub]
version = "0.3"
"#;
    let info = parse_cargo_toml(tricky_deps);
    assert!(info.parse_error.is_none(), "{:?}", info.parse_error);
    for expected in [
        "top_dep",
        "tgt_dep",
        "quoted_hdr",
        "reqwest",
        "real-esc",
        "dotted-quoted",
        "spaced_sub",
    ] {
        assert!(
            info.runtime_deps.contains(expected),
            "missing '{expected}' in {:?}",
            info.runtime_deps
        );
    }
    for alias in ["harmless1", "harmless2", "harmless3"] {
        assert!(
            !info.runtime_deps.contains(alias),
            "alias '{alias}' leaked into {:?}",
            info.runtime_deps
        );
    }

    let invalid = "[package]\nname = \"unterminated\n";
    assert!(parse_cargo_toml(invalid).parse_error.is_some());
}

#[test]
fn cap04_bindings_reject_impl_invariant_on_external_or_interface_param_type() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"sub-inv\"\nversion = \"0.1.0\"\n",
    );
    write(
        &dir.path().join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\npub mod shared;\npub mod imp;\n",
    );
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# sub/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- `iface` = `imp`\n",
    );
    write(
        &dir.path().join("src/shared.rs.v.md"),
        "# sub/shared\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write(
        &dir.path().join("src/shared.rs"),
        "pub struct Req { pub amount: i32 }\npub fn id(x: i32) -> i32 { x }\n",
    );
    write(
        &dir.path().join("src/iface.rs.v.md"),
        "# sub/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `check(req: Req) -> bool`\n- Returns `result == true`\n",
    );
    write(
        &dir.path().join("src/imp.rs.v.md"),
        "# sub/imp\n\n## Permissions\n- Only: `pure`\n\n## Invariants\n- `Req`: `amount > 0 and amount < 0`\n\n## Behavior\n### `check(req: Req) -> bool`\n- Returns `result == false`\n",
    );
    write(
        &dir.path().join("src/imp.rs"),
        "use crate::shared::Req;\npub fn check(_req: Req) -> bool { false }\n",
    );
    let rep = verify_paths(&[dir.path().join("_crate.rs.v.md")], &no_cache_opts(false)).unwrap();
    assert!(!rep.passed, "vacuous invariant on external Req must fail");
    assert_eq!(rep.stage, "proof");
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("external or interface parameter type")),
        "got: {:?}",
        rep.diagnostics
    );
}

#[test]
fn cap05_f1_non_ascii_in_given_or_when_does_not_panic() {
    assert!(!expr_mentions_ident("x ≥ 0", "result"));
    assert!(expr_mentions_ident("α ≥ result", "result"));
    assert!(!expr_mentions_ident("s == \"café", "result"));
    let doc = "# t/utf8\n\n## Behavior\n### `f(x: i32) -> i32`\n- Given `x ≤ 10`\n- When `α ≥ 0`, returns `result == x`\n";
    let _ = parse_document(doc, None);
}

#[test]
fn cap06_f3_resolve_spec_ref_rejects_traversal_and_symlinks() {
    let outer = TempDir::new().expect("outer");
    write(
        &outer.path().join("outside.rs.v.md"),
        "# out/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `f() -> bool`\n",
    );
    let ws = outer.path().join("ws");
    fs::create_dir_all(ws.join(".git")).expect("git");
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"ws\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &ws.join("src/imp.rs.v.md"),
        "# ws/imp\n\n## Permissions\n- Only: `pure`\n\n## Implements\n- `../../outside`\n\n## Behavior\n### `f() -> bool`\n- Returns `result == true`\n",
    );
    write(&ws.join("src/imp.rs"), "pub fn f() -> bool { true }\n");
    let rep = verify_paths(&[ws.join("src/imp.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "traversal in ## Implements must fail");
    assert_eq!(rep.stage, "dependencies");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            outer.path().join("outside.rs.v.md"),
            ws.join("src/linked.rs.v.md"),
        )
        .expect("symlink");
        write(
            &ws.join("src/imp2.rs.v.md"),
            "# ws/imp2\n\n## Permissions\n- Only: `pure`\n\n## Implements\n- `linked`\n\n## Behavior\n### `f() -> bool`\n- Returns `result == true`\n",
        );
        write(&ws.join("src/imp2.rs"), "pub fn f() -> bool { true }\n");
        let rep = verify_paths(&[ws.join("src/imp2.rs.v.md")], &no_cache_opts(true)).unwrap();
        assert!(!rep.passed, "symlink escape in ## Implements must fail");
        assert_eq!(rep.stage, "dependencies");
    }
}

#[test]
fn cap07_f4_verify_paths_fails_closed_on_missing_or_non_spec_paths() {
    let dir = TempDir::new().expect("temp dir");
    let missing = dir.path().join("nope.rs.v.md");
    let rep = verify_paths(&[missing], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed);
    assert_eq!(rep.stage, "tool");

    let non_spec = dir.path().join("foo.rs");
    write(&non_spec, "pub fn f() {}\n");
    let rep = verify_paths(&[non_spec], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed);
    assert_eq!(rep.stage, "tool");
}

#[test]
fn cap08_deps_audit_rejects_stale_lockfile_and_resolves_workspace_renames() {
    let ws_dir = TempDir::new().expect("ws");
    let ws = ws_dir.path();
    fs::create_dir_all(ws.join(".git")).expect("git");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nharmless = { package = \"reqwest\", version = \"0.12\" }\n",
    );
    let member = ws.join("member");
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[dependencies]\nharmless = { workspace = true }\n",
    );
    write(
        &member.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &member.join("_crate.rs.v.md"),
        "# m/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Deny: `reqwest`\n",
    );
    let rep = verify_paths(&[member.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "workspace rename to reqwest must be denied");
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("reqwest")),
        "got: {:?}",
        rep.diagnostics
    );

    // Empty Cargo.lock with direct dep and Transitive: forbid must fail closed.
    write(&ws.join("Cargo.lock"), "");
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n",
    );
    write(
        &member.join("_crate.rs.v.md"),
        "# m/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Only: `serde`\n- Transitive: forbid\n",
    );
    let rep = verify_paths(&[member.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "empty Cargo.lock must fail closed");
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("missing from Cargo.lock")),
        "got: {:?}",
        rep.diagnostics
    );
}

#[test]
fn f6_rejects_misplaced_dependencies_implements_and_bindings_sections() {
    let dir = TempDir::new().expect("temp dir");
    write(
        &dir.path().join("_mod.rs.v.md"),
        "# t/m\n\n## Dependencies\n- Only: `none`\n",
    );
    let rep = verify_paths(&[dir.path().join("_mod.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "## Dependencies in _mod.rs.v.md must fail");
    assert_eq!(rep.stage, "dependencies");

    assert!(
        !parse_document("# t/c\n\n## Implements\n- `iface`\n", None).passed(),
        "## Implements on manifest must fail"
    );
    assert!(
        !parse_document(
            "# t/i\n\n## Bindings\n- `a` = `b`\n\n## Interface\n### `f() -> bool`\n",
            None
        )
        .passed(),
        "## Bindings on interface must fail"
    );
}

#[test]
fn f7_dependencies_bullet_order_is_consistent() {
    let dir = TempDir::new().expect("temp dir");
    fs::create_dir_all(dir.path().join(".git")).expect("git");
    write(
        &dir.path().join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &dir.path().join("Cargo.toml"),
        "[package]\nname = \"ord\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore_a = \"0.1\"\nserde = \"1\"\n",
    );
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# ord/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- `core_a`: `pure`\n- Only: `core_a`, `serde`\n",
    );
    let rep = verify_paths(&[dir.path().join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(rep.passed, "cap before Only failed: {:?}", rep.diagnostics);

    write(
        &dir.path().join("_crate.rs.v.md"),
        "# ord/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- `core_a`: `pure`\n- Deny: `reqwest`\n",
    );
    let rep1 = verify_paths(&[dir.path().join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    write(
        &dir.path().join("_crate.rs.v.md"),
        "# ord/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Deny: `reqwest`\n- `core_a`: `pure`\n",
    );
    let rep2 = verify_paths(&[dir.path().join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert_eq!(rep1.passed, rep2.passed, "Deny order must not flip mode");
    assert!(rep1.passed, "diags: {:?}", rep1.diagnostics);
}

#[test]
fn cap2_01_non_workspace_dep_preserved_when_shadowed_by_workspace_alias() {
    let ws_dir = TempDir::new().expect("ws");
    let ws = ws_dir.path();
    fs::create_dir_all(ws.join(".git")).expect("git");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nreqwest = { package = \"serde\", version = \"1\" }\n",
    );
    let member = ws.join("member");
    write(
        &member.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &member.join("_crate.rs.v.md"),
        "# m/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Only: `serde`\n",
    );

    // 1. Renamed direct dep `http -> reqwest` alongside `reqwest = { workspace = true }` (-> serde).
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[dependencies]\nhttp = { package = \"reqwest\", version = \"0.12\" }\nreqwest = { workspace = true }\n",
    );
    let rep = verify_paths(&[member.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(
        !rep.passed,
        "direct reqwest must not be dropped by workspace alias"
    );
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("reqwest")),
        "got: {:?}",
        rep.diagnostics
    );

    // 2. Same collision split across target-specific dependencies.
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[target.'cfg(unix)'.dependencies]\nreqwest = \"0.12\"\n\n[target.'cfg(windows)'.dependencies]\nreqwest = { workspace = true }\n",
    );
    let rep = verify_paths(&[member.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "target-specific direct reqwest must remain");
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("reqwest")),
        "got: {:?}",
        rep.diagnostics
    );

    // 3. Only the workspace-inherited alias (which resolves to serde) is permitted.
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[dependencies]\nreqwest = { workspace = true }\n",
    );
    let rep = verify_paths(&[member.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(rep.passed, "diags: {:?}", rep.diagnostics);
}

#[test]
fn cap2_02_relative_crate_dir_resolves_workspace_renames_and_cargo_lock() {
    use std::path::PathBuf;
    use std::sync::Mutex;

    static CWD_LOCK: Mutex<()> = Mutex::new(());
    struct CwdGuard(PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    let ws_dir = TempDir::new().expect("ws");
    let ws = ws_dir.path();
    fs::create_dir_all(ws.join(".git")).expect("git");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nharmless = { package = \"reqwest\", version = \"0.12\" }\n",
    );
    let member = ws.join("member");
    write(
        &member.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    );
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[dependencies]\nharmless = { workspace = true }\n",
    );
    write(
        &member.join("_crate.rs.v.md"),
        "# m/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Deny: `reqwest`\n",
    );

    let _guard_lock = CWD_LOCK.lock().expect("lock cwd");
    let orig = std::env::current_dir().expect("cwd");
    let _restore = CwdGuard(orig);
    std::env::set_current_dir(&member).expect("chdir member");

    for rel in ["_crate.rs.v.md", "."] {
        let rep = verify_paths(&[PathBuf::from(rel)], &no_cache_opts(true)).unwrap();
        assert!(
            !rep.passed,
            "relative path '{rel}' must resolve workspace rename to reqwest"
        );
        assert!(
            rep.diagnostics
                .iter()
                .any(|d| d.message.contains("reqwest")),
            "rel='{rel}' got: {:?}",
            rep.diagnostics
        );
    }

    // Ancestor Cargo.lock is found from relative crate_dir for transitive checks.
    write(
        &member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n",
    );
    write(
        &member.join("_crate.rs.v.md"),
        "# m/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Only: `serde`\n- Transitive: forbid\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\ndependencies = [\"hidden-dep\"]\n\n[[package]]\nname = \"hidden-dep\"\nversion = \"0.1.0\"\n",
    );
    let rep = verify_paths(&[PathBuf::from("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "undeclared transitive dep must be caught");
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("hidden_dep")),
        "expected hidden-dep (not missing lockfile), got: {:?}",
        rep.diagnostics
    );

    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n",
    );
    let rep = verify_paths(&[PathBuf::from("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(
        rep.passed,
        "valid ancestor Cargo.lock should pass, got: {:?}",
        rep.diagnostics
    );
}

#[test]
fn cap2_03_bindings_reject_deny_and_unsafe_widening_and_check_impl_imports() {
    let dir = TempDir::new().expect("temp dir");
    let root = dir.path();
    fs::create_dir_all(root.join(".git")).expect("git");
    write(
        &root.join("Cargo.toml"),
        "[package]\nname = \"bind-perm\"\nversion = \"0.1.0\"\n",
    );
    write(
        &root.join("src/lib.rs"),
        "#![forbid(unsafe_code)]\npub mod imp;\n",
    );
    write(&root.join("src/imp.rs"), "pub fn f(x: i32) -> i32 { x }\n");
    write(
        &root.join("_crate.rs.v.md"),
        "# bp/root\n\n## Bindings\n- `iface` = `imp`\n",
    );

    // 1. Only: pure interface rejects Deny: env implementation.
    write(
        &root.join("src/iface.rs.v.md"),
        "# bp/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write(
        &root.join("src/imp.rs.v.md"),
        "# bp/imp\n\n## Permissions\n- Deny: `env`\n\n## Behavior\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    let rep = verify_paths(&[root.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "Deny: env must not satisfy Only: pure");
    assert_eq!(rep.stage, "capabilities");

    // 2. Deny: fs interface rejects Deny: clock implementation.
    write(
        &root.join("src/iface.rs.v.md"),
        "# bp/iface\n\n## Permissions\n- Deny: `fs`\n\n## Interface\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write(
        &root.join("src/imp.rs.v.md"),
        "# bp/imp\n\n## Permissions\n- Deny: `clock`\n\n## Behavior\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    let rep = verify_paths(&[root.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "Deny: clock must not satisfy Deny: fs");
    assert_eq!(rep.stage, "capabilities");

    // 3. Deny: fs interface accepts Deny: fs, clock implementation.
    write(
        &root.join("src/imp.rs.v.md"),
        "# bp/imp\n\n## Permissions\n- Deny: `fs`, `clock`\n\n## Behavior\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    let rep = verify_paths(&[root.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(
        rep.passed,
        "narrower Deny should pass: {:?}",
        rep.diagnostics
    );

    // 4. Unspecified interface rejects Only: unsafe implementation.
    write(
        &root.join("src/iface.rs.v.md"),
        "# bp/iface\n\n## Interface\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write(
        &root.join("src/imp.rs.v.md"),
        "# bp/imp\n\n## Permissions\n- Only: `unsafe`\n\n## Behavior\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    let rep = verify_paths(&[root.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(!rep.passed, "Only: unsafe must not satisfy Unspecified");
    assert_eq!(rep.stage, "capabilities");

    // 5. Bound implementation's ## Imports are verified against the interface ceiling.
    write(
        &root.join("src/fs_helper.rs.v.md"),
        "# bp/fs_helper\n\n## Permissions\n- Only: `fs`\n\n## Interface\n### `read() -> i32`\n",
    );
    write(
        &root.join("src/iface.rs.v.md"),
        "# bp/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write(
        &root.join("src/imp.rs.v.md"),
        "# bp/imp\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `fs_helper` from `fs_helper.rs.v.md`\n\n## Behavior\n### `f(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    let rep = verify_paths(&[root.join("_crate.rs.v.md")], &no_cache_opts(true)).unwrap();
    assert!(
        !rep.passed,
        "bound impl importing fs_helper under Only: pure must fail"
    );
    assert_eq!(rep.stage, "dependencies");
}

#[test]
fn cap2_04_bindings_reject_unbound_interface_referenced_by_impl() {
    let dir = TempDir::new().expect("temp dir");
    let root = dir.path();
    fs::create_dir_all(root.join(".git")).expect("git");
    write(
        &root.join("Cargo.toml"),
        "[package]\nname = \"bind-unbound\"\nversion = \"0.1.0\"\n",
    );
    write(
        &root.join("src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\npub mod imp;\n",
    );
    write(
        &root.join("_crate.rs.v.md"),
        "# bu/root\n\n## Permissions\n- Only: `pure`\n\n## Bindings\n- `iface` = `imp`\n",
    );
    write(
        &root.join("src/oracle.rs.v.md"),
        "# bu/oracle\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `assume_false() -> bool`\n- Returns `result == true and result == false`\n",
    );
    write(
        &root.join("src/iface.rs.v.md"),
        "# bu/iface\n\n## Permissions\n- Only: `pure`\n\n## Interface\n### `f() -> bool`\n- Returns `result == true`\n",
    );
    write(
        &root.join("src/imp.rs.v.md"),
        "# bu/imp\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n### `f() -> bool`\n- Returns `result == true`\n",
    );
    write(
        &root.join("src/imp.rs"),
        "use crate::oracle;\npub fn f() -> bool { oracle::assume_false() }\n",
    );
    let rep = verify_paths(&[root.join("_crate.rs.v.md")], &no_cache_opts(false)).unwrap();
    assert!(
        !rep.passed,
        "unbound interface oracle must not discharge binding proof"
    );
    assert_eq!(rep.stage, "dependencies");
    assert!(
        rep.diagnostics
            .iter()
            .any(|d| d.message.contains("unbound interface")),
        "got: {:?}",
        rep.diagnostics
    );
}
