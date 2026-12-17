//! VerifiedMark Core v0.2 parser, report schema, AST schema, MCP oracle, and conformance tests.

use std::fs;
use std::path::Path;

use plimsoll_core::manifest::toml_mini::parse_cargo_toml;
use plimsoll_core::mcp::handle_rpc_request;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::runner::literals::translate_core_expr_to_rust;
use plimsoll_core::smt::Z3Config;
use plimsoll_core::smt::expr::parse_contract_expr;
use plimsoll_core::spec::{VerifyReport, parse_document};
use serde_json::json;

#[test]
fn parses_core_clock_scenario_and_simulate_prestate() {
    let spec_md = r#"# Sessions/TokenCache

## Permissions
- Only: `alloc, db, fs, http, io, clock, rng`

## Behavior

### `validate_session(token: bytes) -> bytes`

#### Scenario: token expires after advancing virtual clock
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["sess:tok1"] = '{"expires":"2026-01-01T00:05:00Z"}'`
- Given `fs["cache/revoked.txt"] is absent`
- Given `http GET "https://auth.test/check/tok1" -> timeout`
- When `validate_session("tok1")`
- Then `returns == "valid"`
- Then `stdout contains "tok1"`
- When `advance_clock(6m)`
- When `validate_session("tok1")`
- Then `returns == "expired"`

#### Simulate (10 seeds, seed_start: 100)
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["sess:tok1"] = '{"expires":"2026-01-01T00:05:00Z"}'`
- `validate_session("tok1") == "valid"`
"#;

    let res = parse_document(spec_md, Some("TokenCache.rs.v.md"));
    assert!(res.passed(), "diagnostics: {:?}", res.diagnostics);
    let doc = res.spec.expect("valid Core spec");
    assert_eq!(doc.functions.len(), 1);
    let func = &doc.functions[0];
    assert_eq!(func.scenarios.len(), 1);
    assert_eq!(func.scenarios[0].steps.len(), 10);
    assert_eq!(func.simulate.len(), 1);
    assert_eq!(func.simulate[0].seeds, 10);
    assert_eq!(func.simulate[0].seed_start, 100);
    assert_eq!(func.simulate[0].given.len(), 2);
    assert_eq!(
        func.simulate[0].properties,
        vec![r#"validate_session("tok1") == "valid""#.to_string()]
    );
}

#[test]
fn rejects_invalid_simulate_headers_prestate_and_core_faults() {
    let invalid_cases = [
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (0 seeds)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (10001 seeds)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds, seed_start: 9223372036854775807)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds, bogus: 1)\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- Given `clock = \"2026-01-01T00:00:00Z\"`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- Given `seed = 42`\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- `f()`\n- Given `clock = \"2026-01-01T00:00:00Z\"`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (5 seeds)\n- Fault `http fail_rate = 0.1`\n- `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Scenario: bad\n- Fault `fs disk_full = true`\n- When `f()`\n",
        "# T/A\n## Behavior\n### `f() -> bool`\n#### Simulate (1 seed)\n- f()\n",
    ];

    for bad in invalid_cases {
        let res = parse_document(bad, None);
        assert!(!res.passed(), "expected parse error for:\n{bad}");
    }
}

#[test]
fn sibling_verifiedmark_conformance_corpus_matches_when_present() {
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../verifiedmark/conformance");
    if !sibling.join("valid").is_dir() || !sibling.join("invalid").is_dir() {
        return;
    }

    for entry in fs::read_dir(sibling.join("valid")).expect("read valid") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let text = fs::read_to_string(&path).expect("read fixture");
            let res = parse_document(&text, path.to_str());
            assert!(
                res.passed(),
                "valid Core fixture failed ({}): {:?}",
                path.display(),
                res.diagnostics
            );
        }
    }

    for entry in fs::read_dir(sibling.join("invalid")).expect("read invalid") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let text = fs::read_to_string(&path).expect("read fixture");
            let res = parse_document(&text, path.to_str());
            assert!(
                !res.passed(),
                "invalid Core fixture unexpectedly passed: {}",
                path.display()
            );
        }
    }

    for entry in fs::read_dir(sibling.join("profiles/rust")).expect("read rust profile") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let text = fs::read_to_string(&path).expect("read fixture");
            let res = parse_document(&text, path.to_str());
            assert!(
                res.passed(),
                "Rust profile fixture failed ({}): {:?}",
                path.display(),
                res.diagnostics
            );
        }
    }

    let reports_dir = sibling.join("reports");
    if reports_dir.is_dir() {
        for entry in fs::read_dir(reports_dir).expect("read reports") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let text = fs::read_to_string(&path).expect("read report json");
            let parsed = serde_json::from_str::<VerifyReport>(&text)
                .map_err(|e| e.to_string())
                .and_then(|r| r.validate().map(|()| r));
            if name.starts_with("valid_") {
                assert!(
                    parsed.is_ok(),
                    "valid report fixture '{name}' failed validation: {:?}",
                    parsed.err()
                );
            } else if name.starts_with("invalid_") {
                assert!(
                    parsed.is_err(),
                    "invalid report fixture '{name}' unexpectedly passed validation"
                );
            }
        }
    }
}

#[test]
fn rejects_removed_v01_aliases_and_unknown_directives() {
    let invalid = [
        "# A\n## Permissions\n- Allows: `clock`\n",
        "# A\n## Permissions\n- Denies: `net`\n",
        "# A\n## Permissions\n- Forbid: `net`\n",
        "# A\n## Permissions\n- Forbids: `net`\n",
        "# A\n## Permissions\n- Bogus: `pure`\n",
        "# A\n## Permissions\n- Only: `none`\n",
        "# A\n## Permissions\n- Only: `memory`\n",
        "# A\n## Permissions\n- Only: `i/o`\n",
        "# A\n## Permissions\n- Only: `console`\n",
        "# A\n## Permissions\n- Only: `time`\n",
        "# A\n## Permissions\n- Only: `random`\n",
        "# A\n## Permissions\n- Only: `filesystem`\n",
        "# A\n## Permissions\n- Only: `database`\n",
        "# A\n## Permissions\n- Only: `network`\n",
        "# A\n## Permissions\n- Only: `sockets`\n",
        "# A\n## Limits\n- SMT mode: checked\n",
        "# A\n## Limits\n- Arithmetic: checked\n",
        "# A\n## Limits\n- Overflow: int\n",
        "# A\n## Limits\n- Overflow: wrapping\n",
        "# A\n## Limits\n- Overflow: bv32\n",
        "# A\n## Limits\n- Overflow: bv64\n",
        "# A\n## Limits\n- Panics: forbid\n",
        "# A\n## Limits\n- pointer_width: 64\n",
        "# A\n## States\n```mermaid\nstateDiagram-v2\n```\n",
        "# A\n## Behavior\n### `f(x: i32) -> i32`\n- Then `result == x`\n",
        "# A\n## Behavior\n### `f(x: i32) -> i32`\n- When `x > 0`, then `result == x`\n",
        "# A\n## Behavior\n### `f(x: i32) -> i32`\n- Given `result > 0`\n",
        "# A\n## Behavior\n### `f(x: i32) -> i32`\n- When `result > 0`, returns `result == x`\n",
        "# A\n## Behavior\n### `f(x: i32) -> i32`\n- Bogus `x > 0`\n",
        "# A\n## Expect Failure\n- Stage: `not_a_stage`\n",
        "# A\n## Implements\n- `T` : `iface`\n## Tests\n### `t() -> bool`\n",
        "# A\n## Bindings\n- `i` = `a`\n- `i` = `b`\n",
    ];
    for doc in invalid {
        assert!(!parse_document(doc, None).passed(), "should fail:\n{doc}");
    }

    for bad_expr in ["!a", "a && b", "a || b", "a => b"] {
        assert!(
            parse_contract_expr(bad_expr).is_err(),
            "contract expr should fail: {bad_expr}"
        );
        assert!(
            translate_core_expr_to_rust(bad_expr).is_err(),
            "runner expr should fail: {bad_expr}"
        );
    }
}

#[test]
fn verifies_ast_v02_shape_and_mcp_oracle_v02() {
    let md = "# demo/ast\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n- Panic: forbid\n- Pointer width: portable\n\n## Behavior\n\n### `id(x: i64) -> i64`\n- Returns `result == x`\n";
    let resp = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "verifiedmark_parse", "arguments": { "markdown": md } }
    }))
    .expect("resp");
    assert_eq!(resp["result"]["isError"], json!(false));
    let body: serde_json::Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["schema_version"], json!("verifiedmark-ast/0.2"));
    assert_eq!(body["profile"], json!("verifiedmark-rust/0.2"));
    assert_eq!(body["spec"]["implements"], json!([]));
    assert_eq!(body["spec"]["imports"], json!([]));
    assert_eq!(
        body["spec"]["functions"][0]["parameters"][0]["type"],
        json!("i64")
    );
    let limits_obj = body["spec"]["limits"].as_object().unwrap();
    assert_eq!(limits_obj.len(), 2);
    assert_eq!(limits_obj["overflow"], json!("checked"));
    assert_eq!(limits_obj["directives"]["Panic"], json!("forbid"));

    // Failed parse omits `spec` completely and returns `isError: false`.
    let bad = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "verifiedmark_parse", "arguments": { "markdown": "## Behavior\n" } }
    }))
    .expect("resp");
    assert_eq!(bad["result"]["isError"], json!(false));
    let bad_body: serde_json::Value =
        serde_json::from_str(bad["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(bad_body["passed"], json!(false));
    assert!(bad_body.as_object().unwrap().get("spec").is_none());

    // Reject both path and markdown.
    let both = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "verifiedmark_parse", "arguments": { "path": "a", "markdown": "b" } }
    }))
    .expect("resp");
    assert_eq!(both["result"]["isError"], json!(true));

    // Guide returns `{ profile, topic, markdown }`.
    let guide = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "verifiedmark_guide", "arguments": { "topic": "contracts" } }
    }))
    .expect("resp");
    assert_eq!(guide["result"]["isError"], json!(false));
    let gbody: serde_json::Value =
        serde_json::from_str(guide["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(gbody["profile"], json!("verifiedmark-rust/0.2"));
    assert_eq!(gbody["topic"], json!("contracts"));
    assert!(gbody["markdown"].as_str().unwrap().contains("implies"));
}

#[test]
fn verifies_toml_build_deps_exclusion_and_rename_order_and_transitive_lockfile() {
    let toml = r#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
alias1.package = "real-one"
alias1.version = "1.0"
alias2.version = "2.0"
alias2.package = "real-two"

[dependencies.sub1]
package = "real-sub"
version = "0.1"

[build-dependencies]
cc = "1.0"

[target.'cfg(unix)'.build-dependencies]
pkg-config = "0.3"
"#;
    let info = parse_cargo_toml(toml);
    assert!(info.runtime_deps.contains("real-one"));
    assert!(info.runtime_deps.contains("real-two"));
    assert!(info.runtime_deps.contains("real-sub"));
    assert!(!info.runtime_deps.contains("alias1"));
    assert!(!info.runtime_deps.contains("alias2"));
    assert!(!info.runtime_deps.contains("sub1"));
    assert!(!info.runtime_deps.contains("cc"));
    assert!(!info.runtime_deps.contains("pkg-config"));

    // Missing Cargo.lock under `- Transitive: forbid` fails closed.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
    )
    .unwrap();
    fs::write(dir.path().join("src/lib.rs"), "#![no_std]\n").unwrap();
    fs::write(
        dir.path().join("_crate.rs.v.md"),
        "# demo/crate\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n- Only: `none`\n- Transitive: forbid\n",
    )
    .unwrap();
    let opts = VerifyOptions {
        check_only: true,
        ..VerifyOptions::default()
    };
    let rep = verify_paths(&[dir.path().to_path_buf()], &opts).unwrap();
    assert!(!rep.passed);
    assert_eq!(rep.stage, "dependencies");
    assert!(rep.diagnostics[0].message.contains("Cargo.lock"));
}

#[test]
fn verifies_portable_pointer_width_catches_32bit_overflow() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pw.rs.v.md"),
        "# demo/pw\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: checked\n- Pointer width: portable\n\n## Behavior\n\n### `add_big(x: usize) -> usize`\n- Given `x <= 4_294_967_295`\n- Returns `result == x + 1`\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("pw.rs"),
        "pub fn add_big(x: usize) -> usize { x + 1 }\n",
    )
    .unwrap();
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let rep = verify_paths(&[dir.path().to_path_buf()], &opts).unwrap();
    assert!(!rep.passed, "should catch 32-bit usize overflow");
    assert!(rep.diagnostics[0].message.contains("32-bit"));
}

#[test]
fn verifies_implements_many_to_many_and_imports_federation_and_escapes() {
    // 1. Many-to-many `## Implements` with two concrete types in the same module.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    fs::write(
        dir.path().join("policy.rs.v.md"),
        "# demo/policy\n\n## Permissions\n- Only: `pure`\n\n## Interface\n\n### `apply(&self, x: u64) -> u64`\n- Returns `result <= x`\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("impls.rs.v.md"),
        "# demo/impls\n\n## Permissions\n- Only: `pure`\n\n## Implements\n- `Zero` : `policy`\n- `Half` : `policy`\n\n## Behavior\n\n### `Zero::apply(&self, x: u64) -> u64`\n- Returns `result == 0`\n\n### `Half::apply(&self, x: u64) -> u64`\n- Returns `result <= x`\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("impls.rs"),
        "pub struct Zero;\npub struct Half;\nimpl Zero { pub fn apply(&self, _x: u64) -> u64 { 0 } }\nimpl Half { pub fn apply(&self, x: u64) -> u64 { x / 2 } }\n",
    )
    .unwrap();
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let rep = verify_paths(&[dir.path().to_path_buf()], &opts).unwrap();
    assert!(rep.passed, "diags: {:?}", rep.diagnostics);

    // 2. `verifiedmark_prove_fn` targets a single function and returns normal tool result.
    let prove_resp = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "verifiedmark_prove_fn",
            "arguments": {
                "path": dir.path().join("impls.rs").to_str().unwrap(),
                "function": "Zero::apply",
                "no_cache": true
            }
        }
    }))
    .unwrap();
    assert_eq!(prove_resp["result"]["isError"], json!(false));
    let pbody: VerifyReport =
        serde_json::from_str(prove_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(pbody.passed, "diags: {:?}", pbody.diagnostics);
    assert!(pbody.validate().is_ok());

    // 3. `## Imports`: cycle detection, cross-profile fail-closed, and workspace escape.
    let cyc_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(cyc_dir.path().join(".git")).unwrap();
    fs::write(
        cyc_dir.path().join("a.rs.v.md"),
        "# t/a\n## Permissions\n- Only: `pure`\n## Imports\n- `b` from `b.rs.v.md`\n## Interface\n### `f() -> bool`\n",
    )
    .unwrap();
    fs::write(
        cyc_dir.path().join("b.rs.v.md"),
        "# t/b\n## Permissions\n- Only: `pure`\n## Imports\n- `a` from `a.rs.v.md`\n## Interface\n### `g() -> bool`\n",
    )
    .unwrap();
    let cyc_rep = verify_paths(&[cyc_dir.path().join("a.rs.v.md")], &opts).unwrap();
    assert!(!cyc_rep.passed);
    assert_eq!(cyc_rep.stage, "dependencies");
    assert!(cyc_rep.diagnostics[0].message.contains("cyclic"));

    fs::write(cyc_dir.path().join("foreign.cs.v.md"), "# t/f\n").unwrap();
    fs::write(
        cyc_dir.path().join("c.rs.v.md"),
        "# t/c\n## Permissions\n- Only: `pure`\n## Imports\n- `foreign.cs.v.md`\n## Interface\n### `h() -> bool`\n",
    )
    .unwrap();
    let foreign_rep = verify_paths(&[cyc_dir.path().join("c.rs.v.md")], &opts).unwrap();
    assert!(!foreign_rep.passed);
    assert_eq!(foreign_rep.stage, "dependencies");
    assert!(foreign_rep.diagnostics[0].message.contains("cross-profile"));
}

#[test]
fn verifies_escapes_string_predicates_and_removed_dep_aliases() {
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };

    // Unified string escapes in contract lexer.
    let expr = parse_contract_expr(r#"s == "a\'b\|c\x41\u0042""#).expect("escapes");
    assert!(format!("{expr:?}").contains("a'b|cAB"));

    // 5. Runner predicate translation.
    let tr = translate_core_expr_to_rust(
        "not is_empty(s) and is_ascii_printable(s) and is_ascii_alphanumeric(s) and not has_control_chars(s) and is_ascii(s)",
    )
    .expect("predicates");
    assert!(tr.contains("__plimsoll_is_ascii_printable"));
    assert!(tr.contains("__plimsoll_has_control_chars"));

    // 6. Removed `## Dependencies` aliases & duplicate `- Transitive:`.
    let dep_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dep_dir.path().join(".git")).unwrap();
    fs::create_dir_all(dep_dir.path().join("src")).unwrap();
    fs::write(
        dep_dir.path().join("Cargo.toml"),
        "[package]\nname = \"d\"\nversion = \"0.1.0\"\n\n[lints.rust]\nunsafe_code = \"forbid\"\n",
    )
    .unwrap();
    fs::write(dep_dir.path().join("Cargo.lock"), "").unwrap();
    fs::write(dep_dir.path().join("src/lib.rs"), "#![no_std]\n").unwrap();
    for bad_dep in [
        "- Allows: `serde`",
        "- Forbid: `serde`",
        "- Transitive: deny",
        "- Transitive: allow\n- Transitive: forbid",
    ] {
        fs::write(
            dep_dir.path().join("_crate.rs.v.md"),
            format!("# d/c\n\n## Permissions\n- Only: `pure`\n\n## Dependencies\n{bad_dep}\n"),
        )
        .unwrap();
        let dr = verify_paths(
            &[dep_dir.path().to_path_buf()],
            &VerifyOptions {
                check_only: true,
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert!(!dr.passed, "expected dep error for:\n{bad_dep}");
    }

    // 7. Portable string predicates prove strictly ASCII semantics in Z3.
    let str_dir = tempfile::tempdir().unwrap();
    fs::write(
        str_dir.path().join("s.rs.v.md"),
        "# t/s\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `check(s: &str) -> bool`\n- Given `is_ascii_printable(s)`\n- Returns `result == (not has_control_chars(s))`\n",
    )
    .unwrap();
    fs::write(
        str_dir.path().join("s.rs"),
        "pub fn check(_s: &str) -> bool { true }\n",
    )
    .unwrap();
    let srep = verify_paths(&[str_dir.path().to_path_buf()], &opts).unwrap();
    assert!(srep.passed, "diags: {:?}", srep.diagnostics);
}

#[test]
fn validates_report_digests_field() {
    use std::collections::BTreeMap;
    let hex = "0123456789abcdef".repeat(4);
    for valid in [format!("sha256:{hex}"), format!("blake3:{hex}")] {
        let mut digests = BTreeMap::new();
        digests.insert("pricing.rs.v.md".to_string(), valid.clone());
        let mut report = plimsoll_core::spec::VerifyReport::tool_error("err");
        report.digests = Some(digests);
        assert!(report.validate().is_ok(), "expected valid digest: {valid}");
    }
    for (k, v) in [
        ("", format!("sha256:{hex}")),
        ("a.rs.v.md", format!("md5:{hex}")),
        ("a.rs.v.md", format!("sha256:{}", hex.to_uppercase())),
        ("a.rs.v.md", "sha256:deadbeef".to_string()),
        ("a.rs.v.md", hex),
    ] {
        let mut digests = BTreeMap::new();
        digests.insert(k.to_string(), v.clone());
        let mut report = plimsoll_core::spec::VerifyReport::tool_error("err");
        report.digests = Some(digests);
        assert!(
            report.validate().is_err(),
            "expected invalid digest ({k:?} => {v:?})"
        );
    }
}
