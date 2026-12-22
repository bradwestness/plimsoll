//! VerifiedMark Core 0.5, Report 0.5, AST 0.5, and Rust Profile 0.5 conformance & runtime tests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use plimsoll_core::mcp::handle_rpc_request;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::{
    CompletenessMetric, EffectivePermissions, EffectivePolicy, OverflowMode, PermissionMode,
    ToolInfo, VerificationEvidence, VerifyReport, VerifySummary, parse_document,
};
use serde_json::json;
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

fn run_pair(spec: &str, imp: &str) -> VerifyReport {
    let tmp = TempDir::new().unwrap();
    let spec_path = write_file(tmp.path(), "m.rs.v.md", spec);
    write_file(tmp.path(), "m.rs", imp);
    verify_paths(&[spec_path], &opts_no_cache()).unwrap()
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::from("sha256:");
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

// =========================================================================
// 1. `- Unchecked: \`<reason>\``, No Silent Prose (§6.1), Balanced Bool (§6.5)
// =========================================================================

#[test]
fn parses_and_validates_unchecked_no_silent_prose_and_balanced_bool() {
    let valid_unchecked = r"# demo/unchecked

## Permissions
- Only: `pure`

## Behavior

### `ffi_shim(code: i64) -> i64`

- Unchecked: `FFI shim awaiting contract`
";
    let parsed = parse_document(valid_unchecked, Some("u.rs.v.md"));
    assert!(parsed.passed(), "diags: {:?}", parsed.diagnostics);
    let doc = parsed.spec.expect("spec");
    assert_eq!(
        doc.functions[0].unchecked_reason.as_deref(),
        Some("FFI shim awaiting contract")
    );

    // AST JSON serializes `unchecked_reason` under `verifiedmark-ast/0.5`.
    let ast_resp = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "verifiedmark_parse", "arguments": { "markdown": valid_unchecked } }
    }))
    .unwrap();
    let ast_body: serde_json::Value =
        serde_json::from_str(ast_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ast_body["schema_version"], json!("verifiedmark-ast/0.5"));
    assert_eq!(ast_body["profile"], json!("verifiedmark-rust/0.5"));
    assert_eq!(
        ast_body["spec"]["functions"][0]["unchecked_reason"],
        json!("FFI shim awaiting contract")
    );

    // Full verification counts `summary.unchecked_exports == 1` and passes.
    let rep = run_pair(
        valid_unchecked,
        "pub fn ffi_shim(code: i64) -> i64 { code }\n",
    );
    assert!(rep.passed, "diags: {:?}", rep.diagnostics);
    assert_eq!(rep.schema_version, "verifiedmark-report/0.5");
    assert_eq!(rep.profile, "verifiedmark-rust/0.5");
    assert_eq!(rep.summary.unchecked_exports, 1);
    assert!(rep.validate().is_ok());

    // Invalid `- Unchecked:` forms, silent prose, Given-only, and unbalanced bool examples rejected at parse.
    let invalid_cases = [
        "# T\n## Behavior\n### `f(x: i64) -> i64`\nJust prose.\n",
        "# T\n## Behavior\n### `f(x: i64) -> i64`\n- Given `x > 0`\n",
        "# T\n## Behavior\n### `f(x: i64) -> i64`\n- Unchecked: ``\n",
        "# T\n## Behavior\n### `f(x: i64) -> i64`\n- Unchecked: `   `\n",
        "# T\n## Behavior\n### `f(x: i64) -> i64`\n- Unchecked: plain text\n",
        "# T\n## Behavior\n### `f(x: i64) -> i64`\n- Unchecked `missing colon`\n",
        "# T\n## Behavior\n### `f(x: i64) -> i64`\n- Unchecked: `first`\n- Unchecked: `second`\n",
        "# T\n## Interface\n### `f(x: i64) -> i64`\n- Unchecked: `not allowed on interface`\n",
        "# T\n## Tests\n### `t() -> bool`\n- Unchecked: `not allowed on tests`\n",
        "# T\n## Behavior\n### `p(x: i64) -> bool`\n| x | returns |\n| --- | --- |\n| 1 | true |\n| 2 | true |\n",
        "# T\n## Behavior\n### `p(x: i64) -> bool`\n| x | returns |\n| --- | --- |\n| 0 | false |\n",
        "# T\n## Behavior\n### `p(x: i64) -> bool`\n#### Case: only true\n- `x`: `1`\n- `returns`: `true`\n",
    ];
    for bad in invalid_cases {
        let res = parse_document(bad, None);
        assert!(!res.passed(), "expected parse rejection for:\n{bad}");
        assert_eq!(res.diagnostics[0].stage, "parse");
    }

    // Balanced bool example-only export passes parse, executes rows, and refutes both true/false stubs!
    let balanced_bool = r"# demo/balanced

## Permissions
- Only: `pure`

## Behavior

### `is_positive(x: i64) -> bool`

| x | returns |
| --- | --- |
| 1 | true |
| 0 | false |
";
    let rep_bal = run_pair(
        balanced_bool,
        "pub fn is_positive(x: i64) -> bool { x > 0 }\n",
    );
    assert!(rep_bal.passed, "diags: {:?}", rep_bal.diagnostics);
    assert_eq!(rep_bal.summary.examples_checked, 2);
    assert_eq!(
        rep_bal.summary.stub_checks,
        Some(CompletenessMetric { count: 1, total: 1 })
    );
}

// =========================================================================
// 2. Core 0.5 §6.3 Primitives: `exists`, `count`, `permutation`
// =========================================================================

#[test]
fn validates_quantifier_and_permutation_arity_and_binders_at_parse() {
    let invalid = [
        "# T\n## Behavior\n### `f(xs: &[u8]) -> bool`\n- Returns `exists(i, 0, len(xs))`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> bool`\n- Returns `exists(result, 0, len(xs), true)`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> bool`\n- Returns `exists(123, 0, len(xs), true)`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> usize`\n- Returns `count(i, 0, len(xs)) == 0`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> usize`\n- Returns `count(result, 0, len(xs), true) == 0`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> &[u8]`\n- Returns `permutation(result)`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> &[u8]`\n- Returns `permutation(result, xs, xs)`\n",
        "# T\n## Behavior\n### `f(xs: &[u8]) -> bool`\n- Returns `not permutation(xs)`\n",
    ];
    for bad in invalid {
        let res = parse_document(bad, None);
        assert!(!res.passed(), "expected parse rejection for:\n{bad}");
        assert_eq!(res.diagnostics[0].stage, "parse");
    }
}

#[test]
fn smt_proves_and_refutes_exists_count_and_permutation() {
    // 1. Static fixed-array `exists`, `count`, and `permutation` (swap/reverse) prove in Z3.
    let static_spec = r"# demo/quant05_static

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `has_zero_arr(xs: &[i64; 3]) -> bool`
- Returns `result == exists(i, 0, len(xs), load(xs, i) == 0)`

### `count_zeros_arr(xs: &[i64; 3]) -> usize`
- Returns `result == count(i, 0, len(xs), load(xs, i) == 0)`
- Returns `result <= 3`

### `reverse_three(xs: &[i64; 3]) -> [i64; 3]`
- Returns `permutation(result, xs)`
- Returns `load(result, 0) == load(xs, 2) and load(result, 2) == load(xs, 0)`
";
    let static_imp = r"pub fn has_zero_arr(xs: &[i64; 3]) -> bool {
    xs[0] == 0 || xs[1] == 0 || xs[2] == 0
}
pub fn count_zeros_arr(xs: &[i64; 3]) -> usize {
    let mut c: usize = 0;
    for i in 0..3usize {
        if xs[i] == 0 {
            c += 1;
        }
    }
    c
}
pub fn reverse_three(xs: &[i64; 3]) -> [i64; 3] {
    [xs[2], xs[1], xs[0]]
}
";
    let rep_static = run_pair(static_spec, static_imp);
    assert!(rep_static.passed, "diags: {:?}", rep_static.diagnostics);
    assert_eq!(rep_static.summary.proofs_proved, 3);

    // 2. Non-permutation on fixed array is refuted by Z3!
    let bad_perm = run_pair(
        r"# demo/bad_perm
## Permissions
- Only: `pure`
## Behavior
### `bad_perm(xs: &[i64; 3]) -> [i64; 3]`
- Returns `permutation(result, xs)`
",
        "pub fn bad_perm(xs: &[i64; 3]) -> [i64; 3] { [xs[0], xs[0], xs[0]] }\n",
    );
    assert!(!bad_perm.passed);
    assert_eq!(bad_perm.stage, "proof");
}

#[test]
fn smt_proves_and_refutes_symbolic_and_bv_exists_count_and_permutation() {
    // 3. Symbolic slice `exists`, `count` (`count > 0 == exists`), and `permutation` prove in Z3.
    let sym_spec = r"# demo/quant05_sym

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `has_zero(xs: &[u8]) -> bool`
- Returns `result == exists(i, 0, len(xs), load_u8(xs, i) == 0)`
- Returns `(count(i, 0, len(xs), load_u8(xs, i) == 0) > 0) == result`

### `identity_bytes(xs: &[u8]) -> &[u8]`
- Returns `permutation(result, xs)`
- Returns `len(result) == len(xs)`
";
    let sym_imp = r"pub fn has_zero(xs: &[u8]) -> bool {
    // @invariant: 0 <= i and i <= len(xs)
    // @invariant: not exists(j, 0, i, load_u8(xs, j) == 0)
    for i in 0..xs.len() {
        if xs[i] == 0 {
            return true;
        }
    }
    false
}
pub fn identity_bytes(xs: &[u8]) -> &[u8] {
    xs
}
";
    let rep_sym = run_pair(sym_spec, sym_imp);
    assert!(rep_sym.passed, "diags: {:?}", rep_sym.diagnostics);
    assert_eq!(rep_sym.summary.proofs_proved, 2);

    // 4. Symbolic `permutation` refutes dropping elements (returning empty slice).
    let bad_sym_perm = run_pair(
        r"# demo/bad_sym_perm
## Permissions
- Only: `pure`
## Behavior
### `drop_all(xs: &[u8]) -> &[u8]`
- Returns `permutation(result, xs)`
",
        "pub fn drop_all(_xs: &[u8]) -> &[u8] { b\"\" }\n",
    );
    assert!(!bad_sym_perm.passed);
    assert_eq!(bad_sym_perm.stage, "proof");

    // 5. BV mode rejects `exists`, `count`, and `permutation` fail-closed.
    for (name, contract) in [
        ("exists", "exists(i, 0, 2, i == 0)"),
        ("count", "count(i, 0, 2, i == 0) == 1"),
        ("permutation", "permutation(xs, xs)"),
    ] {
        let bv_rep = run_pair(
            &format!(
                "# demo/bv\n## Permissions\n- Only: `pure`\n## Limits\n- Overflow: bv\n## Behavior\n### `f(xs: &[i64; 2]) -> bool`\n- Returns `result == ({contract})`\n"
            ),
            "pub fn f(_xs: &[i64; 2]) -> bool { true }\n",
        );
        assert!(!bv_rep.passed, "{name} must fail closed in bv mode");
        assert_eq!(bv_rep.stage, "proof");
        assert!(
            bv_rep.diagnostics[0].message.contains("bit-vector"),
            "unexpected diag for {name}: {:?}",
            bv_rep.diagnostics
        );
    }
}

// =========================================================================
// 3. Stage 10 `vacuity` (bool, int, string, bytes) & `## Expect Failure`
// =========================================================================

#[test]
fn vacuity_catches_surviving_trivial_stubs_for_bool_int_string_and_bytes() {
    // 1. bool vacuous tautology (`true` survives)
    let vac_bool = run_pair(
        "# t/vb\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i64) -> bool`\n- Returns `result == true or result == false`\n",
        "pub fn f(x: i64) -> bool { x > 0 }\n",
    );
    assert!(!vac_bool.passed);
    assert_eq!(vac_bool.stage, "vacuity");
    assert_eq!(
        vac_bool.summary.stub_checks,
        Some(CompletenessMetric { count: 0, total: 1 })
    );
    let w_bool = vac_bool.diagnostics[0].witness.as_ref().expect("witness");
    assert_eq!(w_bool.kind.as_deref(), Some("vacuity"));
    assert_eq!(w_bool.actual, Some(json!(true)));
    assert!(vac_bool.validate().is_ok());

    // 2. int vacuous (`0` survives)
    let vac_int = run_pair(
        "# t/vi\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i64) -> i64`\n- Returns `result >= 0`\n",
        "pub fn f(x: i64) -> i64 { if x > 0 { x } else { 0 } }\n",
    );
    assert!(!vac_int.passed);
    assert_eq!(vac_int.stage, "vacuity");
    let w_int = vac_int.diagnostics[0].witness.as_ref().expect("witness");
    assert_eq!(w_int.kind.as_deref(), Some("vacuity"));
    assert_eq!(w_int.actual, Some(json!(0)));

    // 3. string vacuous (`""` survives)
    let vac_str = run_pair(
        "# t/vs\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(s: &str) -> &str`\n- Given `is_ascii(s)`\n- Returns `is_ascii(result)`\n",
        "pub fn f(s: &str) -> &str { s }\n",
    );
    assert!(!vac_str.passed);
    assert_eq!(vac_str.stage, "vacuity");
    let w_str = vac_str.diagnostics[0].witness.as_ref().expect("witness");
    assert_eq!(w_str.kind.as_deref(), Some("vacuity"));
    assert_eq!(w_str.actual, Some(json!("")));

    // 4. bytes vacuous (`""` survives)
    let vac_bytes = run_pair(
        "# t/vbytes\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(b: &[u8]) -> &[u8]`\n- Returns `len(result) <= len(b)`\n",
        "pub fn f(b: &[u8]) -> &[u8] { b }\n",
    );
    assert!(!vac_bytes.passed);
    assert_eq!(vac_bytes.stage, "vacuity");
    let w_bytes = vac_bytes.diagnostics[0].witness.as_ref().expect("witness");
    assert_eq!(w_bytes.kind.as_deref(), Some("vacuity"));
    assert_eq!(w_bytes.actual, Some(json!("")));

    // 5. `## Expect Failure` with `- Stage: vacuity` passes on a vacuous spec.
    let ef_vac = run_pair(
        "# t/efv\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i64) -> bool`\n- Returns `result == true or result == false`\n\n## Expect Failure\n- Stage: `vacuity`\n",
        "pub fn f(x: i64) -> bool { x > 0 }\n",
    );
    assert!(ef_vac.passed, "diags: {:?}", ef_vac.diagnostics);
    assert_eq!(ef_vac.stage, "ok");

    // 6. Report validation rejects `stub_checks.count > stub_checks.total`.
    let mut bad_rep = VerifyReport::tool_error("ok");
    bad_rep.passed = true;
    bad_rep.stage = "ok".to_string();
    bad_rep.diagnostics.clear();
    bad_rep.summary.stub_checks = Some(CompletenessMetric { count: 2, total: 1 });
    assert!(bad_rep.validate().is_err());
}

// =========================================================================
// 4. Backward-Compatible Federation Ingestion (v0.3 / v0.4 / v0.5)
// =========================================================================

#[test]
fn federation_accepts_v03_v04_and_v05_receipts() {
    for (report_ver, core_ver, profile_ver) in [
        (
            "verifiedmark-report/0.3",
            "verifiedmark-core/0.3",
            "verifiedmark-wasm/0.3",
        ),
        (
            "verifiedmark-report/0.4",
            "verifiedmark-core/0.4",
            "verifiedmark-wasm/0.4",
        ),
        (
            "verifiedmark-report/0.5",
            "verifiedmark-core/0.5",
            "verifiedmark-wasm/0.5",
        ),
    ] {
        let tmp = TempDir::new().unwrap();
        let foreign_spec = write_file(
            tmp.path(),
            "native.wasm.v.md",
            "# foreign/native\n\n## Permissions\n- Only: `pure`\n",
        );
        let foreign_src = write_file(tmp.path(), "native.trn", "(module native)\n");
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
        let mut checked_inputs = BTreeMap::new();
        checked_inputs.insert("native.trn".to_string(), src_digest);
        let mut digests = BTreeMap::new();
        digests.insert("native.wasm.v.md".to_string(), spec_digest.clone());
        let receipt = VerifyReport {
            schema_version: report_ver.to_string(),
            profile: profile_ver.to_string(),
            tool: Some(ToolInfo {
                name: "terrane".to_string(),
                version: "0.10.0".to_string(),
            }),
            passed: true,
            stage: "ok".to_string(),
            message: Some("ok".to_string()),
            summary: VerifySummary::default(),
            diagnostics: Vec::new(),
            reports: None,
            digests: Some(digests),
            evidence: Some(vec![VerificationEvidence {
                spec: "native.wasm.v.md".to_string(),
                spec_digest,
                core: core_ver.to_string(),
                profile: profile_ver.to_string(),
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
                artifact: None,
                eligible: true,
            }]),
            extensions: None,
        };
        let sidecar = tmp.path().join("native.wasm.v.md.verified.json");
        std::fs::write(&sidecar, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();

        let rep = verify_paths(&[consumer], &opts_no_cache()).unwrap();
        assert!(
            rep.passed,
            "receipt {report_ver}/{core_ver} should be accepted: {:?}",
            rep.diagnostics
        );
    }
}
