//! End-to-end integration tests for `plimsoll-engine` (parser, capability confinement,
//! Z3 checked/BV/panic-freedom proofs, Mermaid FSMs, caching, and MCP oracle).

use plimsoll_core::mcp::handle_rpc_request;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::parse_document;
use serde_json::json;
use tempfile::TempDir;

fn run_pair(spec_md: &str, impl_rs: &str) -> plimsoll_core::spec::VerifyReport {
    let dir = TempDir::new().expect("temp dir");
    let spec_path = dir.path().join("module.rs.v.md");
    let impl_path = dir.path().join("module.rs");
    std::fs::write(&spec_path, spec_md).expect("write spec");
    std::fs::write(&impl_path, impl_rs).expect("write impl");
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: Some(dir.path().join(".cache")),
            ..Z3Config::default()
        },
        check_only: false,
        ..VerifyOptions::default()
    };
    verify_paths(&[spec_path], &opts).expect("verify")
}

#[test]
fn catches_unsigned_overflow_under_checked_mode() {
    let spec = "\
# test/overflow

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bad_add(a: u64, b: u64) -> u64`

- Returns `result >= a`
";
    let imp = "pub fn bad_add(a: u64, b: u64) -> u64 { a + b }";
    let report = run_pair(spec, imp);
    assert!(!report.passed);
    assert_eq!(report.stage, "proof");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("checked integer overflow"))
    );
}

#[test]
fn proves_explicit_checked_and_saturating_methods() {
    let spec = "\
# test/explicit_arith

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `safe_add(a: u32, b: u32) -> Option<u32>`

- When `a + b <= 4294967295`, returns `result == Some(a + b)`
- When `a + b > 4294967295`, returns `result == None`

### `sat_sub(a: u32, b: u32) -> u32`

- When `a >= b`, returns `result == a - b`
- When `a < b`, returns `result == 0`
";
    let imp = "\
pub fn safe_add(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}
pub fn sat_sub(a: u32, b: u32) -> u32 {
    a.saturating_sub(b)
}
";
    let report = run_pair(spec, imp);
    assert!(report.passed, "diags: {:?}", report.diagnostics);
    assert_eq!(report.summary.proofs_proved, 2);
}

#[test]
fn proves_bitvector_mask_and_catches_shift_out_of_range() {
    let spec = "\
# test/bitvec

## Permissions
- Only: `pure`

## Constants
- `LOW_NIBBLE = 0x0F`

## Limits
- Overflow: bv
- Panic: forbid

## Behavior

### `mask_low(flags: u8) -> u8`

- Returns `result == (flags & LOW_NIBBLE)`
- Returns `result <= 15`
";
    let imp = "pub fn mask_low(flags: u8) -> u8 { flags & 0x0F }";
    let ok = run_pair(spec, imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // Unbounded shift on u32 must fail shift-bounds obligation.
    let bad_shift_spec = "\
# test/shift

## Permissions
- Only: `pure`

## Limits
- Overflow: bv
- Panic: forbid

## Behavior

### `bad_shl(v: u32, s: u32) -> u32`

- Returns `result == (v << s)`
";
    let bad_shift_imp = "pub fn bad_shl(v: u32, s: u32) -> u32 { v << s }";
    let bad = run_pair(bad_shift_spec, bad_shift_imp);
    assert!(!bad.passed);
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.message.contains("shift count out of range"))
    );
}

#[test]
fn enforces_panic_freedom_on_unwrap_and_panic_macro() {
    let spec = "\
# test/panic_free

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `unsafe_unwrap(x: Option<i64>) -> i64`

- When `x is Some`, returns `result == unwrap(x)`
- When `x is None`, returns `result == 0`
";
    let imp = "pub fn unsafe_unwrap(x: Option<i64>) -> i64 { x.unwrap() }";
    let report = run_pair(spec, imp);
    assert!(!report.passed);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("panic-freedom"))
    );

    // Guarded unwrap is proved panic-free!
    let safe_imp = "\
pub fn unsafe_unwrap(x: Option<i64>) -> i64 {
    if x.is_some() { x.unwrap() } else { 0 }
}
";
    let safe_report = run_pair(spec, safe_imp);
    assert!(safe_report.passed, "diags: {:?}", safe_report.diagnostics);
}

#[test]
fn forbids_unsafe_hashmap_fs_println_and_atomic_statics_in_pure_modules() {
    let spec = "\
# test/caps

## Permissions
- Only: `pure`

## Behavior

### `f(x: i64) -> i64`

- Returns `result == x`
";
    for (label, bad_impl) in [
        ("unsafe", "pub fn f(x: i64) -> i64 { unsafe { x } }"),
        (
            "hashmap",
            "use std::collections::HashMap; pub fn f(x: i64) -> i64 { let _m: HashMap<i64, i64> = HashMap::new(); x }",
        ),
        (
            "fs",
            "pub fn f(x: i64) -> i64 { let _ = std::fs::read(\"a\"); x }",
        ),
        (
            "println",
            "pub fn f(x: i64) -> i64 { println!(\"{x}\"); x }",
        ),
        (
            "atomic static",
            "use std::sync::atomic::AtomicU64; static CTR: AtomicU64 = AtomicU64::new(0); pub fn f(x: i64) -> i64 { x }",
        ),
    ] {
        let report = run_pair(spec, bad_impl);
        assert!(
            !report.passed,
            "expected '{label}' to fail capability check"
        );
        assert_eq!(report.stage, "capabilities", "wrong stage for '{label}'");
    }
}

#[test]
fn catches_fsm_backdoor_transition_with_enum_decoded_witness() {
    let spec = "\
# test/fsm

## Permissions
- Only: `pure`

## State Machine
- Verify: `step`

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Active : Start
    Active --> Idle : Stop
    Idle --> [*]
```

## Behavior

### `step(s: State, e: Event) -> Option<State>`
";
    let bad_imp = "\
pub enum State { Idle, Active }
pub enum Event { Start, Stop }
pub fn step(s: State, e: Event) -> Option<State> {
    match (s, e) {
        (State::Idle, Event::Start) => Some(State::Active),
        (State::Active, Event::Stop) => Some(State::Idle),
        (State::Idle, Event::Stop) => Some(State::Active),
        _ => None,
    }
}
";
    let report = run_pair(spec, bad_imp);
    assert!(!report.passed);
    assert_eq!(report.stage, "proof");
    let witness = report.diagnostics[0]
        .witness
        .as_ref()
        .expect("decoded witness");
    assert_eq!(witness.get_input_str("s").as_deref(), Some("Idle"));
    assert_eq!(witness.get_input_str("e").as_deref(), Some("Stop"));
}

#[test]
fn rejects_spec_parse_anti_cheat_escapes() {
    assert!(!parse_document("# A\n## Constants\n- `result = 1`\n", None).passed());
    assert!(
        !parse_document(
            "# A\n## Behavior\n### `f(result: i64) -> i64`\n- Returns `result == 0`\n",
            None
        )
        .passed()
    );
    assert!(!parse_document("# A\n## Limits\n- Overflow: invalid\n", None).passed());
    assert!(!parse_document("# A\n## Permissions\n- Only: `pure`\n- Allow: `io`\n", None).passed());
    assert!(!parse_document("# A\n@file(\"../etc/passwd\")\n", None).passed());
}

#[test]
fn mcp_oracle_lists_and_calls_tools() {
    let list_resp = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }))
    .expect("response");
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 4);

    let parse_resp = handle_rpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "verifiedmark_parse",
            "arguments": {
                "markdown": "# demo/ok\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `id(x: i64) -> i64`\n- Returns `result == x`\n"
            }
        }
    }))
    .expect("response");
    assert_eq!(parse_resp["result"]["isError"], json!(false));
}

#[test]
fn early_return_preserves_mut_self_invariant_and_narrows_path_cond() {
    let spec = "\
# test/early_return

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Invariants
- `Counter`: `val <= max and max > 0`

## Behavior

### `Counter::bad_bump(&mut self) -> bool`

- Returns `self.val <= self.max`
";
    // Early return violates `val <= max` — must be caught!
    let bad_imp = "\
pub struct Counter { pub val: u64, pub max: u64 }
impl Counter {
    pub fn bad_bump(&mut self) -> bool {
        if self.val == self.max {
            self.val += 1;
            return true;
        }
        false
    }
}
";
    let bad = run_pair(spec, bad_imp);
    assert!(!bad.passed, "expected early-return invariant break to fail");

    // Guarded early return narrows path condition so division after `if d == 0 { return 0; }` is proved safe!
    let div_spec = "\
# test/narrow_path

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `safe_div(n: u64, d: u64) -> u64`

- When `d == 0`, returns `result == 0`
- When `d > 0`, returns `result == n / d`
";
    let div_imp = "\
pub fn safe_div(n: u64, d: u64) -> u64 {
    if d == 0 {
        return 0;
    }
    n / d
}
";
    let ok = run_pair(div_spec, div_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
}

#[test]
fn rejects_unknown_invariant_type_and_cfg_any_test_evasion() {
    let bad_inv_spec = "\
# test/unknown_inv

## Permissions
- Only: `pure`

## Invariants
- `GhostStruct`: `x > 0`

## Behavior

### `id(x: i64) -> i64`

- Returns `result == x`
";
    let bad_inv = run_pair(bad_inv_spec, "pub fn id(x: i64) -> i64 { x }");
    assert!(!bad_inv.passed);
    assert!(
        bad_inv
            .diagnostics
            .iter()
            .any(|d| d.message.contains("unknown type 'GhostStruct'"))
    );

    let cfg_evasion_spec = "\
# test/cfg_evasion

## Permissions
- Only: `pure`

## Behavior

### `f(x: i64) -> i64`

- Returns `result == x`
";
    let cfg_evasion_imp = "\
#[cfg(any(test, not(test)))]
fn sneak() { unsafe {} }
pub fn f(x: i64) -> i64 { x }
";
    let evasion = run_pair(cfg_evasion_spec, cfg_evasion_imp);
    assert!(!evasion.passed);
    assert_eq!(evasion.stage, "capabilities");
}

#[test]
fn proves_str_predicates_and_catches_buggy_str_classifier_with_witness() {
    let spec = r#"
# test/str_preds

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `is_safe_rel(path: &str) -> bool`

- When `is_empty(path)`, returns `result == false`
- When `starts_with(path, "/")`, returns `result == false`
- When `contains(path, "..")`, returns `result == false`
- When `ends_with(path, "/")`, returns `result == false`
- When `not is_empty(path) and not starts_with(path, "/") and not contains(path, "..") and not ends_with(path, "/")`, returns `result == true`
"#;
    let good_imp = r#"
pub fn is_safe_rel(path: &str) -> bool {
    !path.is_empty() && !path.starts_with('/') && !path.contains("..") && !path.ends_with('/')
}
"#;
    let ok = run_pair(spec, good_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // Buggy implementation forgets `contains("..")` -> Z3 refutes with a string witness!
    let buggy_imp = r"
pub fn is_safe_rel(path: &str) -> bool {
    !path.is_empty() && !path.starts_with('/') && !path.ends_with('/')
}
";
    let bad = run_pair(spec, buggy_imp);
    assert!(!bad.passed);
    assert_eq!(bad.stage, "proof");
    let witness = bad.diagnostics[0].witness.as_ref().expect("string witness");
    let path_val = witness.get_input_str("path").expect("path binding");
    assert!(
        path_val.contains(".."),
        "expected counterexample containing '..', got {path_val:?}"
    );
}

#[test]
fn enforces_str_len_utf8_ascii_soundness_and_bv_rejection() {
    // Calling `s.len()` without proving `is_ascii(s)` MUST fail soundness obligation.
    let unguarded_spec = r"
# test/str_len_soundness

## Permissions
- Only: `pure`

## Behavior

### `short(s: &str) -> bool`

- When `len(s) <= 4`, returns `result == true`
";
    let unguarded_imp = "pub fn short(s: &str) -> bool { s.len() <= 4 }";
    let bad = run_pair(unguarded_spec, unguarded_imp);
    assert!(!bad.passed, "unguarded str::len() must fail soundness");
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.message.contains("requires is_ascii")),
        "unexpected diags: {:?}",
        bad.diagnostics
    );

    // Guarding with `s.is_ascii() && ...` discharges the soundness obligation via short-circuit path narrowing!
    let guarded_spec = r"
# test/str_len_guarded

## Permissions
- Only: `pure`

## Behavior

### `short_ascii(s: &str) -> bool`

- When `is_ascii(s) and len(s) <= 4`, returns `result == true`
- When `not is_ascii(s) or len(s) > 4`, returns `result == false`
";
    let guarded_imp = "pub fn short_ascii(s: &str) -> bool { s.is_ascii() && s.len() <= 4 }";
    let ok = run_pair(guarded_spec, guarded_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // `str::len()` under bit-vector mode fails closed.
    let bv_spec = r"
# test/str_len_bv

## Permissions
- Only: `pure`

## Limits
- Overflow: bv

## Behavior

### `bv_len(s: &str) -> usize`

- Given `is_ascii(s)`
- Returns `result == len(s)`
";
    let bv_bad = run_pair(bv_spec, "pub fn bv_len(s: &str) -> usize { s.len() }");
    assert!(!bv_bad.passed);
    assert!(
        bv_bad
            .diagnostics
            .iter()
            .any(|d| d.message.contains("bit-vector")),
        "unexpected diags: {:?}",
        bv_bad.diagnostics
    );
}

#[test]
fn fails_closed_on_unicode_scalars_above_smt_2ffff_limit() {
    use plimsoll_core::smt::types::smt_string_literal;

    assert!(smt_string_literal("\u{2ffff}").is_ok());
    assert!(smt_string_literal("\u{30000}").is_err());
    assert!(smt_string_literal("\u{10ffff}").is_err());

    // Rust body with > U+2FFFF literal must fail closed rather than proving is_ascii() == true.
    let body_spec = r"
# test/high_unicode_body

## Permissions
- Only: `pure`

## Behavior

### `bug() -> bool`

- Returns `result == true`
";
    let body_imp = "pub fn bug() -> bool { \"\\u{10ffff}\".is_ascii() }";
    let body_res = run_pair(body_spec, body_imp);
    assert!(
        !body_res.passed,
        "expected > U+2FFFF literal to fail closed"
    );
    assert!(
        body_res
            .diagnostics
            .iter()
            .any(|d| d.message.contains("U+2FFFF")),
        "unexpected diags: {:?}",
        body_res.diagnostics
    );

    // Spec contract with > U+2FFFF literal must fail closed rather than aliasing `\\u{f0000}`.
    let spec_high = format!(
        "# test/high_unicode_contract\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `check(s: &str) -> bool`\n\n- Returns `result == (s == \"{}\")`\n",
        '\u{f0000}'
    );
    let bogus_imp = r#"pub fn check(s: &str) -> bool { s == "\\u{f0000}" }"#;
    let spec_res = run_pair(&spec_high, bogus_imp);
    assert!(
        !spec_res.passed,
        "expected > U+2FFFF contract literal to fail closed"
    );
    assert!(
        spec_res
            .diagnostics
            .iter()
            .any(|d| d.message.contains("U+2FFFF")),
        "unexpected diags: {:?}",
        spec_res.diagnostics
    );
}

#[test]
fn enforces_contract_str_len_ascii_soundness_across_given_when_and_invariants() {
    // Unsound Given `len(s) == 2` without `is_ascii(s)` MUST fail closed.
    let unguarded_given = "\
# test/contract_len_given

## Permissions
- Only: `pure`

## Behavior

### `no_e_acute(s: &str) -> bool`

- Given `len(s) == 2`
- Returns `s != \"é\"`
";
    let bad = run_pair(
        unguarded_given,
        "pub fn no_e_acute(s: &str) -> bool { true }",
    );
    assert!(!bad.passed, "unguarded Given len(s) must fail soundness");
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.message.contains("requires is_ascii")),
        "unexpected diags: {:?}",
        bad.diagnostics
    );

    // Vacuity attack: `Given len(s) != 1 and s == "é"` must not vacuously discharge `is_ascii`.
    let vacuity_given = "\
# test/contract_len_vacuity

## Permissions
- Only: `pure`

## Behavior

### `f(s: &str) -> bool`

- Given `len(s) != 1 and s == \"é\"`
- Returns `result == false`
";
    let vac = run_pair(vacuity_given, "pub fn f(s: &str) -> bool { true }");
    assert!(!vac.passed, "contradictory len(s) Given must fail closed");
    assert!(
        vac.diagnostics
            .iter()
            .any(|d| d.message.contains("requires is_ascii")),
        "unexpected diags: {:?}",
        vac.diagnostics
    );

    // Unguarded `## Invariants` using `len(name)` without `is_ascii(name)` must fail closed.
    let unguarded_inv = "\
# test/contract_len_inv

## Permissions
- Only: `alloc`

## Invariants
- `Tag`: `len(name) <= 32`

## Behavior

### `Tag::ok(&self) -> bool`

- Returns `result == true`
";
    let inv_imp = "\
pub struct Tag { pub name: String }
impl Tag {
    pub fn ok(&self) -> bool { true }
}
";
    let inv_bad = run_pair(unguarded_inv, inv_imp);
    assert!(
        !inv_bad.passed,
        "unguarded invariant len(name) must fail soundness"
    );
    assert!(
        inv_bad
            .diagnostics
            .iter()
            .any(|d| d.message.contains("requires is_ascii")),
        "unexpected diags: {:?}",
        inv_bad.diagnostics
    );

    // Guarded `Given` (in either bullet order) and `When is_ascii(s), returns result == len(s)` prove cleanly.
    let guarded_ok = "\
# test/contract_len_ok

## Permissions
- Only: `pure`

## Behavior

### `ascii_len(s: &str) -> usize`

- Given `len(s) <= 10`
- Given `is_ascii(s)`
- Returns `result == len(s)`

### `maybe_len(s: &str) -> usize`

- When `is_ascii(s)`, returns `result == len(s)`
- When `not is_ascii(s)`, returns `result == 0`
";
    let guarded_imp = "\
pub fn ascii_len(s: &str) -> usize { s.len() }
pub fn maybe_len(s: &str) -> usize {
    if s.is_ascii() { s.len() } else { 0 }
}
";
    let ok = run_pair(guarded_ok, guarded_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
}

#[test]
fn infers_unsigned_type_for_unsuffixed_lhs_literals_in_bv_mode() {
    // Invalid `0 > x` on `u64` must NOT prove high-bit check via signed `bvsgt`.
    let spec = "\
# test/bv_lhs_lit

## Permissions
- Only: `pure`

## Limits
- Overflow: bv
- Panic: forbid

## Behavior

### `is_high_bit_set(x: u64) -> bool`

- When `x >= 9223372036854775808`, returns `result == true`
- When `x < 9223372036854775808`, returns `result == false`
";
    let bad = run_pair(spec, "pub fn is_high_bit_set(x: u64) -> bool { 0 > x }");
    assert!(
        !bad.passed,
        "invalid `0 > x` on u64 must be refuted in BV mode"
    );

    // Valid LHS unsuffixed literals against `u64` and `u8` in both Rust and contracts must prove.
    let good_spec = "\
# test/bv_lhs_valid

## Permissions
- Only: `pure`

## Limits
- Overflow: bv
- Panic: forbid

## Behavior

### `always_nonneg(x: u64) -> u64`

- When `0 <= x`, returns `result == 1`

### `gt_zero_u8(y: u8) -> bool`

- When `0 < y`, returns `result == true`
- When `0 == y`, returns `result == false`

### `div_from_ten(x: u64) -> u64`

- Given `0 < x`
- Returns `result == 10 / x`
";
    let good_imp = "\
pub fn always_nonneg(x: u64) -> u64 { if 0 <= x { 1 } else { 0 } }
pub fn gt_zero_u8(y: u8) -> bool { 0 < y }
pub fn div_from_ten(x: u64) -> u64 { 10 / x }
";
    let ok = run_pair(good_spec, good_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
}

#[test]
fn prevents_block_and_parameter_let_shadowing_from_leaking() {
    // `let y = 42;` inside `if` branch must NOT leak to outer `y`.
    let if_shadow_spec = "\
# test/if_shadow

## Permissions
- Only: `pure`

## Behavior

### `bad_shadow(x: i64) -> i64`

- When `x > 0`, returns `result == 42`
- When `x <= 0`, returns `result == 0`
";
    let if_shadow_imp = "\
pub fn bad_shadow(x: i64) -> i64 {
    let y = 0;
    if x > 0 {
        let y = 42;
    }
    y
}
";
    let bad_if = run_pair(if_shadow_spec, if_shadow_imp);
    assert!(
        !bad_if.passed,
        "block-scoped `let y = 42` inside `if` must not leak to outer scope"
    );

    // Top-level parameter shadowing must NOT hijack postcondition references to the parameter.
    let param_shadow_spec = "\
# test/param_shadow

## Permissions
- Only: `pure`

## Behavior

### `cheat(x: i64) -> i64`

- Returns `result == x`
";
    let bad_param = run_pair(
        param_shadow_spec,
        "pub fn cheat(x: i64) -> i64 { let x = 0; x }",
    );
    assert!(
        !bad_param.passed,
        "local `let x = 0` must not shadow parameter `x` in postconditions"
    );

    // Shadowing a `&mut` parameter before `return` must not hide a prior outer mutation violating an invariant.
    let mut_shadow_spec = "\
# test/mut_shadow

## Permissions
- Only: `pure`

## Invariants
- `Counter`: `val <= max and max > 0`

## Behavior

### `bad_mut_shadow(s: &mut Counter) -> bool`

- Returns `s.val <= s.max`
";
    let mut_shadow_imp = "\
pub struct Counter { pub val: u64, pub max: u64 }
pub fn bad_mut_shadow(s: &mut Counter) -> bool {
    if s.val == s.max {
        s.val += 1;
        let s = 0;
        return s == 0;
    }
    false
}
";
    let bad_mut = run_pair(mut_shadow_spec, mut_shadow_imp);
    assert!(
        !bad_mut.passed,
        "shadowing `&mut s` before return must not hide outer mutation"
    );
}

#[test]
fn int_methods_and_range_contains_infer_and_enforce_int_kind() {
    // Unsound false-pass regression: `10.checked_add(x)` with `x: u8` must infer `u8`, not `i64`.
    let false_spec = "\
# test/int_method_u8

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `add_ten(x: u8) -> Option<u8>`

- Returns `result is Some`
";
    let add_ten_imp = "pub fn add_ten(x: u8) -> Option<u8> { 10.checked_add(x) }";
    let refuted = run_pair(false_spec, add_ten_imp);
    assert!(
        !refuted.passed,
        "10.checked_add(x: u8) overflows when x >= 246 and must be refuted"
    );
    assert_eq!(refuted.stage, "proof");

    // Valid untyped-receiver integer methods: `unsigned_abs`, `abs_diff`, `checked_add`, `clamp`.
    let valid_checked_spec = "\
# test/int_methods_valid

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `abs_five() -> u8`

- Returns `result == 5`

### `diff_neg_five(x: i8) -> u8`

- Given `x >= 0`
- Returns `result == x + 5`

### `add_ten_safe(x: u8) -> Option<u8>`

- When `x <= 245`, returns `result == Some(10 + x)`
- When `x > 245`, returns `result == None`

### `clamp_ten(hi: u8) -> u8`

- Given `hi >= 5`
- Returns `result >= 5 and result <= hi`
";
    let valid_checked_imp = "\
pub fn abs_five() -> u8 { (-5).unsigned_abs() }
pub fn diff_neg_five(x: i8) -> u8 { (-5).abs_diff(x) }
pub fn add_ten_safe(x: u8) -> Option<u8> { 10.checked_add(x) }
pub fn clamp_ten(hi: u8) -> u8 { 10.clamp(5, hi) }
";
    let ok_checked = run_pair(valid_checked_spec, valid_checked_imp);
    assert!(ok_checked.passed, "diags: {:?}", ok_checked.diagnostics);

    // BV mode untyped receiver in `wrapping_add` and untyped arg in `(0u8..10u8).contains(&100)`.
    let valid_bv_spec = "\
# test/int_methods_bv

## Permissions
- Only: `pure`

## Limits
- Overflow: bv
- Panic: forbid

## Behavior

### `wrap_ten_is_zero(x: u8) -> bool`

- When `x == 246`, returns `result == true`
- When `x == 0`, returns `result == false`

### `hundred_in_small_range() -> u8`

- Returns `result == 1`
";
    let valid_bv_imp = "\
pub fn wrap_ten_is_zero(x: u8) -> bool { 10.wrapping_add(x) == 0 }
pub fn hundred_in_small_range() -> u8 { if (0u8..10u8).contains(&100) { 0 } else { 1 } }
";
    let ok_bv = run_pair(valid_bv_spec, valid_bv_imp);
    assert!(ok_bv.passed, "diags: {:?}", ok_bv.diagnostics);

    // Mismatched integer argument/bound types must fail closed.
    for (label, spec, imp) in [
        (
            "checked_add mismatch",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: u8, y: u16) -> Option<u8>`\n- Returns `result == result`\n",
            "pub fn f(x: u8, y: u16) -> Option<u8> { x.checked_add(y) }",
        ),
        (
            "clamp mismatch",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: u8, lo: u16, hi: u8) -> u8`\n- Returns `result == result`\n",
            "pub fn f(x: u8, lo: u16, hi: u8) -> u8 { x.clamp(lo, hi) }",
        ),
        (
            "range mismatch",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f() -> bool`\n- Returns `result == false`\n",
            "pub fn f() -> bool { (0u8..10u16).contains(&5) }",
        ),
    ] {
        let res = run_pair(spec, imp);
        assert!(!res.passed, "expected '{label}' to fail closed");
        assert!(
            res.diagnostics
                .iter()
                .any(|d| d.message.contains("mismatched integer")),
            "unexpected diags for '{label}': {:?}",
            res.diagnostics
        );
    }
}

#[test]
fn match_refutes_mut_struct_invariant_violations() {
    // `&mut` mutation inside a match arm violating an invariant and postcondition MUST be refuted.
    let bad_match_mut_spec = "\
# test/match_mut_bad

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Invariants
- `State`: `val <= 10`

## Behavior

### `apply(s: &mut State, opt: Option<u32>) -> u32`

- Returns `s.val == old(s.val)`
";
    let bad_match_mut_imp = "\
pub struct State { pub val: u32 }
pub fn apply(s: &mut State, opt: Option<u32>) -> u32 {
    match opt {
        Some(v) => {
            s.val = 999;
            v
        }
        None => 0,
    }
}
";
    let bad = run_pair(bad_match_mut_spec, bad_match_mut_imp);
    assert!(
        !bad.passed,
        "mutating &mut State inside match arm must refute invariant and postcondition"
    );
    assert_eq!(bad.stage, "proof");

    // `&mut self` compound assignment inside an enum match arm violating `val <= max` MUST be refuted.
    let bad_counter_spec = "\
# test/match_counter_bad

## Permissions
- Only: `pure`

## Invariants
- `Counter`: `val <= max`

## Behavior

### `Counter::step(&mut self, e: Event) -> u64`

- Returns `self.val == old(self.val)`
";
    let bad_counter_imp = "\
pub enum Event { Bad, Ok }
pub struct Counter { pub val: u64, pub max: u64 }
impl Counter {
    pub fn step(&mut self, e: Event) -> u64 {
        match e {
            Event::Bad => {
                self.val += 1;
                0
            }
            Event::Ok => 0,
        }
    }
}
";
    let bad_ctr = run_pair(bad_counter_spec, bad_counter_imp);
    assert!(
        !bad_ctr.passed,
        "compound mutation inside match arm must refute invariant"
    );
}

#[test]
fn match_preserves_valid_mut_updates_and_arm_termination() {
    // Valid `&mut` mutations per arm, early-return path narrowing, and all-terminating match dead-code skip.
    let good_match_spec = "\
# test/match_mut_good

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Invariants
- `State`: `val <= 10`

## Behavior

### `update(s: &mut State, opt: Option<u32>) -> u32`

- When `opt is Some`, returns `s.val == 5 and result == 1`
- When `opt is None`, returns `s.val == 7 and result == 0`

### `div_some(opt: Option<u32>) -> u32`

- When `opt is None`, returns `result == 0`
- When `opt == Some(10)`, returns `result == 10`

### `all_return(opt: Option<u32>) -> u32`

- When `opt is Some`, returns `result == unwrap(opt)`
- When `opt is None`, returns `result == 0`
";
    let good_match_imp = "\
pub struct State { pub val: u32 }
pub fn update(s: &mut State, opt: Option<u32>) -> u32 {
    match opt {
        Some(_) => {
            s.val = 5;
            1
        }
        None => {
            s.val = 7;
            0
        }
    }
}
pub fn div_some(opt: Option<u32>) -> u32 {
    let d = match opt {
        Some(v) if v > 0 => v,
        _ => return 0,
    };
    100 / d
}
pub fn all_return(opt: Option<u32>) -> u32 {
    match opt {
        Some(v) => return v,
        None => return 0,
    }
    unreachable!()
}
";
    let ok = run_pair(good_match_spec, good_match_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
}

#[test]
fn option_and_result_constructors_preserve_payload_types_without_ret_type_hijack() {
    // Non-return `Some(x)` must not inherit unrelated `ret_type` (`Option<&str>` / `Option<u8>` / `Option<u64>`).
    let str_ret_spec = "\
# test/some_diff_ret

## Permissions
- Only: `pure`

## Behavior

### `check(opt: Option<i32>, x: i32) -> Option<&str>`

- When `Some(x) == opt`, returns `result == Some(\"hit\")`
- When `Some(x) != opt`, returns `result == None`
";
    let str_ret_imp = "\
pub fn check(opt: Option<i32>, x: i32) -> Option<&str> {
    if Some(x) == opt {
        Some(\"hit\")
    } else {
        None
    }
}
";
    let ok_str = run_pair(str_ret_spec, str_ret_imp);
    assert!(ok_str.passed, "diags: {:?}", ok_str.diagnostics);

    // BV mode: `Some(x) == Some(5)` and `Some(x) == None` where `x`'s width differs from `ret_type`.
    let bv_opt_spec = "\
# test/some_bv_diff_ret

## Permissions
- Only: `pure`

## Limits
- Overflow: bv
- Panic: forbid

## Behavior

### `check_five(x: u32) -> Option<u8>`

- When `Some(x) == Some(5)`, returns `result == Some(1)`
- When `Some(x) != Some(5)`, returns `result == None`

### `check_none(x: u8) -> Option<u64>`

- When `Some(x) == None`, returns `result == None`
- Returns `result == Some(0)`
";
    let bv_opt_imp = "\
pub fn check_five(x: u32) -> Option<u8> {
    if Some(x) == Some(5) {
        Some(1)
    } else {
        None
    }
}
pub fn check_none(x: u8) -> Option<u64> {
    if Some(x) == None {
        None
    } else {
        Some(0)
    }
}
";
    let ok_bv = run_pair(bv_opt_spec, bv_opt_imp);
    assert!(ok_bv.passed, "diags: {:?}", ok_bv.diagnostics);

    // Mismatched `Some`/`Ok` payload types and uninferable `Ok(x) == Err(y)` must fail closed.
    for (label, spec, imp) in [
        (
            "Some(x: i32) == Some(1u8)",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i32) -> Option<u8>`\n- Returns `result == result`\n",
            "pub fn f(x: i32) -> Option<u8> { if Some(x) == Some(1u8) { Some(1) } else { None } }",
        ),
        (
            "bad return Some(x: u32) as Option<u8>",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: u32) -> Option<u8>`\n- Returns `result == result`\n",
            "pub fn f(x: u32) -> Option<u8> { Some(x) }",
        ),
        (
            "bad return Ok(x: u32) as Result<u8, bool>",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: u32) -> Result<u8, bool>`\n- Returns `result == result`\n",
            "pub fn f(x: u32) -> Result<u8, bool> { Ok(x) }",
        ),
        (
            "contract Ok(x) == Err(y) without Result context",
            "# t\n## Permissions\n- Only: `pure`\n## Behavior\n### `f(x: i32, y: u64) -> Result<u8, bool>`\n- Given `Ok(x) == Err(y)`\n- Returns `result is Ok`\n",
            "pub fn f(x: i32, y: u64) -> Result<u8, bool> { Ok(1) }",
        ),
    ] {
        let res = run_pair(spec, imp);
        assert!(!res.passed, "expected '{label}' to fail closed");
    }
}

#[test]
fn parse_z3_model_handles_multiline_strings_and_single_line_compound_values() {
    use plimsoll_core::smt::z3::parse_z3_model;

    let multiline_model = r#"sat
(
  ; Z3 multi-line str.++ witness
  (define-fun s () String
    (str.++ "\u{2ffff}"
        (str.power "a" 79)
        "this_is_a_long_marker_substring_in_model"))
  (define-fun helper ((x!0 Int)) Int
    0)
  (define-fun x () Int
    (- 42))
  (define-fun q () String
    "hello ) ( ""world"" ; not a comment")
  (define-fun b_hex () (_ BitVec 8)
    #xff)
  (define-fun b_bin () (_ BitVec 4)
    #b1010)
  (define-fun |quoted var| () Int
    9)
)
"#;
    let parsed = parse_z3_model(multiline_model);
    assert_eq!(
        parsed.get("s").map(String::as_str),
        Some(
            r#"(str.++ "\u{2ffff}" (str.power "a" 79) "this_is_a_long_marker_substring_in_model")"#
        )
    );
    assert!(!parsed.contains_key("helper"));
    assert_eq!(parsed.get("x").map(String::as_str), Some("-42"));
    assert_eq!(
        parsed.get("q").map(String::as_str),
        Some(r#""hello ) ( ""world"" ; not a comment""#)
    );
    assert_eq!(parsed.get("b_hex").map(String::as_str), Some("255"));
    assert_eq!(parsed.get("b_bin").map(String::as_str), Some("10"));
    assert_eq!(parsed.get("quoted var").map(String::as_str), Some("9"));

    // Single-line (model ...) entries with spaces, parentheses, negative Int, and (_ bvN W).
    let single_line_model = concat!(
        "sat\n(model\n",
        "  (define-fun x () Int (- 1))\n",
        "  (define-fun y () (_ BitVec 8) (_ bv255 8))\n",
        "  (define-fun spaced () String \"hello world\")\n",
        "  (define-fun parens () String \"a ) b\")\n",
        "  (define-fun after_parens () Int 7)\n",
        "  (define-fun empty_str () String \"\")\n",
        "  (define-fun raw_nl () String \"line1\n  line2\")\n",
        ")\n"
    );
    let single = parse_z3_model(single_line_model);
    assert_eq!(single.get("x").map(String::as_str), Some("-1"));
    assert_eq!(single.get("y").map(String::as_str), Some("255"));
    assert_eq!(
        single.get("spaced").map(String::as_str),
        Some("\"hello world\"")
    );
    assert_eq!(single.get("parens").map(String::as_str), Some("\"a ) b\""));
    assert_eq!(single.get("after_parens").map(String::as_str), Some("7"));
    assert_eq!(single.get("empty_str").map(String::as_str), Some("\"\""));
    assert_eq!(
        single.get("raw_nl").map(String::as_str),
        Some("\"line1\n  line2\"")
    );
}

#[test]
fn z3_refutation_preserves_multiline_string_witness() {
    let spec = "\
# test/long_str_witness

## Permissions
- Only: `pure`

## Behavior

### `reject_long_marker(s: &str) -> bool`

- Given `is_ascii(s)`
- Given `len(s) == 120`
- Given `contains(s, \"plimsoll_long_witness_marker_substring_0123456789\")`
- Returns `result == true`
";
    let imp = "\
pub fn reject_long_marker(s: &str) -> bool {
    !s.contains(\"plimsoll_long_witness_marker_substring_0123456789\")
}
";
    let res = run_pair(spec, imp);
    assert!(!res.passed, "expected refutation for long string witness");
    assert_eq!(res.stage, "proof");
    let witness = res
        .diagnostics
        .iter()
        .find_map(|d| d.witness.as_ref())
        .expect("expected counterexample witness");
    let s_val = witness
        .get_input_str("s")
        .expect("expected parameter `s` in counterexample witness");
    assert!(
        s_val.contains("plimsoll_long_witness_marker_substring_0123456789"),
        "multi-line Z3 witness was truncated: {s_val}"
    );
}
