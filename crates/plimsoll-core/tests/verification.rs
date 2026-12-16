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
    assert_eq!(report.summary.functions_proved, 2);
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

- Returns `result == result`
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

## States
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
    assert_eq!(witness.get("s").map(String::as_str), Some("Idle"));
    assert_eq!(witness.get("e").map(String::as_str), Some("Stop"));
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
    assert_eq!(tools.len(), 3);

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
