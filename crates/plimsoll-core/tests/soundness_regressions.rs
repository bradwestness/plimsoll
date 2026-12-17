//! Regression tests for SMT lowering and export parity soundness fixes:
//! - Constant match patterns and ambiguous unit enum variants (`pat_match.rs`)
//! - Short-circuit `&&` / `||` termination, path narrowing, and `&mut` env merging (`rust_ops.rs`)
//! - Function parameter name parity between specs and Rust implementations (`exports.rs`)
//! - `&[u8]` byte-slice `u8` <-> `(_ BitVec 8)` width conversions in `bv32`/`bv64` (`slices.rs`)
//! - `tag(...)` contract helper sort conversion in BV overflow modes (`contract_calls.rs`)
//! - Stale-snapshot preservation for RHS mutations in `=` and `+=` (`structs.rs`)
//! - Fail-closed `u8` range validation for byte-slice literals/expressions (`slices.rs`, `calls.rs`)

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::smt::slices::smt_bv8_to_u8;
use plimsoll_core::spec::OverflowMode;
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
fn constant_match_patterns_and_ambiguous_unit_enum_variants_are_not_wildcards() {
    let clamp_imp = r"
const LIMIT: u64 = 10;

pub fn clamp_at_limit(x: u64) -> u64 {
    match x {
        LIMIT => 0,
        _ => x,
    }
}
";
    // False contract MUST be refuted (LIMIT must not match as a wildcard).
    let false_spec = r"
# test/const_pat_false

## Permissions
- Only: `pure`

## Behavior

### `clamp_at_limit(x: u64) -> u64`
- Returns `result == 0`
";
    let bad = run_pair(false_spec, clamp_imp);
    assert!(!bad.passed, "false constant-pattern contract must fail");

    // True contract MUST prove cleanly.
    let true_spec = r"
# test/const_pat_true

## Permissions
- Only: `pure`

## Behavior

### `clamp_at_limit(x: u64) -> u64`
- When `x == 10`, returns `result == 0`
- When `x != 10`, returns `result == x`
";
    let ok = run_pair(true_spec, clamp_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // Panic in fallback arm after constant pattern MUST NOT be vacuously proved unreachable.
    let panic_spec = r"
# test/const_pat_panic

## Permissions
- Only: `pure`

## Limits
- Panic: forbid

## Behavior

### `must_be_magic(x: u64) -> u64`
- Returns `result == 1`
";
    let panic_imp = r#"
const MAGIC: u64 = 42;
pub fn must_be_magic(x: u64) -> u64 {
    match x {
        MAGIC => 1,
        _ => panic!("bad"),
    }
}
"#;
    let panic_res = run_pair(panic_spec, panic_imp);
    assert!(
        !panic_res.passed,
        "reachable panic after constant match arm must fail"
    );

    // Computed non-literal constant in match pattern MUST fail closed instead of binding wildcard.
    let computed_spec = r"
# test/const_pat_computed

## Permissions
- Only: `pure`

## Behavior

### `check(x: u64) -> u64`
- Returns `result == 1`
";
    let computed_imp = r"
const COMPUTED: u64 = 1 + 2;
pub fn check(x: u64) -> u64 {
    match x {
        COMPUTED => 1,
        _ => 0,
    }
}
";
    let computed_res = run_pair(computed_spec, computed_imp);
    assert!(
        !computed_res.passed,
        "computed constant pattern must fail closed"
    );
}

#[test]
fn ambiguous_unit_enum_variants_resolve_against_scrutinee_enum() {
    let enum_imp = r"
pub enum Color { Red, Green }
pub enum Light { Red, Yellow }

pub fn color_code(c: Color) -> u64 {
    match c {
        Red => 1,
        Green => 2,
    }
}
";
    let enum_false_spec = r"
# test/ambig_enum_false

## Permissions
- Only: `pure`

## Behavior

### `color_code(c: Color) -> u64`
- Returns `result == 1`
";
    let enum_bad = run_pair(enum_false_spec, enum_imp);
    assert!(
        !enum_bad.passed,
        "ambiguous unit variant Red must not act as wildcard"
    );

    let enum_true_spec = r"
# test/ambig_enum_true

## Permissions
- Only: `pure`

## Behavior

### `color_code(c: Color) -> u64`
- When `c is Color::Red`, returns `result == 1`
- When `c is Color::Green`, returns `result == 2`
";
    let enum_ok = run_pair(enum_true_spec, enum_imp);
    assert!(enum_ok.passed, "diags: {:?}", enum_ok.diagnostics);
}

#[test]
fn short_circuit_logical_ops_preserve_termination_path_narrowing_and_mut_env() {
    let ret_imp = r"
pub fn and_ret(a: bool) -> u64 {
    let _ = a && return 1;
    99
}

pub fn or_ret(a: bool) -> u64 {
    let _ = a || return 1;
    99
}

pub fn div_safe(x: u64) -> u64 {
    let _ = (x == 0) && return 0;
    100 / x
}
";
    let ret_true_spec = r"
# test/short_circuit_ret

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `and_ret(a: bool) -> u64`
- When `a`, returns `result == 1`
- When `not a`, returns `result == 99`

### `or_ret(a: bool) -> u64`
- When `a`, returns `result == 99`
- When `not a`, returns `result == 1`

### `div_safe(x: u64) -> u64`
- When `x == 0`, returns `result == 0`
- When `x > 0`, returns `result == 100 / x`
";
    let ok = run_pair(ret_true_spec, ret_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);

    // False contract assuming leaked `terminated` -> default 0 MUST fail.
    let false_spec = r"
# test/short_circuit_false

## Permissions
- Only: `pure`

## Behavior

### `and_ret(a: bool) -> u64`
- When `not a`, returns `result == 0`
";
    let bad = run_pair(
        false_spec,
        "pub fn and_ret(a: bool) -> u64 { let _ = a && return 1; 99 }",
    );
    assert!(!bad.passed, "short-circuit && must not leak terminated");
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.message.contains("proof obligation failed")),
        "expected Z3 refutation, got: {:?}",
        bad.diagnostics
    );

    // Post-statement division by zero when cond == false MUST still be caught!
    let div_bug_spec = r"
# test/short_circuit_div_bug

## Permissions
- Only: `pure`

## Limits
- Panic: forbid

## Behavior

### `div_bug(cond: bool, x: u64) -> u64`
- Returns `result >= 0`
";
    let div_bug_imp =
        "pub fn div_bug(cond: bool, x: u64) -> u64 { let _ = cond && { return 0; }; 100 / x }";
    let div_bug = run_pair(div_bug_spec, div_bug_imp);
    assert!(
        !div_bug.passed,
        "post-statement division by zero after conditional && return must fail"
    );
    assert!(
        div_bug
            .diagnostics
            .iter()
            .any(|d| d.message.contains("by zero")),
        "expected division-by-zero proof failure, got: {:?}",
        div_bug.diagnostics
    );
}

#[test]
fn short_circuit_logical_ops_guard_mut_env_and_try_narrowing() {
    let mut_and_try_spec = r"
# test/short_circuit_mut_try

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bump_if(c: &mut Counter, flag: bool) -> bool`
- Given `c.n < 100`
- When `flag`, returns `result == true and c.n == old(c.n) + 1`
- When `not flag`, returns `result == false and c.n == old(c.n)`

### `try_in_and(flag: bool, r: Result<u64, u64>) -> Result<bool, u64>`
- When `not flag`, returns `result == Ok(false)`
- When `flag and r is Err`, returns `result is Err`
- When `flag and r is Ok`, returns `result == Ok(unwrap(r) > 0)`
";
    let mut_and_try_imp = r"
pub struct Counter { pub n: u64 }

pub fn bump_if(c: &mut Counter, flag: bool) -> bool {
    flag && {
        c.n += 1;
        true
    }
}

pub fn try_in_and(flag: bool, r: Result<u64, u64>) -> Result<bool, u64> {
    let ok = flag && (r? > 0);
    Ok(ok)
}
";
    let mut_ok = run_pair(mut_and_try_spec, mut_and_try_imp);
    assert!(mut_ok.passed, "diags: {:?}", mut_ok.diagnostics);

    // Unconditional mutation claim MUST be refuted when flag can be false.
    let mut_bad_spec = r"
# test/short_circuit_mut_bad

## Permissions
- Only: `pure`

## Behavior

### `bump_if(c: &mut Counter, flag: bool) -> bool`
- Given `c.n < 100`
- Returns `c.n == old(c.n) + 1`
";
    let mut_bad = run_pair(
        mut_bad_spec,
        "pub struct Counter { pub n: u64 } pub fn bump_if(c: &mut Counter, flag: bool) -> bool { flag && { c.n += 1; true } }",
    );
    assert!(
        !mut_bad.passed,
        "RHS mutation of && must be guarded by LHS condition"
    );
}

#[test]
fn export_stage_rejects_swapped_parameter_names_and_allows_wildcard() {
    let swapped_spec = r"
# test/swapped_params

## Permissions
- Only: `pure`

## Behavior

### `sub(a: u64, b: u64) -> u64`
- Given `a >= b`
- Returns `result == a - b`
";
    let swapped_imp = "pub fn sub(b: u64, a: u64) -> u64 { a.saturating_sub(b) }";
    let bad = run_pair(swapped_spec, swapped_imp);
    assert!(
        !bad.passed,
        "swapped parameter names must fail export check"
    );
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.stage == "export" && d.message.contains("named 'b'")),
        "unexpected diags: {:?}",
        bad.diagnostics
    );

    let wild_spec = r"
# test/wildcard_param

## Permissions
- Only: `pure`

## Behavior

### `keep_second(unused: u64, x: u64) -> u64`
- Returns `result == x`
";
    let wild_imp = "pub fn keep_second(_: u64, x: u64) -> u64 { x }";
    let ok = run_pair(wild_spec, wild_imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
}

#[test]
fn byte_slices_and_tag_helper_work_across_bv_overflow_modes() {
    {
        let mode = "bv";
        let spec = format!(
            r"
# test/bv_slices_and_tag_{mode}

## Permissions
- Only: `pure`

## Limits
- Overflow: {mode}
- Panic: forbid

## Behavior

### `has_byte(buf: &[u8], b: u8) -> bool`
- Returns `result == contains(buf, b)`

### `starts_ok(buf: &[u8]) -> bool`
- Returns `result == starts_with(buf, [0x4f, 0x4b])`

### `echo_msg(m: Msg) -> Msg`
- When `m is Msg::Empty`, returns `tag(result) == 0`
- When `m is Msg::Val`, returns `tag(result) == 1`

### `echo_color(c: Color) -> Color`
- When `c is Color::Red`, returns `tag(result) == 0`
- When `c is Color::Blue`, returns `tag(result) == 1`
"
        );
        let imp = r"
pub enum Msg { Empty, Val(u32) }
pub enum Color { Red, Blue }

pub fn has_byte(buf: &[u8], b: u8) -> bool {
    buf.contains(&b)
}

pub fn starts_ok(buf: &[u8]) -> bool {
    buf.starts_with(&[0x4f, 0x4b])
}

pub fn echo_msg(m: Msg) -> Msg {
    m
}

pub fn echo_color(c: Color) -> Color {
    c
}
";
        let res = run_pair(&spec, imp);
        assert!(res.passed, "mode={mode} diags: {:?}", res.diagnostics);
        assert_eq!(res.summary.proofs_proved, 4);
    }

    assert_eq!(
        smt_bv8_to_u8("x", OverflowMode::Bv).as_scalar().unwrap().1,
        "x"
    );
    assert_eq!(
        smt_bv8_to_u8("x", OverflowMode::Checked)
            .as_scalar()
            .unwrap()
            .1,
        "(bv2int x)"
    );
}

#[test]
fn assignments_preserve_rhs_mutations_to_sibling_and_target_fields() {
    let imp = r"
pub struct Pair {
    pub a: u64,
    pub b: u64,
}

pub fn update(s: &mut Pair) -> u64 {
    s.a = {
        s.b = 42;
        10
    };
    s.b
}

pub fn compound_update(s: &mut Pair) -> u64 {
    s.a += {
        s.b = 42;
        10
    };
    s.b
}

pub fn compound_same(s: &mut Pair) -> u64 {
    s.a += {
        s.a = 5;
        10
    };
    s.a
}
";
    let ok_spec = r"
# test/assign_rhs_mutations

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `update(s: &mut Pair) -> u64`
- Returns `result == 42 and s.a == 10 and s.b == 42`

### `compound_update(s: &mut Pair) -> u64`
- Given `s.a <= 100`
- Returns `result == 42 and s.a == old(s.a) + 10 and s.b == 42`

### `compound_same(s: &mut Pair) -> u64`
- Returns `result == 15 and s.a == 15`
";
    let ok = run_pair(ok_spec, imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
    assert_eq!(ok.summary.proofs_proved, 3);

    // Stale-snapshot contract claiming `result == old(s.b)` MUST be refuted.
    let stale_spec = r"
# test/assign_stale_false

## Permissions
- Only: `pure`

## Behavior

### `update(s: &mut Pair) -> u64`
- Returns `result == old(s.b)`
";
    let stale = run_pair(
        stale_spec,
        "pub struct Pair { pub a: u64, pub b: u64 } pub fn update(s: &mut Pair) -> u64 { s.a = { s.b = 42; 10 }; s.b }",
    );
    assert!(!stale.passed, "stale snapshot claim must be refuted");
}

#[test]
fn byte_slice_literals_and_expressions_reject_u8_wraparound() {
    // Contract contains(buf, 256) MUST fail closed instead of wrapping to 0x00.
    let bad_contains = run_pair(
        r"
# test/u8_oob_contains

## Permissions
- Only: `pure`

## Behavior

### `has_nul(buf: &[u8]) -> bool`
- When `contains(buf, 256)`, returns `result == true`
",
        "pub fn has_nul(buf: &[u8]) -> bool { buf.contains(&0x00) }",
    );
    assert!(
        !bad_contains.passed,
        "contains(buf, 256) must fail closed, not wrap mod 256"
    );

    // Contract byte list [256] and [-1] MUST fail closed.
    for expr in ["[256]", "[-1]"] {
        let res = run_pair(
            &format!(
                r"
# test/u8_oob_list

## Permissions
- Only: `pure`

## Behavior

### `is_single(buf: &[u8]) -> bool`
- Returns `result == (buf == {expr})`
"
            ),
            "pub fn is_single(buf: &[u8]) -> bool { buf == &[0x00] }",
        );
        assert!(!res.passed, "byte list {expr} must fail closed");
    }

    // Dynamic u8 arithmetic expression [x + 1] without x < 255 guard MUST fail!
    let bad_dyn = run_pair(
        r"
# test/u8_dyn_oob

## Permissions
- Only: `pure`

## Limits
- Overflow: checked

## Behavior

### `check(buf: &[u8], x: u8) -> bool`
- When `buf == [x + 1]`, returns `result == true`
",
        "pub fn check(buf: &[u8], x: u8) -> bool { buf == &[x.wrapping_add(1)] }",
    );
    assert!(
        !bad_dyn.passed,
        "unguarded dynamic byte expression [x + 1] must not wrap mod 256"
    );

    // Rust out-of-range byte literal `buf.contains(&256)` MUST fail closed.
    let bad_rust_lit = run_pair(
        r"
# test/rust_u8_oob

## Permissions
- Only: `pure`

## Behavior

### `has_nul(buf: &[u8]) -> bool`
- Returns `result == contains(buf, 0)`
",
        "pub fn has_nul(buf: &[u8]) -> bool { buf.contains(&256) }",
    );
    assert!(
        !bad_rust_lit.passed,
        "out-of-range Rust literal 256 for u8 must fail closed"
    );

    // Valid signed MIN literal (-128i8) MUST continue to prove cleanly.
    let neg_min = run_pair(
        r"
# test/signed_min_lit

## Permissions
- Only: `pure`

## Limits
- Overflow: checked

## Behavior

### `min_i8() -> i8`
- Returns `result == -128`
",
        "pub fn min_i8() -> i8 { -128i8 }",
    );
    assert!(neg_min.passed, "diags: {:?}", neg_min.diagnostics);
}

#[test]
fn portable_pointer_width_uses_active_bits_for_usize_isize_literals() {
    // 4_000_000_000usize + 1_000_000_000usize compiles on 32-bit targets but overflows u32::MAX.
    let overflow = run_pair(
        r"
# test/portable_usize_overflow

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Pointer width: portable

## Behavior

### `sum() -> usize`
- Returns `result >= 0`
",
        "pub fn sum() -> usize { let a = 4_000_000_000usize; a + 1_000_000_000usize }",
    );
    assert!(
        !overflow.passed,
        "portable usize addition overflowing 32-bit must fail"
    );
    assert!(
        overflow
            .diagnostics
            .iter()
            .any(|d| d.message.contains("[portable 32-bit]")),
        "expected [portable 32-bit] diagnostic, got: {:?}",
        overflow.diagnostics
    );

    // Valid portable spec using usize/isize-suffixed literals must pass both 32-bit and 64-bit.
    let ok = run_pair(
        r"
# test/portable_usize_isize_ok

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Pointer width: portable

## Behavior

### `inc(x: usize) -> usize`
- Given `x < 100`
- Returns `result == x + 1`

### `dec(x: isize) -> isize`
- Given `x > -100`
- Returns `result == x - 1`
",
        "pub fn inc(x: usize) -> usize { x + 1usize }\npub fn dec(x: isize) -> isize { x + -1isize }",
    );
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
}
