//! Integration tests for `RustType::Seq` (`[T; N]`, `&[T]`, `Vec<T>`),
//! `forall(i, lo, hi, body)` quantifiers, `load(seq, i)`, exact bounded `for`-loop
//! unrolling (Mode A), and inductive Hoare-logic loop invariants (Mode B).

use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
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

fn diag_messages(report: &plimsoll_core::spec::VerifyReport) -> String {
    report
        .diagnostics
        .iter()
        .map(|d| format!("[{:?}] {}", d.severity, d.message))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn proves_unrolled_fixed_array_loops_and_forall_expansion() {
    let spec = r"
# test/unrolled

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `sum_four(xs: &[u64; 4]) -> u64`

- Given `forall(i, 0, len(xs), load(xs, i) <= 1000)`
- Returns `result == load(xs, 0) + load(xs, 1) + load(xs, 2) + load(xs, 3)`
- Returns `result <= 4000`

### `sum_bytes_inclusive(xs: &[u8; 4]) -> u16`

- Returns `result == load_u8(xs, 0) + load_u8(xs, 1) + load_u8(xs, 2) + load_u8(xs, 3)`

### `first_zero_idx(xs: &[u64; 4]) -> usize`

- Returns `result <= 4`
- Returns `forall(i, 0, result, load(xs, i) != 0)`
- Returns `result < 4 implies load(xs, result) == 0`

### `empty_range_noop(x: u64) -> u64`

- Returns `result == x`

### `const_len_sum(xs: &[u32; N]) -> u32`

- Given `forall(i, 0, 3, load(xs, i) <= 100)`
- Returns `result == load(xs, 0) + load(xs, 1) + load(xs, 2)`
- Returns `result <= 300`

### `array_literal_check() -> u64`

- Returns `result == 30`
- Returns `forall(i, 5, 2, false)`
";
    let imp = r"
const N: usize = 3;

pub fn sum_four(xs: &[u64; 4]) -> u64 {
    let mut acc: u64 = 0;
    for i in 0..xs.len() {
        acc += xs[i];
    }
    acc
}

pub fn sum_bytes_inclusive(xs: &[u8; 4]) -> u16 {
    let mut acc: u16 = 0;
    for i in 0..=3usize {
        acc += u16::from(xs[i]);
    }
    acc
}

pub fn first_zero_idx(xs: &[u64; 4]) -> usize {
    for i in 0..4usize {
        if xs[i] == 0 {
            return i;
        }
    }
    4
}

pub fn empty_range_noop(x: u64) -> u64 {
    let mut acc = x;
    for _ in 5..2 {
        acc += 1;
    }
    acc
}

pub fn const_len_sum(xs: &[u32; N]) -> u32 {
    let mut acc: u32 = 0;
    for i in 0..xs.len() {
        acc += xs[i];
    }
    acc
}

pub fn array_literal_check() -> u64 {
    let a: [u64; 2] = [10, 20];
    let b = [1u64, 2u64];
    a[0] + a[1] + b[0] - b[0]
}
";
    let report = run_pair(spec, imp);
    assert!(
        report.passed,
        "expected proof, got:\n{}",
        diag_messages(&report)
    );
}

#[test]
fn catches_unrolled_overflow_and_oob() {
    let spec_oob = r"
# test/oob

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bad_oob(xs: &[u64; 4]) -> u64`
- Returns `result >= 0`
";
    let imp_oob = r"
pub fn bad_oob(xs: &[u64; 4]) -> u64 {
    let mut acc: u64 = 0;
    for i in 0..5usize {
        acc = xs[i];
    }
    acc
}
";
    let rep_oob = run_pair(spec_oob, imp_oob);
    let oob_msg = diag_messages(&rep_oob);
    assert!(!rep_oob.passed, "expected OOB indexing to fail");
    assert!(
        oob_msg.contains("bounds"),
        "expected bounds error, got:\n{oob_msg}"
    );

    let spec_ovf = r"
# test/ovf

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bad_ovf(xs: &[u64; 4]) -> u64`
- Returns `result >= 0`
";
    let imp_ovf = r"
pub fn bad_ovf(xs: &[u64; 4]) -> u64 {
    let mut acc: u64 = 0;
    for i in 0..4usize {
        acc += xs[i];
    }
    acc
}
";
    let rep_ovf = run_pair(spec_ovf, imp_ovf);
    let ovf_msg = diag_messages(&rep_ovf);
    assert!(!rep_ovf.passed, "expected checked overflow to fail");
    assert!(
        ovf_msg.contains("overflow"),
        "expected overflow error, got:\n{ovf_msg}"
    );
}

#[test]
fn proves_inductive_slice_loops_and_forall() {
    let spec = r"
# test/inductive

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `all_positive(xs: &[u64]) -> bool`

- Returns `result == forall(i, 0, len(xs), load(xs, i) > 0)`

### `all_ascii_digits(buf: &[u8]) -> bool`

- Returns `result == forall(i, 0, len(buf), load_u8(buf, i) >= 48 and load_u8(buf, i) <= 57)`
- Returns `result == forall(i, 0, len(buf), load(buf, i) >= 48 and load(buf, i) <= 57)`

### `bounded_sum(xs: &[u64]) -> u64`

- Given `len(xs) <= 1000`
- Given `forall(i, 0, len(xs), load(xs, i) <= 100)`
- Returns `result <= len(xs) * 100`

| xs | returns |
| --- | --- |
| &[1, 2] | 3 |

### `count_inclusive(n: u64) -> u64`

- Given `n <= 10000`
- Returns `result == n + 1`

### `empty_inductive_preserves(lo: u64, hi: u64) -> u64`

- Given `lo > hi`
- Returns `result == 42`

### `all_true(flags: &[bool]) -> bool`

- Returns `result == forall(i, 0, len(flags), load(flags, i))`

### `shadowed_local_unaffected(n: u64) -> u64`

- Given `n <= 100`
- Returns `result == 7`
";
    let imp = r"
pub fn all_positive(xs: &[u64]) -> bool {
    // @invariant: 0 <= i and i <= len(xs)
    // @invariant: forall(j, 0, i, load(xs, j) > 0)
    for i in 0..xs.len() {
        if xs[i] == 0 {
            return false;
        }
    }
    true
}

pub fn all_ascii_digits(buf: &[u8]) -> bool {
    for i in 0..buf.len() {
        // @invariant: 0 <= i and i <= len(buf)
        // @invariant: forall(j, 0, i, load_u8(buf, j) >= 48 and load_u8(buf, j) <= 57)
        let b = buf[i];
        if b < 48 || b > 57 {
            return false;
        }
    }
    true
}

pub fn bounded_sum(xs: &[u64]) -> u64 {
    let mut acc: u64 = 0;
    // @invariant: 0 <= i and i <= len(xs)
    // @invariant: acc <= i * 100
    for i in 0..xs.len() {
        acc += xs[i];
    }
    acc
}

pub fn count_inclusive(n: u64) -> u64 {
    let mut acc: u64 = 0;
    // @invariant: 0 <= i and i <= n + 1
    // @invariant: acc == i
    for i in 0..=n {
        acc += 1;
    }
    acc
}

pub fn empty_inductive_preserves(lo: u64, hi: u64) -> u64 {
    let mut acc: u64 = 42;
    // @invariant: acc >= 42
    for _ in lo..hi {
        acc = 100;
    }
    acc
}

pub fn all_true(flags: &[bool]) -> bool {
    // @invariant: 0 <= i and i <= len(flags)
    // @invariant: forall(j, 0, i, load(flags, j))
    for i in 0..flags.len() {
        if !flags[i] {
            return false;
        }
    }
    true
}

pub fn shadowed_local_unaffected(n: u64) -> u64 {
    let x: u64 = 7;
    // @invariant: 0 <= i and i <= n
    for i in 0..n {
        let mut x: u64 = i;
        x += 1;
    }
    x
}
";
    let report = run_pair(spec, imp);
    assert!(
        report.passed,
        "expected proof, got:\n{}",
        diag_messages(&report)
    );
}

#[test]
fn proves_nested_forall_without_variable_capture() {
    let spec = r"
# test/nested_forall

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `check(xs: &[u64]) -> u64`

- Given `forall(i, 0, len(xs), load(xs, i) >= 10)`
- Returns `result == 1 and forall(i, 0, len(xs), forall(i, 0, len(xs), load(xs, i) >= 10))`
";
    let imp = r"
pub fn check(_xs: &[u64]) -> u64 {
    1
}
";
    let report = run_pair(spec, imp);
    assert!(
        report.passed,
        "expected proof, got:\n{}",
        diag_messages(&report)
    );
}

#[test]
fn rejects_false_invariant_anti_circularity() {
    let spec = r"
# test/false_inv

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `cheat(n: u64) -> u64`
- Returns `result == 999`
";
    let imp = r"
pub fn cheat(n: u64) -> u64 {
    let mut acc: u64 = 0;
    // @invariant: false
    for _ in 0..n {
        acc = 1;
    }
    acc
}
";
    let report = run_pair(spec, imp);
    assert!(
        !report.passed,
        "false invariant must be rejected at initiation"
    );
}

#[test]
fn rejects_non_inductive_invariant_and_buggy_early_return() {
    let spec_ni = r"
# test/non_inductive

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bad(n: u64) -> u64`
- Given `n <= 10`
- Returns `result == 0`
";
    let imp_ni = r"
pub fn bad(n: u64) -> u64 {
    let mut acc: u64 = 0;
    // @invariant: acc == 0
    for _ in 0..n {
        acc += 1;
    }
    acc
}
";
    assert!(
        !run_pair(spec_ni, imp_ni).passed,
        "non-inductive invariant must fail"
    );

    let spec_er = r"
# test/bad_early_ret

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `all_pos_buggy(xs: &[u64]) -> bool`
- Returns `result == forall(i, 0, len(xs), load(xs, i) > 0)`
";
    let imp_er = r"
pub fn all_pos_buggy(xs: &[u64]) -> bool {
    // @invariant: 0 <= i and i <= len(xs)
    // @invariant: forall(j, 0, i, load(xs, j) > 0)
    for i in 0..xs.len() {
        if xs[i] == 0 {
            return true;
        }
    }
    true
}
";
    assert!(
        !run_pair(spec_er, imp_er).passed,
        "buggy early return true must be refuted"
    );
}

#[test]
fn rejects_oob_load_inside_forall() {
    let spec = r"
# test/forall_oob

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bad(xs: &[u64]) -> bool`
- Returns `forall(i, 0, len(xs) + 1, load(xs, i) >= 0)`
";
    let imp = r"
pub fn bad(_xs: &[u64]) -> bool {
    true
}
";
    assert!(
        !run_pair(spec, imp).passed,
        "out-of-bounds load inside forall must fail"
    );
}

#[test]
fn rejects_unsupported_loop_constructs_and_bv_forall() {
    let cases = [
        (
            "unannotated symbolic loop",
            "### `f(n: u64) -> u64`\n- Returns `result >= 0`\n",
            "pub fn f(n: u64) -> u64 { let mut s = 0u64; for i in 0..n { s = i; } s }\n",
            "checked",
        ),
        (
            "unannotated loop over 32",
            "### `f() -> u64`\n- Returns `result >= 0`\n",
            "pub fn f() -> u64 { let mut s = 0u64; for _ in 0..33 { s += 1; } s }\n",
            "checked",
        ),
        (
            "break in inductive loop",
            "### `f(n: u64) -> u64`\n- Returns `result >= 0`\n",
            "pub fn f(n: u64) -> u64 { // @invariant: true\n for i in 0..n { if i == 1 { break; } } 0 }\n",
            "checked",
        ),
        (
            "continue in inductive loop",
            "### `f(n: u64) -> u64`\n- Returns `result >= 0`\n",
            "pub fn f(n: u64) -> u64 { // @invariant: true\n for i in 0..n { if i == 1 { continue; } } 0 }\n",
            "checked",
        ),
        (
            "while loop",
            "### `f(n: u64) -> u64`\n- Returns `result >= 0`\n",
            "pub fn f(n: u64) -> u64 { let mut i = n; while i > 0 { i -= 1; } i }\n",
            "checked",
        ),
        (
            "infinite loop",
            "### `f() -> u64`\n- Returns `result >= 0`\n",
            "pub fn f() -> u64 { loop { return 0; } }\n",
            "checked",
        ),
        (
            "assign to loop var",
            "### `f(n: u64) -> u64`\n- Returns `result >= 0`\n",
            "pub fn f(n: u64) -> u64 { // @invariant: true\n for mut i in 0..n { i += 1; } 0 }\n",
            "checked",
        ),
        (
            "mut ref inside inductive loop",
            "### `f(n: u64) -> u64`\n- Returns `result >= 0`\n",
            "pub fn f(n: u64) -> u64 { let mut x = 0u64; // @invariant: true\n for _ in 0..n { let _r = &mut x; } x }\n",
            "checked",
        ),
        (
            "forall in bv mode",
            "### `f(xs: &[u64]) -> bool`\n- Returns `forall(i, 0, len(xs), load(xs, i) >= 0)`\n",
            "pub fn f(_xs: &[u64]) -> bool { true }\n",
            "bv",
        ),
    ];
    for (label, behavior, imp, overflow) in cases {
        let spec = format!(
            "# test/case\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: {overflow}\n- Panic: forbid\n\n## Behavior\n\n{behavior}"
        );
        let report = run_pair(&spec, imp);
        assert!(
            !report.passed,
            "expected '{label}' to fail closed, but it passed"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn proves_slice_and_array_iterator_desugaring() {
    let spec = r"
# test/slice_iter

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `sum_ref(items: &[u64; 4]) -> u64`

- Given `forall(i, 0, 4, load(items, i) <= 1000)`
- Returns `result == load(items, 0) + load(items, 1) + load(items, 2) + load(items, 3)`

### `sum_iter_deref(items: &[u64; 4]) -> u64`

- Given `forall(i, 0, 4, load(items, i) <= 1000)`
- Returns `result == load(items, 0) + load(items, 1) + load(items, 2) + load(items, 3)`
- Returns `result <= 4000`

### `first_zero_enum(items: &[u64; 4]) -> usize`

- Returns `result <= 4`
- Returns `forall(i, 0, result, load(items, i) != 0)`
- Returns `result < 4 implies load(items, result) == 0`

### `all_digits_enum(buf: &[u8]) -> bool`

- Returns `result == forall(i, 0, len(buf), load_u8(buf, i) >= 48 and load_u8(buf, i) <= 57)`

### `bounded_sum_enum(xs: &[u64]) -> u64`

- Given `len(xs) <= 1000`
- Given `forall(i, 0, len(xs), load(xs, i) <= 100)`
- Returns `result <= len(xs) * 100`

| xs | returns |
| --- | --- |
| &[1, 2] | 3 |

### `all_digits_ghost_index(buf: &[u8]) -> bool`

- Returns `result == forall(i, 0, len(buf), load_u8(buf, i) >= 48 and load_u8(buf, i) <= 57)`

### `outer_index_not_shadowed(xs: &[u64]) -> u64`

- Returns `result == 12`

### `elem_shadows_outer(xs: &[u64]) -> u64`

- Given `len(xs) <= 10`
- Returns `result == 99`
";
    let imp = r"
pub fn sum_ref(items: &[u64; 4]) -> u64 {
    let mut acc: u64 = 0;
    for &x in items {
        acc += x;
    }
    acc
}

pub fn sum_iter_deref(items: &[u64; 4]) -> u64 {
    let mut acc: u64 = 0;
    for x in items.iter() {
        acc += *x;
    }
    acc
}

pub fn first_zero_enum(items: &[u64; 4]) -> usize {
    for (i, &x) in items.iter().enumerate() {
        if x == 0 {
            return i;
        }
    }
    4
}

pub fn all_digits_enum(buf: &[u8]) -> bool {
    // @invariant: 0 <= _i and _i <= len(buf)
    // @invariant: forall(j, 0, _i, load_u8(buf, j) >= 48 and load_u8(buf, j) <= 57)
    for (_i, &b) in buf.iter().enumerate() {
        if b < 48 || b > 57 {
            return false;
        }
    }
    true
}

pub fn bounded_sum_enum(xs: &[u64]) -> u64 {
    let mut acc: u64 = 0;
    // @invariant: 0 <= i and i <= len(xs)
    // @invariant: acc <= i * 100
    for (i, &x) in xs.iter().enumerate() {
        acc += x;
    }
    acc
}

pub fn all_digits_ghost_index(buf: &[u8]) -> bool {
    // @invariant: forall(j, 0, index, load_u8(buf, j) >= 48 and load_u8(buf, j) <= 57)
    for &b in buf {
        if b < 48 || b > 57 {
            return false;
        }
    }
    true
}

pub fn outer_index_not_shadowed(xs: &[u64]) -> u64 {
    let index: u64 = 12;
    // @invariant: index == 12
    for &_ in xs {}
    index
}

pub fn elem_shadows_outer(xs: &[u64]) -> u64 {
    let x: u64 = 99;
    // @invariant: 0 <= _i and _i <= len(xs)
    for (_i, &x) in xs.iter().enumerate() {
        if x == 0 {
            return 99;
        }
    }
    x
}
";
    let report = run_pair(spec, imp);
    assert!(
        report.passed,
        "expected proof, got:\n{}",
        diag_messages(&report)
    );
}

#[test]
fn rejects_unsupported_slice_iter_forms() {
    let cases = [
        (
            "iter_mut",
            "### `f(xs: &mut [u64; 4]) -> u64`\n- Returns `result == 0`\n",
            "pub fn f(xs: &mut [u64; 4]) -> u64 { for _ in xs.iter_mut() {} 0 }\n",
            "checked",
        ),
        (
            "mut ref iterator",
            "### `f(xs: &mut [u64; 4]) -> u64`\n- Returns `result == 0`\n",
            "pub fn f(xs: &mut [u64; 4]) -> u64 { for _ in &mut *xs {} 0 }\n",
            "checked",
        ),
        (
            "unannotated slice iter",
            "### `f(xs: &[u64]) -> u64`\n- Returns `result == 0`\n",
            "pub fn f(xs: &[u64]) -> u64 { for &_ in xs {} 0 }\n",
            "checked",
        ),
        (
            "duplicate enumerate binding",
            "### `f(xs: &[u64; 4]) -> u64`\n- Returns `result == 0`\n",
            "pub fn f(xs: &[u64; 4]) -> u64 { for (i, &i) in xs.iter().enumerate() {} 0 }\n",
            "checked",
        ),
        (
            "assign to elem var",
            "### `f(xs: &[u64]) -> u64`\n- Returns `result == 0`\n",
            "pub fn f(xs: &[u64]) -> u64 { // @invariant: true\n for &mut_x in xs { mut_x = 1; } 0 }\n",
            "checked",
        ),
        (
            "range enumerate",
            "### `f() -> u64`\n- Returns `result == 0`\n",
            "pub fn f() -> u64 { for (_, _) in (0..4).enumerate() {} 0 }\n",
            "checked",
        ),
        (
            "slice iter in bv mode",
            "### `f(xs: &[u64; 4]) -> u64`\n- Returns `result == 0`\n",
            "pub fn f(xs: &[u64; 4]) -> u64 { for &_ in xs {} 0 }\n",
            "bv",
        ),
    ];
    for (label, behavior, imp, overflow) in cases {
        let spec = format!(
            "# test/case\n\n## Permissions\n- Only: `pure`\n\n## Limits\n- Overflow: {overflow}\n- Panic: forbid\n\n## Behavior\n\n{behavior}"
        );
        let report = run_pair(&spec, imp);
        assert!(
            !report.passed,
            "expected '{label}' to fail closed, but it passed"
        );
    }
}
