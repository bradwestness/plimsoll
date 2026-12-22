//! Rust Profile 0.2 (`verifiedmark-rust/0.2`) soundness & conformance integration tests.

use std::path::{Path, PathBuf};

use plimsoll_core::manifest::blake3_hex;
use plimsoll_core::pipeline::{VerifyOptions, verify_paths};
use plimsoll_core::smt::Z3Config;
use plimsoll_core::spec::VerifyReport;
use tempfile::TempDir;

fn write_file(root: &Path, rel: &str, content: &str) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, content).expect("write file");
    path
}

fn run_pair(spec_md: &str, impl_rs: &str) -> VerifyReport {
    let tmp = TempDir::new().expect("tempdir");
    let spec_path = write_file(tmp.path(), "module.rs.v.md", spec_md);
    write_file(tmp.path(), "module.rs", impl_rs);
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    verify_paths(&[spec_path], &opts).expect("verify")
}

#[test]
fn fsm_discharges_panic_overflow_and_pointer_width_obligations() {
    // 1. Panicking FSM transition under `- Panic: forbid` must fail even when outputs match.
    let panic_spec = r"# fsm/panic_guard

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `step(s: State, ev: Event) -> Option<State>`

## State Machine
- Verify: `step`
```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Active : Start
    Active --> Done : Finish
```
";
    let panic_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Idle, Active, Done }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event { Start, Finish }

pub fn step(s: State, ev: Event) -> Option<State> {
    let bad: Option<u32> = None;
    let _ = bad.unwrap();
    match (s, ev) {
        (State::Idle, Event::Start) => Some(State::Active),
        (State::Active, Event::Finish) => Some(State::Done),
        _ => None,
    }
}
";
    let rep = run_pair(panic_spec, panic_impl);
    assert!(!rep.passed, "panicking FSM transition must fail: {rep:?}");
    assert_eq!(rep.stage, "proof");

    // 2. Overflowing arithmetic inside FSM transition under `Pointer width: portable` must fail.
    let portable_spec = r"# fsm/portable_overflow

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Pointer width: portable

## Behavior

### `step(s: State, ev: Event) -> Option<State>`

## State Machine
- Verify: `step`
```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Active : Start
    Active --> Done : Finish
```
";
    let portable_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Idle, Active, Done }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event { Start, Finish }

pub fn step(s: State, ev: Event) -> Option<State> {
    let big: usize = 3_000_000_000;
    let _ = big + 2_000_000_000;
    match (s, ev) {
        (State::Idle, Event::Start) => Some(State::Active),
        (State::Active, Event::Finish) => Some(State::Done),
        _ => None,
    }
}
";
    let rep_port = run_pair(portable_spec, portable_impl);
    assert!(
        !rep_port.passed,
        "FSM transition overflowing 32-bit usize under portable must fail: {rep_port:?}"
    );
    assert_eq!(rep_port.stage, "proof");

    // 3. Standalone `## State Machine` omitting `- Verify:` must fail closed.
    let no_verify_spec = r"# fsm/missing_verify

## Permissions
- Only: `pure`

## Behavior

### `step(s: State, ev: Event) -> bool`
- Returns `result == (s == Idle and ev == Start)`

## State Machine
```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Active : Start
```
";
    let no_verify_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Idle, Active }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event { Start }

pub fn step(s: State, ev: Event) -> bool {
    matches!((s, ev), (State::Idle, Event::Start))
}
";
    let rep_no_v = run_pair(no_verify_spec, no_verify_impl);
    assert!(!rep_no_v.passed, "missing - Verify: must fail closed");
    assert_eq!(rep_no_v.stage, "proof");
}

#[test]
fn fsm_supports_state_pair_terminal_check_and_unchanged_state() {
    // 1. `(State, State) -> bool` + `- Terminal check:`
    let ss_spec = r"# fsm/state_pair

## Permissions
- Only: `pure`

## Behavior

### `can_move(from: Phase, to: Phase) -> bool`

### `is_done(s: Phase) -> bool`

## State Machine
- Verify: `can_move`
- Terminal check: `is_done`
```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Review
    Review --> Published
    Published --> [*]
```
";
    let ss_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase { Draft, Review, Published }

pub fn can_move(from: Phase, to: Phase) -> bool {
    matches!(
        (from, to),
        (Phase::Draft, Phase::Review) | (Phase::Review, Phase::Published)
    )
}

pub fn is_done(s: Phase) -> bool {
    matches!(s, Phase::Published)
}
";
    let rep_ss = run_pair(ss_spec, ss_impl);
    assert!(
        rep_ss.passed,
        "(State, State)->bool + Terminal check failed: {rep_ss:?}"
    );

    // Wrong terminal check must fail.
    let ss_bad_impl = ss_impl.replace("Phase::Published", "Phase::Draft");
    let rep_ss_bad = run_pair(ss_spec, &ss_bad_impl);
    assert!(!rep_ss_bad.passed, "wrong terminal check must fail");
    assert_eq!(rep_ss_bad.stage, "proof");

    // 2. `(State, Event) -> State` (unchanged-state convention) + inherent method `Door::apply`.
    let se_state_spec = r"# fsm/state_unchanged

## Permissions
- Only: `pure`

## Behavior

### `Door::apply(&self, ev: Cmd) -> Door`

## State Machine
- Verify: `Door::apply`
```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open : Unlock
    Open --> Closed : Lock
```
";
    let se_state_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door { Closed, Open }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd { Unlock, Lock }

impl Door {
    pub fn apply(&self, ev: Cmd) -> Door {
        match (*self, ev) {
            (Door::Closed, Cmd::Unlock) => Door::Open,
            (Door::Open, Cmd::Lock) => Door::Closed,
            (s, _) => s,
        }
    }
}
";
    let door_report = run_pair(se_state_spec, se_state_impl);
    assert!(
        door_report.passed,
        "inherent (State, Event)->State unchanged-state FSM failed: {door_report:?}"
    );
}

#[test]
fn fsm_supports_mut_state_and_custom_payload_directives() {
    // 3. `(&mut State, Event) -> bool`
    let mut_bool_spec = r"# fsm/mut_bool

## Permissions
- Only: `pure`

## Behavior

### `advance(state: &mut Light, ev: Tick) -> bool`

## State Machine
- Verify: `advance`
```mermaid
stateDiagram-v2
    [*] --> Red
    Red --> Green : Go
    Green --> Red : Stop
```
";
    let mut_bool_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Light { Red, Green }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick { Go, Stop }

pub fn advance(state: &mut Light, ev: Tick) -> bool {
    match (*state, ev) {
        (Light::Red, Tick::Go) => { *state = Light::Green; true }
        (Light::Green, Tick::Stop) => { *state = Light::Red; true }
        _ => false,
    }
}
";
    let rep_mb = run_pair(mut_bool_spec, mut_bool_impl);
    assert!(
        rep_mb.passed,
        "(&mut State, Event)->bool failed: {rep_mb:?}"
    );

    // 4. `(&mut State, Event) -> Result<(), E>`
    let mut_res_spec = r"# fsm/mut_result

## Permissions
- Only: `pure`

## Behavior

### `step_res(state: &mut Light, ev: Tick) -> Result<(), FsmErr>`

## State Machine
- Verify: `step_res`
```mermaid
stateDiagram-v2
    [*] --> Red
    Red --> Green : Go
    Green --> Red : Stop
```
";
    let mut_res_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Light { Red, Green }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick { Go, Stop }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsmErr { Invalid }

pub fn step_res(state: &mut Light, ev: Tick) -> Result<(), FsmErr> {
    match (*state, ev) {
        (Light::Red, Tick::Go) => { *state = Light::Green; Ok(()) }
        (Light::Green, Tick::Stop) => { *state = Light::Red; Ok(()) }
        _ => Err(FsmErr::Invalid),
    }
}
";
    let mut_res_report = run_pair(mut_res_spec, mut_res_impl);
    assert!(
        mut_res_report.passed,
        "(&mut State, Event)->Result<(), E> failed: {mut_res_report:?}"
    );

    // 5. Custom payload enum with `- Accepted:` / `- Rejected:`
    let custom_spec = r"# fsm/custom_outcome

## Permissions
- Only: `pure`

## Behavior

### `dispatch(s: Light, ev: Tick) -> Transition`

## State Machine
- Verify: `dispatch`
- Accepted: `Moved(next)`
- Rejected: `Denied`
```mermaid
stateDiagram-v2
    [*] --> Red
    Red --> Green : Go
    Green --> Red : Stop
```
";
    let custom_impl = r"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Light { Red, Green }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick { Go, Stop }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition { Moved(Light), Denied }

pub fn dispatch(s: Light, ev: Tick) -> Transition {
    match (s, ev) {
        (Light::Red, Tick::Go) => Transition::Moved(Light::Green),
        (Light::Green, Tick::Stop) => Transition::Moved(Light::Red),
        _ => Transition::Denied,
    }
}
";
    let rep_cu = run_pair(custom_spec, custom_impl);
    assert!(
        rep_cu.passed,
        "- Accepted: / - Rejected: payload enum failed: {rep_cu:?}"
    );
}

#[test]
fn wrapping_checked_methods_and_shift_bounds_under_checked_and_bv() {
    // 1. Wrapping methods under `- Overflow: checked` and `- Overflow: bv`.
    let wrap_spec_checked = r"# math/wrap_checked

## Permissions
- Only: `pure`

## Limits
- Overflow: checked

## Behavior

### `wrap_u8(a: u8, b: u8) -> u8`
- Given `a == 250`
- Given `b == 10`
- Returns `result == 4`

### `wrap_neg_i8(x: i8) -> i8`
- Given `x == -128`
- Returns `result == -128`

### `wrap_shl_u8(x: u8, n: u32) -> u8`
- Given `x == 1`
- Given `n == 9`
- Returns `result == 2`

### `checked_ops(a: i8, b: i8) -> Option<i8>`
- Given `a == -128`
- Given `b == -1`
- Returns `result is None`

### `checked_shift(x: u8, n: u32) -> Option<u8>`
- Given `n >= 8`
- Returns `result is None`

### `safe_plain_shift(x: u8, n: u32) -> u8`
- Given `n < 8`
- Given `x == 1`
- Given `n == 3`
- Returns `result == 8`
";
    let wrap_impl = r"pub fn wrap_u8(a: u8, b: u8) -> u8 {
    a.wrapping_add(b)
}

pub fn wrap_neg_i8(x: i8) -> i8 {
    x.wrapping_neg()
}

pub fn wrap_shl_u8(x: u8, n: u32) -> u8 {
    x.wrapping_shl(n)
}

pub fn checked_ops(a: i8, b: i8) -> Option<i8> {
    a.checked_div(b)
}

pub fn checked_shift(x: u8, n: u32) -> Option<u8> {
    x.checked_shl(n)
}

pub fn safe_plain_shift(x: u8, n: u32) -> u8 {
    x << n
}
";
    let rep_chk = run_pair(wrap_spec_checked, wrap_impl);
    assert!(
        rep_chk.passed,
        "wrapping/checked/shift under checked mode failed: {rep_chk:?}"
    );

    let wrap_spec_bv = wrap_spec_checked.replace("- Overflow: checked", "- Overflow: bv");
    let rep_bv = run_pair(&wrap_spec_bv, wrap_impl);
    assert!(
        rep_bv.passed,
        "wrapping/checked/shift under bv mode failed: {rep_bv:?}"
    );

    // 2. Unbounded plain shift `<<` under `- Overflow: checked` must fail shift-bounds obligation.
    let bad_shift_spec = r"# math/bad_shift

## Permissions
- Only: `pure`

## Limits
- Overflow: checked

## Behavior

### `bad_shl(x: u8, n: u32) -> u8`
- Returns `result >= 0`
";
    let bad_shift_impl = "pub fn bad_shl(x: u8, n: u32) -> u8 { x << n }";
    let rep_bad_shl = run_pair(bad_shift_spec, bad_shift_impl);
    assert!(
        !rep_bad_shl.passed,
        "unbounded plain << under checked mode must fail shift-bounds"
    );
    assert_eq!(rep_bad_shl.stage, "proof");
}

#[test]
fn alloc_confinement_rejects_heap_allocations_in_pure_specs_and_allows_with_alloc() {
    let pure_spec = r"# mem/pure_leaf

## Permissions
- Only: `pure`

## Behavior

### `noop(x: u32) -> u32`
- Returns `result == x`
";
    let offenders = [
        (
            "Vec",
            "pub fn noop(x: u32) -> u32 { let _v: Vec<u32> = Vec::new(); x }",
        ),
        (
            "String",
            "pub fn noop(x: u32) -> u32 { let _s = String::new(); x }",
        ),
        (
            "Box",
            "pub fn noop(x: u32) -> u32 { let _b = Box::new(x); x }",
        ),
        ("vec!", "pub fn noop(x: u32) -> u32 { let _v = vec![x]; x }"),
        (
            "format!",
            "pub fn noop(x: u32) -> u32 { let _s = format!(\"{x}\"); x }",
        ),
        (
            "alloc::*",
            "pub fn noop(x: u32) -> u32 { let _v = std::vec::Vec::<u32>::new(); x }",
        ),
    ];
    for (label, code) in offenders {
        let rep = run_pair(pure_spec, code);
        assert!(
            !rep.passed,
            "pure leaf using {label} must fail alloc confinement"
        );
        assert_eq!(rep.stage, "capabilities", "wrong stage for {label}");
        assert!(
            rep.diagnostics.iter().any(|d| d.message.contains("alloc")),
            "expected alloc diagnostic for {label}: {:?}",
            rep.diagnostics
        );
    }

    // Allowing `alloc` permits heap allocation cleanly (tested via Fuzz so proof stage skips format!).
    let alloc_spec = pure_spec.replace("- Only: `pure`", "- Only: `alloc`");
    let alloc_impl = r#"pub fn noop(x: u32) -> u32 {
    let _s = format!("{x}");
    x
}
"#;
    let alloc_fuzz_spec = alloc_spec.replace(
        "- Returns `result == x`",
        "#### Fuzz (5 runs, `x`: int(0..=10))\n- `result == x`",
    );
    let rep_ok = run_pair(&alloc_fuzz_spec, alloc_impl);
    assert!(
        rep_ok.passed,
        "alloc-permitted spec should pass: {rep_ok:?}"
    );
}

#[test]
fn broken_mut_frame_condition_and_portable_pointer_width_boundary() {
    // 1. Broken `&mut` frame condition (`old(...)`) caught at proof stage with witness.
    let mut_spec = r"# state/counter

## Permissions
- Only: `pure`

## Behavior

### `bump(c: &mut Counter) -> unit`
- Given `c.count < 100`
- Returns `c.count == old(c.count) + 1`
- Returns `c.limit == old(c.limit)`
";
    let broken_mut_impl = r"pub struct Counter {
    pub count: u32,
    pub limit: u32,
}

pub fn bump(c: &mut Counter) {
    c.count += 1;
    // Bug: clobbers unrelated frame field `limit`.
    c.limit = 0;
}
";
    let rep_mut = run_pair(mut_spec, broken_mut_impl);
    assert!(!rep_mut.passed, "broken &mut frame condition must fail");
    assert_eq!(rep_mut.stage, "proof");
    assert!(
        rep_mut.diagnostics.iter().any(|d| d.witness.is_some()),
        "expected SMT witness for broken &mut frame condition: {:?}",
        rep_mut.diagnostics
    );

    // 2. 32-bit vs 64-bit portable integer boundary in SMT proof.
    let boundary_spec_64 = r"# width/boundary

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Pointer width: 64

## Behavior

### `add_large(x: usize) -> usize`
- Given `x <= 3_000_000_000`
- Returns `result == x + 2_000_000_000`
";
    let boundary_impl = "pub fn add_large(x: usize) -> usize { x + 2_000_000_000 }";
    let rep_64 = run_pair(boundary_spec_64, boundary_impl);
    assert!(
        rep_64.passed,
        "64-bit pointer width should pass: {rep_64:?}"
    );

    let boundary_spec_portable =
        boundary_spec_64.replace("- Pointer width: 64", "- Pointer width: portable");
    let rep_port = run_pair(&boundary_spec_portable, boundary_impl);
    assert!(
        !rep_port.passed,
        "portable pointer width must catch 32-bit usize overflow"
    );
    assert_eq!(rep_port.stage, "proof");

    // 3. Fuzz generator 32-bit usize/isize bounds under `Pointer width: portable` vs `64`.
    let fuzz_64 = r"# width/fuzz_bounds

## Permissions
- Only: `pure`

## Limits
- Pointer width: 64

## Behavior

### `id_u(x: usize) -> usize`

#### Fuzz (5 runs, `x`: int(0..=5000000000))
- `result == x`
";
    let fuzz_impl = "pub fn id_u(x: usize) -> usize { x }";
    let fuzz_64_report = run_pair(fuzz_64, fuzz_impl);
    assert!(
        fuzz_64_report.passed,
        "64-bit fuzz usize > u32::MAX should pass on 64-bit host: {fuzz_64_report:?}"
    );

    let fuzz_portable = fuzz_64.replace("- Pointer width: 64", "- Pointer width: portable");
    let rep_fp = run_pair(&fuzz_portable, fuzz_impl);
    assert!(
        !rep_fp.passed,
        "portable fuzz usize > u32::MAX must fail bounds check"
    );
    assert_eq!(rep_fp.stage, "scenario");
}

#[test]
fn crate_dependencies_cross_check_local_path_dep_manifest_and_blake3_foreign_receipt() {
    // 1. Crate `## Dependencies` capability ceiling vs local path dep `_crate.rs.v.md`.
    let tmp = TempDir::new().expect("tempdir");
    write_file(
        tmp.path(),
        "dep_crate/Cargo.toml",
        "[package]\nname = \"dep-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        tmp.path(),
        "dep_crate/_crate.rs.v.md",
        "# dep-crate\n\n## Permissions\n- Only: `http`\n",
    );
    write_file(
        tmp.path(),
        "app_crate/Cargo.toml",
        "[package]\nname = \"app-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep-crate = { path = \"../dep_crate\" }\n",
    );
    let app_manifest = write_file(
        tmp.path(),
        "app_crate/_crate.rs.v.md",
        "# app-crate\n\n## Permissions\n- Only: `pure`, `http`\n\n## Dependencies\n- Only: `dep-crate`\n- `dep-crate`: `pure`\n",
    );
    write_file(
        tmp.path(),
        "app_crate/src/lib.rs",
        "#![forbid(unsafe_code)]\npub mod ok;\n",
    );
    let app_leaf = write_file(
        tmp.path(),
        "app_crate/src/ok.rs.v.md",
        "# app/ok\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `id(x: u32) -> u32`\n- Returns `result == x`\n",
    );
    write_file(
        tmp.path(),
        "app_crate/src/ok.rs",
        "pub fn id(x: u32) -> u32 { x }\n",
    );
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let rep_mismatch = verify_paths(&[app_manifest.clone(), app_leaf.clone()], &opts).unwrap();
    assert!(
        !rep_mismatch.passed,
        "local path dep exceeding declared capability ceiling must fail: {rep_mismatch:?}"
    );
    assert_eq!(rep_mismatch.stage, "dependencies");

    // Tightening dep_crate to `pure` passes cleanly.
    write_file(
        tmp.path(),
        "dep_crate/_crate.rs.v.md",
        "# dep-crate\n\n## Permissions\n- Only: `pure`\n",
    );
    let rep_aligned = verify_paths(&[app_manifest, app_leaf], &opts).unwrap();
    assert!(
        rep_aligned.passed,
        "aligned local path dep manifest should pass: {rep_aligned:?}"
    );
}

#[test]
fn foreign_receipt_validates_blake3_digest() {
    let opts = VerifyOptions {
        z3: Z3Config {
            cache_dir: None,
            ..Z3Config::default()
        },
        ..VerifyOptions::default()
    };
    let foreign_tmp = TempDir::new().expect("foreign tempdir");
    let foreign_spec_content = "# Pricing/Tax\n\n## Permissions\n- Only: `pure`\n\n## Behavior\n\n### `tax(x: i32) -> i32`\n";
    write_file(foreign_tmp.path(), "tax.cs.v.md", foreign_spec_content);
    let b3 = blake3_hex(foreign_spec_content.as_bytes());
    let receipt = format!(
        r#"{{
  "schema_version": "verifiedmark-report/0.3",
  "profile": "verifiedmark-dotnet/0.3",
  "passed": true,
  "stage": "ok",
  "summary": {{ "specs_checked": 1, "proofs_proved": 1 }},
  "diagnostics": [],
  "digests": {{ "tax.cs.v.md": "blake3:{b3}" }},
  "evidence": [
    {{
      "spec": "tax.cs.v.md",
      "spec_digest": "blake3:{b3}",
      "core": "verifiedmark-core/0.3",
      "profile": "verifiedmark-dotnet/0.3",
      "effective_policy": {{
        "permissions": {{ "mode": "only", "capabilities": ["pure"] }},
        "overflow": "checked"
      }},
      "checked_inputs": {{}},
      "eligible": true
    }}
  ]
}}"#
    );
    write_file(foreign_tmp.path(), "tax.cs.v.md.verified.json", &receipt);
    let caller_spec = write_file(
        foreign_tmp.path(),
        "checkout.rs.v.md",
        "# Checkout\n\n## Permissions\n- Only: `pure`\n\n## Imports\n- `tax.cs.v.md`\n\n## Behavior\n\n### `id(x: i32) -> i32`\n- Returns `result == x`\n",
    );
    write_file(
        foreign_tmp.path(),
        "checkout.rs",
        "pub fn id(x: i32) -> i32 { x }\n",
    );
    let rep_b3 = verify_paths(&[caller_spec], &opts).unwrap();
    assert!(
        rep_b3.passed,
        "valid blake3 foreign receipt should pass: {rep_b3:?}"
    );
}
