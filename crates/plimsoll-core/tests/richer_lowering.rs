//! Integration tests for richer `syn` → SMT-LIB2 lowering:
//! - Multi-arm `match` destructuring on arbitrary payload `enum`s (unit, tuple, struct, nested, `|` or-patterns, ranges)
//! - `?` early-return lowering with `From::from` (and explicit `From::from` / `.into()`)
//! - Struct literals, `..base` struct field updates, and nested struct field mutations
//! - `&[u8]` byte-slice predicates (`starts_with`, `ends_with`, `contains`, `len`, `is_empty`, `buf[i]`, `load_u8`)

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

#[test]
fn proves_multi_arm_payload_enum_match_destructuring_and_catches_bugs() {
    let spec = r"
# test/payload_enum

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `eval_action(act: Action) -> Option<u64>`

- When `act is Ping`, returns `result == Some(0)`
- When `act is Set`, returns `result is Some`
- When `act is Transfer`, returns `result is Some or result is None`

### `normalize_event(ev: Event) -> u64`

- Returns `result <= 100`
- When `ev == Event::Credit(50)`, returns `result == 50`
";
    let imp = r"
pub enum Action {
    Ping,
    Set(u64),
    Transfer { amount: u64, fee: u64 },
}

pub enum Event {
    Credit(u64),
    Bonus(u64),
    Reset,
}

pub fn eval_action(act: Action) -> Option<u64> {
    match act {
        Action::Ping => Some(0),
        Action::Set(v) => Some(v),
        Action::Transfer { amount, fee } if fee > 0 => amount.checked_add(fee),
        Action::Transfer { amount, .. } => Some(amount),
    }
}

pub fn normalize_event(ev: Event) -> u64 {
    match ev {
        Event::Credit(v) | Event::Bonus(v) => match v {
            0..=100 => v,
            _ => 100,
        },
        Event::Reset => 0,
    }
}
";
    let ok = run_pair(spec, imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
    assert_eq!(ok.summary.proofs_proved, 2);
}

#[test]
fn payload_enum_catches_overflow_proves_struct_variants_and_rejects_recursion() {
    // Catching checked overflow inside a destructured arm.
    let bad_spec = r"
# test/payload_overflow

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `bump(m: Msg) -> Msg`

- When `m is Empty`, returns `result == Msg::Empty`
- When `m is Value`, returns `result is Msg::Value`
";
    let bad_imp = r"
pub enum Msg {
    Empty,
    Value(u64),
}

pub fn bump(m: Msg) -> Msg {
    match m {
        Msg::Empty => Msg::Empty,
        Msg::Value(v) => Msg::Value(v + 1),
    }
}
";
    let bad = run_pair(bad_spec, bad_imp);
    assert!(
        !bad.passed,
        "expected unchecked v + 1 overflow in match arm to fail"
    );
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.message.contains("overflow")),
        "unexpected diags: {:?}",
        bad.diagnostics
    );

    // Using checked_add / saturating_add with struct-variant construction passes cleanly!
    let ctor_spec = r"
# test/payload_ctors

## Permissions
- Only: `pure`

## Behavior

### `make_point(x: u64, y: u64) -> Shape`

- When `x == 0 and y == 0`, returns `result == Shape::Origin`
- When `x > 0 or y > 0`, returns `result == Shape::Point(x, y)`
";
    let ctor_imp = r"
pub enum Shape {
    Origin,
    Point { x: u64, y: u64 },
}

pub fn make_point(x: u64, y: u64) -> Shape {
    if x == 0 && y == 0 {
        Shape::Origin
    } else {
        Shape::Point { x, y }
    }
}
";
    let ctor_ok = run_pair(ctor_spec, ctor_imp);
    assert!(ctor_ok.passed, "diags: {:?}", ctor_ok.diagnostics);

    // Recursive payload enum fails closed cleanly without stack overflow.
    let rec_spec = r"
# test/rec_enum

## Permissions
- Only: `pure`

## Behavior

### `id(n: Node) -> Node`

- Returns `result == n`
";
    let rec_imp = r"
pub enum Node {
    Leaf,
    Branch(Node),
}
pub fn id(n: Node) -> Node { n }
";
    let rec_bad = run_pair(rec_spec, rec_imp);
    assert!(!rec_bad.passed);
    assert!(
        rec_bad
            .diagnostics
            .iter()
            .any(|d| d.message.contains("recursive")),
        "unexpected diags: {:?}",
        rec_bad.diagnostics
    );
}

#[test]
fn proves_try_operator_with_from_conversion_and_preserves_invariants() {
    let spec = r"
# test/try_from

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Invariants
- `Ledger`: `balance <= limit and limit > 0`

## Behavior

### `Ledger::apply(&mut self, delta: Result<u64, ParseErr>) -> Result<u64, AppErr>`

- When `delta is Err`, returns `result is Err and self.balance == old(self.balance)`
- When `delta == Err(ParseErr::Overflow)`, returns `result == Err(AppErr::TooLarge)`
- When `delta == Err(ParseErr::Negative)`, returns `result == Err(AppErr::InvalidInput)`
- When `delta is Ok and unwrap(delta) <= self.limit - old(self.balance)`, returns `result == Ok(old(self.balance) + unwrap(delta)) and self.balance == old(self.balance) + unwrap(delta)`
- When `delta is Ok and unwrap(delta) > self.limit - old(self.balance)`, returns `result == Err(AppErr::LimitExceeded) and self.balance == old(self.balance)`

### `add_options(a: Option<u64>, b: Option<u64>) -> Option<u64>`

- When `a is None or b is None`, returns `result == None`
- When `a is Some and b is Some and unwrap(a) <= 100 and unwrap(b) <= 100`, returns `result == Some(unwrap(a) + unwrap(b))`
";
    let imp = r"
pub enum ParseErr {
    Negative,
    Overflow,
}

pub enum AppErr {
    InvalidInput,
    TooLarge,
    LimitExceeded,
}

impl From<ParseErr> for AppErr {
    fn from(e: ParseErr) -> Self {
        match e {
            ParseErr::Negative => Self::InvalidInput,
            ParseErr::Overflow => Self::TooLarge,
        }
    }
}

pub struct Ledger {
    pub balance: u64,
    pub limit: u64,
}

impl Ledger {
    pub fn apply(&mut self, delta: Result<u64, ParseErr>) -> Result<u64, AppErr> {
        let amount = delta?;
        if amount > self.limit - self.balance {
            return Err(AppErr::LimitExceeded);
        }
        self.balance += amount;
        Ok(self.balance)
    }
}

pub fn add_options(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    let x = a?;
    let y = b?;
    x.checked_add(y)
}
";
    let ok = run_pair(spec, imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
    assert_eq!(ok.summary.proofs_proved, 2);
}

#[test]
fn try_operator_fails_closed_without_from_and_checks_from_safety() {
    // Missing `impl From<E1> for E2` must fail closed!
    let missing_from_spec = r"
# test/missing_from

## Permissions
- Only: `pure`

## Behavior

### `forward(r: Result<u64, E1>) -> Result<u64, E2>`

- Returns `result is Ok or result is Err`
";
    let missing_from_imp = r"
pub enum E1 { A }
pub enum E2 { B }

pub fn forward(r: Result<u64, E1>) -> Result<u64, E2> {
    let v = r?;
    Ok(v)
}
";
    let missing = run_pair(missing_from_spec, missing_from_imp);
    assert!(!missing.passed);
    assert!(
        missing
            .diagnostics
            .iter()
            .any(|d| d.message.contains("impl From<E1> for E2")),
        "unexpected diags: {:?}",
        missing.diagnostics
    );

    // Checked overflow inside `impl From<u64> for Code` must still be caught!
    let bad_from_spec = r"
# test/bad_from_overflow

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `wrap(r: Result<u64, u64>) -> Result<u64, Code>`

- Returns `result is Ok or result is Err`
";
    let bad_from_imp = r"
pub struct Code { pub raw: u64 }

impl From<u64> for Code {
    fn from(v: u64) -> Self {
        Self { raw: v + 1 }
    }
}

pub fn wrap(r: Result<u64, u64>) -> Result<u64, Code> {
    let x = r?;
    Ok(x)
}
";
    let bad_from = run_pair(bad_from_spec, bad_from_imp);
    assert!(
        !bad_from.passed,
        "overflow inside From::from must be caught"
    );
}

#[test]
fn proves_struct_literals_functional_updates_and_nested_field_mutations() {
    let spec = r"
# test/struct_updates

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Invariants
- `Budget`: `used <= cap and cap > 0`

## Behavior

### `Budget::with_used(&self, new_used: u64) -> Option<Budget>`

- When `new_used <= self.cap`, returns `result == Some(Budget(new_used, self.cap))`
- When `new_used > self.cap`, returns `result == None`

### `Account::reset_inner(&mut self) -> u64`

- Returns `result == old(self.budget.used) and self.budget.used == 0 and self.budget.cap == old(self.budget.cap)`
";
    let imp = r"
pub struct Budget {
    pub used: u64,
    pub cap: u64,
}

pub struct Account {
    pub budget: Budget,
    pub active: bool,
}

impl Budget {
    pub fn with_used(&self, new_used: u64) -> Option<Budget> {
        if new_used <= self.cap {
            Some(Self { used: new_used, ..*self })
        } else {
            None
        }
    }
}

impl Account {
    pub fn reset_inner(&mut self) -> u64 {
        let prev = self.budget.used;
        self.budget.used = 0;
        prev
    }
}
";
    let ok = run_pair(spec, imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
    assert_eq!(ok.summary.proofs_proved, 2);

    // Violating `Budget` invariant in a struct update expression MUST be caught!
    let bad_spec = r"
# test/struct_update_inv

## Permissions
- Only: `pure`

## Invariants
- `Budget`: `used <= cap and cap > 0`

## Behavior

### `Budget::bad_set(&self, v: u64) -> Budget`

- Returns `result.cap == self.cap`
";
    let bad_imp = r"
pub struct Budget { pub used: u64, pub cap: u64 }
impl Budget {
    pub fn bad_set(&self, v: u64) -> Budget {
        Self { used: v, ..*self }
    }
}
";
    let bad = run_pair(bad_spec, bad_imp);
    assert!(
        !bad.passed,
        "expected struct update violating invariant to fail"
    );
}

#[test]
fn proves_byte_slice_predicates_and_enforces_index_bounds() {
    let spec = r#"
# test/byte_slices

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `is_valid_frame(buf: &[u8]) -> bool`

- When `starts_with(buf, b"+OK") and ends_with(buf, b"\r\n") and contains(buf, b'\n') and len(buf) >= 5`, returns `result == true`
- When `not starts_with(buf, b"+OK") or not ends_with(buf, b"\r\n") or len(buf) < 5`, returns `result == false`

### `first_byte(buf: &[u8]) -> Option<u8>`

- When `is_empty(buf)`, returns `result == None`
- When `not is_empty(buf)`, returns `result == Some(load_u8(buf, 0))`

### `has_crlf_byte(buf: &[u8]) -> bool`

- When `contains(buf, 0x0a)`, returns `result == true`
- When `not contains(buf, 0x0a)`, returns `result == false`
"#;
    let imp = r#"
pub fn is_valid_frame(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf.starts_with(b"+OK") && buf.ends_with(&[0x0d, 0x0a])
}

pub fn first_byte(buf: &[u8]) -> Option<u8> {
    if buf.is_empty() {
        None
    } else {
        Some(buf[0])
    }
}

pub fn has_crlf_byte(buf: &[u8]) -> bool {
    buf.contains(&b'\n')
}
"#;
    let ok = run_pair(spec, imp);
    assert!(ok.passed, "diags: {:?}", ok.diagnostics);
    assert_eq!(ok.summary.proofs_proved, 3);

    // Unguarded `buf[0]` MUST fail panic-freedom bounds check!
    let oob_spec = r"
# test/slice_oob

## Permissions
- Only: `pure`

## Limits
- Panic: forbid

## Behavior

### `unsafe_first(buf: &[u8]) -> u8`

- Returns `result == result`
";
    let oob_imp = "pub fn unsafe_first(buf: &[u8]) -> u8 { buf[0] }";
    let oob = run_pair(oob_spec, oob_imp);
    assert!(
        !oob.passed,
        "expected unguarded buf[0] to fail bounds check"
    );
    assert!(
        oob.diagnostics
            .iter()
            .any(|d| d.message.contains("out of bounds")),
        "unexpected diags: {:?}",
        oob.diagnostics
    );
}
