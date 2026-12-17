//! Data structures representing parsed `*.rs.v.md` specifications and `verifiedmark-report/0.1`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Severity of a verification diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Fatal verification failure.
    Error,
    /// Non-fatal advisory warning.
    Warning,
}

/// Structured machine-readable diagnostic conforming to `verifiedmark-report/0.1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Pipeline stage (`parse`, `dependencies`, `check`, `capabilities`, `export`, `proof`, `budget`, `scenario`, `simulate`).
    pub stage: String,
    /// Diagnostic severity (`error` or `warning`).
    pub severity: Severity,
    /// Human- and agent-readable explanation.
    pub message: String,
    /// Spec file path, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
    /// Target function, type, or module name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// 1-based line number in the spec or source file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Optional decoded counterexample witness bindings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<BTreeMap<String, String>>,
}

impl Diagnostic {
    /// Constructs a new error diagnostic.
    pub fn error(stage: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            stage: stage.into(),
            severity: Severity::Error,
            message: message.into(),
            spec: None,
            target: None,
            line: None,
            witness: None,
        }
    }

    /// Attaches a spec path to this diagnostic.
    #[must_use]
    pub fn with_spec(mut self, spec: impl Into<String>) -> Self {
        self.spec = Some(spec.into());
        self
    }

    /// Attaches a target symbol name to this diagnostic.
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    /// Attaches a 1-based line number to this diagnostic.
    #[must_use]
    pub fn with_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    /// Attaches a concrete counterexample witness to this diagnostic.
    #[must_use]
    pub fn with_witness(mut self, witness: BTreeMap<String, String>) -> Self {
        if !witness.is_empty() {
            self.witness = Some(witness);
        }
        self
    }
}

/// Summary counters included in `verifiedmark-report/0.1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifySummary {
    /// Number of specification documents checked.
    pub specs_checked: usize,
    /// Number of functions verified by Z3.
    pub functions_proved: usize,
    /// Number of proofs served from `.plimsoll-cache/`.
    pub cache_hits: usize,
    /// Number of Mermaid state machines verified.
    pub state_machines_verified: usize,
    /// Number of inline example table rows found.
    pub example_rows: usize,
    /// Number of `#### Scenario:` blocks executed and passed.
    #[serde(default)]
    pub scenarios_passed: usize,
    /// Number of `#### Fuzz` runs executed and passed.
    #[serde(default)]
    pub fuzz_runs_passed: usize,
    /// Number of `#### Simulate` seeds executed and passed.
    #[serde(default)]
    pub simulate_seeds_passed: usize,
}

/// Canonical `verifiedmark-report/0.1` verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Always `"verifiedmark-report/0.1"`.
    pub schema_version: String,
    /// Profile identifier (`"verifiedmark-rust/0.1"`).
    pub profile: String,
    /// `true` iff zero error diagnostics were produced.
    pub passed: bool,
    /// `"ok"` when passed, otherwise the first failing stage name.
    pub stage: String,
    /// All diagnostics emitted during verification.
    pub diagnostics: Vec<Diagnostic>,
    /// Optional summary metrics.
    pub summary: VerifySummary,
}

/// Classification of a VerifiedMark document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DocumentKind {
    /// Concrete module (`## Behavior`).
    Behavior,
    /// Contract-only interface (`## Interface`).
    Interface,
    /// Native test suite (`## Tests`).
    Tests,
    /// Directory or crate manifest (`_crate.rs.v.md` / `_mod.rs.v.md`).
    Manifest,
}

/// Permission directive mode under `## Permissions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionMode {
    /// No `## Permissions` directives declared.
    Unspecified,
    /// `- Only: ...` allowlist with implicit deny of everything else.
    Only,
    /// `- Allow: ...` additive list.
    Allow,
    /// `- Deny: ...` only.
    Deny,
}

/// Parsed `## Permissions` policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecPermissions {
    /// Directive mode.
    pub mode: PermissionMode,
    /// Allowed capability tokens (canonicalized lowercase).
    pub capabilities: Vec<String>,
    /// Explicitly denied capability tokens (canonicalized lowercase).
    pub denied: Vec<String>,
}

impl SpecPermissions {
    /// Returns `true` if this module is strictly pure (`- Only: pure` / `none`).
    pub fn is_pure(&self) -> bool {
        self.mode == PermissionMode::Only
            && self.capabilities.iter().all(|c| c == "pure" || c == "none")
    }

    /// Returns `true` if `cap` is permitted under this policy.
    pub fn allows(&self, cap: &str) -> bool {
        let low = cap.to_ascii_lowercase();
        if self.denied.iter().any(|d| d == &low) {
            return false;
        }
        // `unsafe` is always forbidden unless explicitly listed in allow/only!
        if low == "unsafe" {
            return self.capabilities.iter().any(|c| c == "unsafe");
        }
        match self.mode {
            PermissionMode::Only | PermissionMode::Allow => self
                .capabilities
                .iter()
                .any(|c| c == &low || (c == "console" && (low == "alloc" || low == "io"))),
            PermissionMode::Deny | PermissionMode::Unspecified => true,
        }
    }
}

/// Arithmetic overflow verification mode under `## Limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverflowMode {
    /// Prove absence of signed/unsigned overflow and div/rem-by-zero.
    Checked,
    /// Unbounded mathematical integers.
    Unbounded,
    /// Fixed-width bit-vectors matching each Rust operand's width (`bv` / `wrapping`).
    Bv,
    /// Fixed 32-bit bit-vectors.
    Bv32,
    /// Fixed 64-bit bit-vectors.
    Bv64,
}

/// Panic-freedom verification mode (`verifiedmark-rust/0.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PanicMode {
    /// Prove all panicking operations (`unwrap`, `expect`, indexing, `panic!`) unreachable.
    Forbid,
    /// Allow explicit panics while still proving contracts.
    Allow,
}

/// Target word width for `usize`/`isize` (`verifiedmark-rust/0.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PointerWidth {
    /// 64-bit `usize`/`isize` (default).
    Bits64,
    /// 32-bit `usize`/`isize`.
    Bits32,
    /// Portable: obligations proved under both 32-bit and 64-bit widths.
    Portable,
}

/// Parsed `## Limits` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecLimits {
    /// Overflow checking mode (default: `checked` in Rust profile).
    pub overflow: OverflowMode,
    /// Whether `- Overflow:` was explicitly declared in this document.
    #[serde(default, skip_serializing_if = "is_false")]
    pub overflow_explicit: bool,
    /// Panic-freedom mode (default: `forbid` in Rust profile).
    pub panic: PanicMode,
    /// Whether `- Panic:` was explicitly declared in this document.
    #[serde(default, skip_serializing_if = "is_false")]
    pub panic_explicit: bool,
    /// Pointer width for `usize`/`isize` (default: `64`).
    pub pointer_width: PointerWidth,
    /// Whether `- Pointer width:` was explicitly declared in this document.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pointer_width_explicit: bool,
    /// Extra profile directives preserved verbatim.
    pub directives: BTreeMap<String, String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// Named constant under `## Constants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecConstant {
    /// Constant identifier.
    pub name: String,
    /// Raw expression/literal text.
    pub raw_value: String,
    /// 1-based line number.
    pub line: usize,
}

/// Structural invariant under `## Invariants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecInvariant {
    /// Target Rust struct or enum type name.
    pub type_name: String,
    /// Boolean invariant expression.
    pub expression: String,
    /// 1-based line number.
    pub line: usize,
}

/// Interface binding under `## Bindings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecBinding {
    /// Abstract interface path/trait name.
    pub interface: String,
    /// Concrete implementation path/type name.
    pub implementation: String,
    /// 1-based line number.
    pub line: usize,
}

/// Function parameter declared in an H3 function heading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecParameter {
    /// Parameter name (`self` for receiver shorthand).
    pub name: String,
    /// Rust/Core type string.
    pub ty: String,
}

/// Contract bullet classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecContractKind {
    /// Precondition (`Given` bullet).
    Given,
    /// Unconditional postcondition (`Returns` or `Then` bullet).
    Returns,
    /// Conditional postcondition (`When ..., returns ...` bullet).
    WhenReturns,
}

/// Parsed BDD contract clause under a function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecContract {
    /// Contract clause kind.
    pub kind: SpecContractKind,
    /// Optional guard condition for `WhenReturns`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// Main boolean contract expression.
    pub expression: String,
    /// 1-based line number.
    pub line: usize,
}

/// Inline GFM pipe table of concrete acceptance examples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecExampleTable {
    /// Column headers.
    pub headers: Vec<String>,
    /// Data rows.
    pub rows: Vec<Vec<String>>,
}

/// Multi-line `#### Case:` fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecCase {
    /// Case label.
    pub label: String,
    /// Parameter and expected return bindings.
    pub bindings: BTreeMap<String, String>,
}

/// Single step in a `#### Scenario:` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecScenarioStep {
    /// `"given"`, `"when"`, or `"then"`.
    pub kind: String,
    /// Raw step expression.
    pub expression: String,
}

/// Stateful host `#### Scenario:` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecScenario {
    /// Scenario label.
    pub label: String,
    /// Ordered Given/When/Then steps.
    pub steps: Vec<SpecScenarioStep>,
}

/// Deterministic `#### Fuzz` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecFuzz {
    /// Number of deterministic runs (`1..=10_000`).
    pub runs: u32,
    /// Parameter generator specifications.
    pub generators: BTreeMap<String, String>,
    /// Properties asserted on every run.
    pub properties: Vec<String>,
}

/// Multi-seed `#### Simulate` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecSimulate {
    /// Number of sequential seeds (`1..=10_000`).
    pub seeds: u32,
    /// Starting seed (default `1`).
    pub seed_start: u64,
    /// Optional `- Given` virtual host pre-state clauses applied before each seed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub given: Vec<String>,
    /// Properties asserted on every seed.
    pub properties: Vec<String>,
}

/// Function declared under `## Behavior`, `## Interface`, or `## Tests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecFunction {
    /// Function or `Type::method` name.
    pub name: String,
    /// Ordered parameters.
    pub parameters: Vec<SpecParameter>,
    /// Return type string.
    pub return_type: String,
    /// 1-based line number of the `###` heading.
    pub line: usize,
    /// BDD contracts.
    pub contracts: Vec<SpecContract>,
    /// Optional inline GFM example table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub examples: Option<SpecExampleTable>,
    /// Multi-line `#### Case:` fixtures.
    pub cases: Vec<SpecCase>,
    /// Stateful `#### Scenario:` fixtures.
    pub scenarios: Vec<SpecScenario>,
    /// Deterministic `#### Fuzz` blocks.
    pub fuzz: Vec<SpecFuzz>,
    /// Multi-seed `#### Simulate` blocks.
    pub simulate: Vec<SpecSimulate>,
}

/// Mermaid `stateDiagram-v2` block under `## States` / `#### State Machine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecStateMachine {
    /// Raw Mermaid `stateDiagram-v2` source.
    pub mermaid: String,
    /// Target transition function name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_method: Option<String>,
    /// Optional terminal-check helper function name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_check: Option<String>,
    /// Optional accepted enum variant name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_variant: Option<String>,
    /// Optional rejected enum variant name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected_variant: Option<String>,
}

/// Mermaid `sequenceDiagram` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecSequence {
    /// Sequence label.
    pub label: String,
    /// Raw Mermaid source.
    pub mermaid: String,
    /// Optional deterministic seed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
}

/// Negative verification test assertion (`## Expect Failure`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecExpectFailure {
    /// Expected failing stage name.
    pub stage: String,
    /// Optional substring required in diagnostic message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
}

/// Complete parsed VerifiedMark specification document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecDocument {
    /// Module or manifest name from `# <name>`.
    pub name: String,
    /// Captured prose docstring beneath `# <name>`.
    pub description: String,
    /// Document classification.
    pub document_kind: DocumentKind,
    /// Capability policy.
    pub permissions: SpecPermissions,
    /// Verification limits.
    pub limits: SpecLimits,
    /// Declared module constants.
    pub constants: Vec<SpecConstant>,
    /// Declared type invariants.
    pub invariants: Vec<SpecInvariant>,
    /// Declared interface bindings.
    pub bindings: Vec<SpecBinding>,
    /// Declared functions.
    pub functions: Vec<SpecFunction>,
    /// Declared Mermaid state machines.
    pub state_machines: Vec<SpecStateMachine>,
    /// Declared Mermaid interaction sequences.
    pub sequences: Vec<SpecSequence>,
    /// Optional Mermaid `## Topology` flowchart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topology: Option<String>,
    /// Optional `## Expect Failure` assertion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expect_failure: Option<SpecExpectFailure>,
    /// Extra Rust-profile H2 sections (e.g., `## Dependencies`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_sections: BTreeMap<String, Vec<String>>,
}
