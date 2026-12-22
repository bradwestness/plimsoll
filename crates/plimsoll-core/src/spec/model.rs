//! Data structures representing parsed `*.rs.v.md` specifications (`verifiedmark-ast/0.5`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub use crate::spec::report::{
    ArtifactBinding, CANONICAL_STAGES, CompletenessMetric, Diagnostic, EffectivePermissions,
    EffectivePolicy, Severity, ToolInfo, VerificationEvidence, VerifyReport, VerifySummary,
    Witness, is_canonical_stage, is_valid_diagnostic_stage,
};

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
    /// Returns `true` if this module is strictly pure (`- Only: pure`).
    pub fn is_pure(&self) -> bool {
        self.mode == PermissionMode::Only
            && !self.capabilities.is_empty()
            && self.capabilities.iter().all(|c| c == "pure")
    }

    /// Returns `true` if `cap` is permitted under this policy.
    pub fn allows(&self, cap: &str) -> bool {
        let low = cap.to_ascii_lowercase();
        let is_proc = low == "proc" || low == "process";
        let matches = |token: &str| {
            if is_proc {
                token == "proc" || token == "process"
            } else {
                token == low
            }
        };
        if self.denied.iter().any(|d| matches(d)) {
            return false;
        }
        // `unsafe` is always forbidden unless explicitly listed in allow/only!
        if low == "unsafe" {
            return self.capabilities.iter().any(|c| c == "unsafe");
        }
        match self.mode {
            PermissionMode::Only | PermissionMode::Allow => {
                self.capabilities.iter().any(|c| matches(c))
            }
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
    /// Fixed-width bit-vectors matching each Rust operand's width.
    Bv,
}

/// Panic-freedom verification mode (`verifiedmark-rust/0.2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PanicMode {
    /// Prove all panicking operations (`unwrap`, `expect`, indexing, `panic!`) unreachable.
    #[default]
    Forbid,
    /// Allow explicit panics while still proving contracts.
    Allow,
}

/// Target word width for `usize`/`isize` (`verifiedmark-rust/0.2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PointerWidth {
    /// 64-bit `usize`/`isize` (default).
    #[default]
    Bits64,
    /// 32-bit `usize`/`isize`.
    Bits32,
    /// Portable: obligations proved under both 32-bit and 64-bit widths.
    Portable,
}

/// Parsed `## Limits` configuration (serializes strictly to `{ overflow, directives }` per `ast/0.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecLimits {
    /// Overflow checking mode (default: `checked` in Rust profile).
    pub overflow: OverflowMode,
    /// Whether `- Overflow:` was explicitly declared in this document.
    #[serde(skip)]
    pub overflow_explicit: bool,
    /// Panic-freedom mode (default: `forbid` in Rust profile).
    #[serde(skip)]
    pub panic: PanicMode,
    /// Whether `- Panic:` was explicitly declared in this document.
    #[serde(skip)]
    pub panic_explicit: bool,
    /// Pointer width for `usize`/`isize` (default: `64`).
    #[serde(skip)]
    pub pointer_width: PointerWidth,
    /// Whether `- Pointer width:` was explicitly declared in this document.
    #[serde(skip)]
    pub pointer_width_explicit: bool,
    /// Extra profile directives preserved verbatim.
    pub directives: BTreeMap<String, String>,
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

/// Many-to-many interface conformance declaration under `## Implements` (`SPEC.md` §10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecImplements {
    /// Optional concrete target type (`None` for module-level conformance).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Target abstract interface path/name.
    pub interface: String,
    /// 1-based line number.
    pub line: usize,
}

/// Cross-module or cross-profile federated import under `## Imports` (`SPEC.md` §10.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecImport {
    /// Optional local alias (`alias from path`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Workspace-confined relative path to the imported specification.
    pub path: String,
    /// Optional capability attenuation list from `(allow: ...)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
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
    #[serde(rename = "type")]
    pub ty: String,
}

/// Contract bullet classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecContractKind {
    /// Precondition (`Given` bullet).
    Given,
    /// Unconditional postcondition (`Returns` bullet).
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
    /// Bindings whose value is literal Markdown fence content.
    #[serde(skip)]
    pub fenced_bindings: BTreeSet<String>,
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

/// Immutable `let <ident> = <expr>` binding inside a `#### Simulate` block (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecSimulateBinding {
    /// Local binding identifier (must not be `result`).
    pub name: String,
    /// Initializer expression evaluated once per seed.
    pub expression: String,
    /// 1-based line number of the binding bullet.
    pub line: usize,
}

/// Lexical item inside a `#### Simulate` block (binding or property, evaluated in order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecSimulateItem {
    /// Immutable local `let` binding.
    Binding(SpecSimulateBinding),
    /// Boolean property assertion.
    Property(String),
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
    /// Optional immutable `let <ident> = <expr>` bindings evaluated once per seed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<SpecSimulateBinding>,
    /// Properties asserted on every seed.
    pub properties: Vec<String>,
    /// Lexical sequence of bindings and properties for exact evaluation order.
    #[serde(skip)]
    pub items: Vec<SpecSimulateItem>,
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
    /// Explicit `- Unchecked: <reason>` opt-out justification (`SPEC.md` §6.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchecked_reason: Option<String>,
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

/// Mermaid `stateDiagram-v2` block under `## State Machine` / `#### State Machine`.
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

/// Explicit participant/actor declaration inside a Mermaid `sequenceDiagram` (`SPEC.md` §9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecSequenceParticipant {
    /// Participant alias identifier.
    pub alias: String,
    /// Optional bound workspace/module target (`participant <Alias> as <target>`).
    pub target: Option<String>,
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
    /// Explicit `participant` / `actor` declarations parsed from the Mermaid diagram.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub participants: Vec<SpecSequenceParticipant>,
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
    /// Declared many-to-many interface conformances (`## Implements`).
    pub implements: Vec<SpecImplements>,
    /// Declared federated specification imports (`## Imports`).
    pub imports: Vec<SpecImport>,
    /// Declared interface bindings (`## Bindings`).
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
