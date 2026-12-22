//! Canonical `verifiedmark-report/0.5` report, diagnostic, witness, and validation types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::spec::evidence::{
    ArtifactBinding, EffectivePermissions, EffectivePolicy, VerificationEvidence,
};
use crate::spec::evidence::{
    is_valid_profile_id, validate_diagnostic, validate_digests, validate_evidence_list,
};
use crate::{PROFILE_ID, REPORT_SCHEMA_VERSION};

/// Report schema versions accepted by [`VerifyReport::validate`] (`ORACLE.md` §1).
pub const SUPPORTED_REPORT_SCHEMA_VERSIONS: &[&str] = &[
    "verifiedmark-report/0.2",
    "verifiedmark-report/0.3",
    "verifiedmark-report/0.4",
    "verifiedmark-report/0.5",
];

/// The 12 normative VerifiedMark Core `v0.5` verification pipeline stages (`SPEC.md` §12).
pub const CANONICAL_STAGES: &[&str] = &[
    "parse",
    "dependencies",
    "check",
    "capabilities",
    "export",
    "proof",
    "budget",
    "scenario",
    "simulate",
    "vacuity",
    "coverage",
    "mutation",
];

/// Diagnostic code marking an inconclusive solver or runner outcome (`SPEC.md` §11.2).
pub const INCONCLUSIVE_CODE: &str = "inconclusive";

/// Valid `witness.kind` discriminators in `verify-report.v0.5.schema.json`.
pub const VALID_WITNESS_KINDS: &[&str] = &[
    "smt", "example", "fuzz", "fsm", "scenario", "simulate", "vacuity", "coverage", "mutation",
];

/// Returns `true` if `stage` is one of the 12 canonical VerifiedMark Core `v0.5` pipeline stages.
pub fn is_canonical_stage(stage: &str) -> bool {
    CANONICAL_STAGES.contains(&stage)
}

/// Returns `true` if `stage` is valid on a diagnostic (12 canonical stages plus `"tool"`).
pub fn is_valid_diagnostic_stage(stage: &str) -> bool {
    is_canonical_stage(stage) || stage == "tool"
}

/// Severity of a verification diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Fatal verification failure.
    Error,
    /// Non-fatal advisory warning.
    Warning,
}

const fn default_severity() -> Severity {
    Severity::Error
}

/// Implementing verifier identity included in `verifiedmark-report/0.2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolInfo {
    /// Tool name (e.g. `"plimsoll"`).
    pub name: String,
    /// Tool version string (e.g. `"0.1.0"`).
    pub version: String,
}

impl ToolInfo {
    /// Returns the default Plimsoll verifier identity.
    pub fn plimsoll() -> Self {
        Self {
            name: "plimsoll".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Aggregate deterministic completeness ratio (`count <= total`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletenessMetric {
    /// Covered branches or killed mutants.
    pub count: usize,
    /// Total branches or non-equivalent mutants.
    pub total: usize,
}

/// Structured counterexample or replay witness on `diagnostics[].witness` (`verifiedmark-report/0.2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Witness {
    /// Verification mechanism (`smt`, `example`, `fuzz`, `fsm`, `scenario`, `simulate`, `coverage`, `mutation`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Deterministic replay seed for fuzzing, scenario, or simulation failures.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    /// Map of parameter/variable names to concrete decoded values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inputs: Option<BTreeMap<String, Value>>,
    /// Expected output or postcondition value when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    /// Observed output or counterexample result value when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<Value>,
    /// Open extension fields permitted by `verify-report.v0.2.schema.json`.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Witness {
    /// Builds a structured witness from a kind and stringified variable map (extracting `"seed"`
    /// for example, fuzz, scenario, and simulation failures).
    pub fn from_string_map(kind: impl Into<String>, map: BTreeMap<String, String>) -> Self {
        let kind_str = kind.into();
        let mut seed = None;
        let mut inputs = BTreeMap::new();
        for (k, v) in map {
            if k == "seed"
                && matches!(
                    kind_str.as_str(),
                    "example" | "fuzz" | "scenario" | "simulate"
                )
                && let Ok(parsed) = v.parse::<u64>()
            {
                seed = Some(parsed);
                continue;
            }
            let name = if kind_str == "example" {
                k.strip_prefix("input:").unwrap_or(&k).to_string()
            } else {
                k
            };
            inputs.insert(name, Value::String(v));
        }
        Self {
            kind: Some(kind_str),
            seed,
            inputs: (!inputs.is_empty()).then_some(inputs),
            expected: None,
            actual: None,
            extra: BTreeMap::new(),
        }
    }

    /// Returns `true` if `key` exists in `inputs` (or is `"seed"` when `seed.is_some()`).
    pub fn contains_key(&self, key: &str) -> bool {
        (key == "seed" && self.seed.is_some())
            || self.inputs.as_ref().is_some_and(|m| m.contains_key(key))
    }

    /// Returns the string representation of `inputs[key]` (or `seed` when `key == "seed"`).
    pub fn get_input_str(&self, key: &str) -> Option<String> {
        if key == "seed"
            && let Some(s) = self.seed
        {
            return Some(s.to_string());
        }
        self.inputs.as_ref()?.get(key).map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    }

    /// Returns `true` when this witness carries no seed, inputs, expected, actual, or extra data.
    pub fn is_empty(&self) -> bool {
        self.seed.is_none()
            && self.inputs.as_ref().is_none_or(BTreeMap::is_empty)
            && self.expected.is_none()
            && self.actual.is_none()
            && self.extra.is_empty()
    }
}

/// Structured machine-readable diagnostic conforming to `verifiedmark-report/0.2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    /// Pipeline stage (one of [`CANONICAL_STAGES`] or `"tool"`).
    pub stage: String,
    /// Diagnostic severity (`error` or `warning`).
    #[serde(default = "default_severity")]
    pub severity: Severity,
    /// Optional profile- or tool-specific diagnostic identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Spec file path, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
    /// Optional path to the file where the diagnostic occurred when distinct from `spec`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Target function, type, or module name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Optional 1-based starting line number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Optional 1-based starting column (UTF-16 code units).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Optional 1-based inclusive ending line number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    /// Optional 1-based exclusive ending column (UTF-16 code units).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    /// Human- and agent-readable explanation.
    pub message: String,
    /// Optional structured counterexample witness.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
}

impl Diagnostic {
    /// Constructs a new error diagnostic.
    pub fn error(stage: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            stage: stage.into(),
            severity: Severity::Error,
            code: None,
            spec: None,
            file: None,
            target: None,
            line: None,
            column: None,
            end_line: None,
            end_column: None,
            message: message.into(),
            witness: None,
        }
    }

    /// Attaches a spec path to this diagnostic.
    #[must_use]
    pub fn with_spec(mut self, spec: impl Into<String>) -> Self {
        self.spec = Some(spec.into());
        self
    }

    /// Attaches an implementation/source file path distinct from `spec`.
    #[must_use]
    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(file.into());
        self
    }

    /// Attaches a diagnostic code.
    #[must_use]
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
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

    /// Attaches a structured counterexample witness to this diagnostic.
    #[must_use]
    pub fn with_witness(mut self, witness: Witness) -> Self {
        if !witness.is_empty() {
            self.witness = Some(witness);
        }
        self
    }

    /// Returns `true` if this diagnostic records an inconclusive solver/runner verdict.
    pub fn is_inconclusive(&self) -> bool {
        self.code.as_deref() == Some(INCONCLUSIVE_CODE)
    }
}

/// Summary counters included in `verifiedmark-report/0.5`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerifySummary {
    /// Number of specification documents checked.
    pub specs_checked: usize,
    /// Number of functions verified by Z3.
    pub proofs_proved: usize,
    /// Number of proofs served from `.plimsoll-cache/`.
    pub proofs_cached: usize,
    /// Number of inline example table rows checked.
    pub examples_checked: usize,
    /// Number of Mermaid state machines verified.
    pub state_machines_verified: usize,
    /// Number of `#### Fuzz` runs executed and passed.
    pub fuzz_runs: usize,
    /// Number of `#### Simulate` seeds executed and passed.
    pub simulations_run: usize,
    /// Count of `## Behavior` exports opted out via `- Unchecked: <reason>` (`SPEC.md` §6.1).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unchecked_exports: usize,
    /// Trivial-stub vacuity refutation ratio (`SPEC.md` §6.5, Stage 10 `vacuity`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_checks: Option<CompletenessMetric>,
    /// Optional deterministic branch coverage ratio.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_coverage: Option<CompletenessMetric>,
    /// Optional deterministic mutation completeness ratio.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutation_completeness: Option<CompletenessMetric>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Canonical `verifiedmark-report/0.5` verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyReport {
    /// Always `"verifiedmark-report/0.3"` (or `"verifiedmark-report/0.2"` for frozen v0.2 reports).
    pub schema_version: String,
    /// Profile identifier (`"verifiedmark-rust/0.3"`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
    /// Optional implementing verifier identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolInfo>,
    /// `true` iff zero error diagnostics were produced.
    pub passed: bool,
    /// `"ok"` when passed, otherwise the first failing stage name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stage: String,
    /// Optional concise summary message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Aggregate deterministic summary metrics.
    #[serde(default)]
    pub summary: VerifySummary,
    /// All diagnostics emitted during verification.
    pub diagnostics: Vec<Diagnostic>,
    /// Optional child per-profile reports for federated workspaces.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reports: Option<Vec<Self>>,
    /// Optional map of relative specification paths to prefixed lowercase hex content digests
    /// (`sha256:<64 hex>` or `blake3:<64 hex>`) for cross-profile `## Imports` attestation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digests: Option<BTreeMap<String, String>>,
    /// Optional structured per-subject federation evidence records (`SPEC.md` §10.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<VerificationEvidence>>,
    /// Open extension bag for profile- or tool-specific telemetry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<BTreeMap<String, Value>>,
}

impl VerifyReport {
    /// Builds a `stage: "tool"` failure report (e.g. missing Z3 binary or unreadable path).
    pub fn tool_error(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            schema_version: REPORT_SCHEMA_VERSION.to_string(),
            profile: PROFILE_ID.to_string(),
            tool: Some(ToolInfo::plimsoll()),
            passed: false,
            stage: "tool".to_string(),
            message: Some(msg.clone()),
            summary: VerifySummary::default(),
            diagnostics: vec![Diagnostic::error("tool", msg)],
            reports: None,
            digests: None,
            evidence: None,
            extensions: None,
        }
    }

    /// Returns the number of passed `#### Scenario:` blocks stored under `extensions.scenarios_passed`.
    pub fn scenarios_passed(&self) -> usize {
        self.extensions
            .as_ref()
            .and_then(|e| e.get("scenarios_passed"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
    }

    /// Validates this report against `verifiedmark-report/0.3` (and frozen `0.2`) rules (`ORACLE.md` §1.3).
    pub fn validate(&self) -> Result<(), String> {
        if !SUPPORTED_REPORT_SCHEMA_VERSIONS.contains(&self.schema_version.as_str()) {
            return Err(format!(
                "invalid schema_version '{}'; expected one of {:?}",
                self.schema_version, SUPPORTED_REPORT_SCHEMA_VERSIONS
            ));
        }
        if !self.profile.is_empty() && !is_valid_profile_id(&self.profile) {
            return Err(format!("invalid profile identifier '{}'", self.profile));
        }
        if self.schema_version == "verifiedmark-report/0.2" && self.evidence.is_some() {
            return Err("'evidence' is only supported in verifiedmark-report/0.3 and later".into());
        }
        if !self.stage.is_empty() && self.stage != "ok" && !is_valid_diagnostic_stage(&self.stage) {
            return Err(format!("invalid top-level stage '{}'", self.stage));
        }
        if !self.passed && self.diagnostics.is_empty() {
            return Err(
                "failed report (passed == false) must contain at least one diagnostic".into(),
            );
        }
        if self.passed
            && self
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
        {
            return Err(
                "passing report (passed == true) must not contain error diagnostics".into(),
            );
        }
        if let Some(m) = self.summary.stub_checks
            && m.count > m.total
        {
            return Err(format!(
                "stub_checks count ({}) exceeds total ({})",
                m.count, m.total
            ));
        }
        if let Some(m) = self.summary.branch_coverage
            && m.count > m.total
        {
            return Err(format!(
                "branch_coverage count ({}) exceeds total ({})",
                m.count, m.total
            ));
        }
        if let Some(m) = self.summary.mutation_completeness
            && m.count > m.total
        {
            return Err(format!(
                "mutation_completeness count ({}) exceeds total ({})",
                m.count, m.total
            ));
        }
        if let Some(tool) = &self.tool
            && (tool.name.is_empty() || tool.version.is_empty())
        {
            return Err("tool.name and tool.version must be non-empty".into());
        }
        if self.message.as_deref().is_some_and(str::is_empty) {
            return Err("report message must be non-empty when present".into());
        }
        for d in &self.diagnostics {
            validate_diagnostic(d)?;
        }
        if let Some(children) = &self.reports {
            for child in children {
                child.validate()?;
                if self.passed && !child.passed {
                    return Err("federated report cannot pass when a child report failed".into());
                }
            }
        }
        if let Some(digests) = &self.digests {
            validate_digests(digests)?;
        }
        if let Some(evidence) = &self.evidence {
            validate_evidence_list(evidence)?;
        }
        Ok(())
    }
}
