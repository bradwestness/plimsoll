//! VerifiedMark Core `v0.5` + Rust Profile (`verifiedmark-rust/0.5`) specification parser.

pub mod body;
pub mod core03_syntax;
pub mod core05_syntax;
pub mod directives;
pub mod evidence;
pub mod model;
pub mod parser;
pub mod report;
pub mod syntax;

pub use evidence::{ArtifactBinding, EffectivePermissions, EffectivePolicy, VerificationEvidence};
pub use model::{
    DocumentKind, OverflowMode, PanicMode, PermissionMode, PointerWidth, SpecBinding, SpecCase,
    SpecConstant, SpecContract, SpecContractKind, SpecDocument, SpecExampleTable,
    SpecExpectFailure, SpecFunction, SpecFuzz, SpecImplements, SpecImport, SpecInvariant,
    SpecLimits, SpecParameter, SpecPermissions, SpecScenario, SpecScenarioStep, SpecSequence,
    SpecSequenceParticipant, SpecSimulate, SpecSimulateBinding, SpecSimulateItem, SpecStateMachine,
};
pub use parser::{ParseResult, parse_document};
pub use report::{
    CANONICAL_STAGES, CompletenessMetric, Diagnostic, SUPPORTED_REPORT_SCHEMA_VERSIONS, Severity,
    ToolInfo, VerifyReport, VerifySummary, Witness, is_canonical_stage, is_valid_diagnostic_stage,
};
