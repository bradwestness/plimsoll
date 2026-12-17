//! VerifiedMark Core `v0.2` + Rust Profile (`verifiedmark-rust/0.2`) specification parser.

pub mod body;
pub mod directives;
pub mod model;
pub mod parser;
pub mod report;
pub mod syntax;

pub use model::{
    DocumentKind, OverflowMode, PanicMode, PermissionMode, PointerWidth, SpecBinding, SpecCase,
    SpecConstant, SpecContract, SpecContractKind, SpecDocument, SpecExampleTable,
    SpecExpectFailure, SpecFunction, SpecFuzz, SpecImplements, SpecImport, SpecInvariant,
    SpecLimits, SpecParameter, SpecPermissions, SpecScenario, SpecScenarioStep, SpecSequence,
    SpecSimulate, SpecStateMachine,
};
pub use parser::{ParseResult, parse_document};
pub use report::{
    CANONICAL_STAGES, CompletenessMetric, Diagnostic, Severity, ToolInfo, VerifyReport,
    VerifySummary, Witness, is_canonical_stage, is_valid_diagnostic_stage,
};
