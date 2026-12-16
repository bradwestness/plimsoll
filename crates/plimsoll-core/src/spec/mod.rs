//! VerifiedMark Core `v0.1` + Rust Profile (`verifiedmark-rust/0.1`) specification parser.

pub mod body;
pub mod directives;
pub mod model;
pub mod parser;
pub mod syntax;

pub use model::{
    Diagnostic, DocumentKind, OverflowMode, PanicMode, PermissionMode, PointerWidth, SpecBinding,
    SpecCase, SpecConstant, SpecContract, SpecContractKind, SpecDocument, SpecExampleTable,
    SpecExpectFailure, SpecFunction, SpecFuzz, SpecInvariant, SpecLimits, SpecParameter,
    SpecPermissions, SpecScenario, SpecScenarioStep, SpecSequence, SpecSimulate, SpecStateMachine,
    VerifyReport, VerifySummary,
};
pub use parser::{ParseResult, parse_document};
