//! Core verification engine for **Plimsoll** (`verifiedmark-core/0.5` + `verifiedmark-rust/0.5`).
//!
//! Provides:
//! - [`spec`] — `*.rs.v.md` specification parser and canonical `verifiedmark-report/0.5` types.
//! - [`analyzer`] — `syn`-based Rust capability confinement, purity, and export parity checks.
//! - [`smt`] — Contract parser, `syn` → SMT-LIB2 lowerer, Mermaid `stateDiagram-v2` FSM prover,
//!   and SHA-256 disk-cached Z3 solver bridge.
//! - [`runner`] — Stage 8/9 execution driver for stateful `#### Scenario:` (`SimHost`), bounded `#### Fuzz`, and `#### Simulate`.
//! - [`completeness`] — Stage 10 (`vacuity`) non-vacuity checks plus optional Stage 11 (`coverage`) and Stage 12 (`mutation`) completeness engines.
//! - [`manifest`] — Monotonic `_crate.rs.v.md` / `_mod.rs.v.md` inheritance and crate/dependency audit.
//! - [`pipeline`] — Multi-stage verification orchestrator.
//! - [`mcp`] — Optional `ORACLE.md` stdio JSON-RPC 2.0 MCP server.
//! - [`limits`] — Self-verified timeout & monotonicity rules (`limits.rs.v.md` ↔ `limits.rs`).

pub mod analyzer;
pub mod completeness;
pub mod limits;
pub mod manifest;
pub mod mcp;
pub mod pipeline;
pub mod runner;
pub mod smt;
pub mod spec;

#[cfg(test)]
plimsoll::spec_tests!("src/limits.rs.v.md", crate::limits);

#[cfg(test)]
plimsoll::spec_tests!("src/smt/policy.rs.v.md", crate::smt::policy);

/// Canonical VerifiedMark Core specification identifier.
pub const CORE_ID: &str = "verifiedmark-core/0.5";

/// Canonical VerifiedMark Rust profile identifier.
pub const PROFILE_ID: &str = "verifiedmark-rust/0.5";

/// Canonical VerifiedMark report JSON schema version.
pub const REPORT_SCHEMA_VERSION: &str = "verifiedmark-report/0.5";

/// Canonical VerifiedMark AST JSON schema version.
pub const AST_SCHEMA_VERSION: &str = "verifiedmark-ast/0.5";

/// Top-level error type for Plimsoll verification engine operations.
#[derive(Debug, thiserror::Error)]
pub enum PlimsollError {
    /// I/O error reading specs, implementations, or cache files.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Z3 executable was not found or failed to run.
    #[error("Z3 solver error: {0}")]
    Z3(String),

    /// Rust source failed to parse with `syn`.
    #[error("Rust syntax error in '{path}': {message}")]
    RustSyntax {
        /// Source file path.
        path: String,
        /// `syn` diagnostic message.
        message: String,
    },

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
