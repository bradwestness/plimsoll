//! Contract AST, `syn` → SMT-LIB2 lowering, Mermaid `stateDiagram-v2` FSM verifier,
//! and SHA-256 disk-cached Z3 solver runner.

pub mod archive;
pub mod calls;
pub(crate) mod contract_calls;
pub mod contract_lower;
pub(crate) mod download;
pub mod expr;
pub(crate) mod from_conv;
pub mod fsm;
mod fsm_match;
mod fsm_verify;
pub(crate) mod imports;
pub(crate) mod int_methods;
pub(crate) mod int_wrap;
pub(crate) mod invariants;
pub mod lexer;
pub(crate) mod loop_header;
pub(crate) mod loop_scan;
pub(crate) mod loops;
pub mod lower;
pub mod manifest;
pub(crate) mod model;
pub(crate) mod modular;
pub mod ops;
pub(crate) mod pat_match;
pub mod pattern;
pub mod payload;
pub mod permutation;
pub mod policy;
pub mod provision;
pub(crate) mod quantifiers;
pub mod registry;
pub(crate) mod rust_ops;
pub(crate) mod seq;
pub mod slices;
pub(crate) mod structs;
pub mod types;
pub mod value;
pub mod verify;
pub mod z3;

pub use fsm::{verify_state_machine, verify_state_machine_with_scope};
pub use manifest::{PINNED_Z3_VERSION, Z3Arch, Z3Platform, Z3ReleaseAsset};
pub use provision::{Z3ProvisionEnv, Z3ResolutionResult, Z3ResolutionSource, resolve_z3};
pub use verify::{ProofOutcome, verify_function};
pub use z3::{ProofCache, Z3Config, Z3Verdict, detect_z3};
