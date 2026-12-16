//! Contract AST, `syn` → SMT-LIB2 lowering, Mermaid `stateDiagram-v2` FSM verifier,
//! and SHA-256 disk-cached Z3 solver runner.

pub mod calls;
pub mod contract_lower;
pub mod expr;
pub mod fsm;
pub mod lexer;
pub mod lower;
pub mod ops;
pub mod pattern;
pub mod types;
pub mod value;
pub mod verify;
pub mod z3;

pub use fsm::verify_state_machine;
pub use verify::{ProofOutcome, verify_function};
pub use z3::{ProofCache, Z3Config, Z3Verdict, detect_z3};
