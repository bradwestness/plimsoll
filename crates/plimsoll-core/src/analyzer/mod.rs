//! `syn`-based static Rust capability, purity, and export parity analyzers.

pub mod capabilities;
pub mod collect;
pub mod exports;

pub use capabilities::check_capabilities;
pub use exports::{ParsedModule, check_exports, collect_module};
