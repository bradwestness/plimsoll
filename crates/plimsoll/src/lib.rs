//! Zero-bloat `#![no_std]` test-harness crate for **Plimsoll** (`verifiedmark-rust/0.5`).
//!
//! Verified Rust cores need **zero** runtime dependencies on `plimsoll`—add `plimsoll`
//! under `[dev-dependencies]` to compile inline Markdown example tables into native
//! `#[test]` functions via [`spec_tests!`] and optionally run stateful `#### Scenario:`
//! tests against `sim::SimHost` (`feature = "sim"`).

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "sim")]
pub mod sim;

pub use plimsoll_macros::spec_tests;
