//! Capability-confined stateful service workflows for **Harbor Checkout**.
//!
//! Zero runtime dependency on `plimsoll`: production callers inject concrete implementations of
//! [`checkout::CheckoutHost`] and [`retry::RetryHost`], while `cargo plimsoll verify`
//! auto-bridges both capability traits onto deterministic `plimsoll::sim::SimHost` for Stage 8
//! `#### Scenario:` and Stage 9 `#### Simulate` verification.

pub mod checkout;
pub mod retry;

#[cfg(test)]
plimsoll::spec_tests!("src/retry.rs.v.md", crate::retry);
