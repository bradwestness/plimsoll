//! Capability-confined watering service.

mod timing;
pub mod watering;

#[cfg(test)]
plimsoll::spec_tests!("src/timing.rs.v.md", crate::timing);
