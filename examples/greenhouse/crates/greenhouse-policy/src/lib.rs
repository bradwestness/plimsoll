//! Pure Greenhouse watering cooldown policy.

#![no_std]

pub mod timing;

#[cfg(test)]
plimsoll::spec_tests!("src/timing.rs.v.md", crate::timing);
