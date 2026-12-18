//! Pure signed reading analysis.

#![no_std]

pub mod scan;

#[cfg(test)]
plimsoll::spec_tests!("src/scan.rs.v.md", crate::scan);
