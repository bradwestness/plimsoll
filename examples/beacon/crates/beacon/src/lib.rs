//! Pure Beacon telemetry codec.

#![no_std]

pub mod packet;

#[cfg(test)]
plimsoll::spec_tests!("src/packet.rs.v.md", crate::packet);
