//! Pure `#![no_std]` verified domain core for **Harbor Checkout**.
//!
//! Zero runtime dependencies—every module is paired directly with a sibling `*.rs.v.md`
//! VerifiedMark specification and governed monotonically by `_crate.rs.v.md`.

#![no_std]

pub mod lifecycle;
pub mod money;
pub mod wire;

#[cfg(test)]
plimsoll::spec_tests!("src/money.rs.v.md", crate::money);

#[cfg(test)]
plimsoll::spec_tests!("src/lifecycle.rs.v.md", crate::lifecycle);

#[cfg(test)]
plimsoll::spec_tests!("src/wire.rs.v.md", crate::wire);
