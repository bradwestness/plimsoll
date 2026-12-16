//! Pure `#![no_std]` verified core for the **Plimsoll `mini-redis`** example.
//!
//! Notice that this crate has **zero** runtime dependencies—not even on `plimsoll`.
//! Every module is paired directly with a sibling `*.rs.v.md` VerifiedMark specification
//! proved mechanically by `cargo plimsoll verify`.

#![no_std]

pub mod connection;
pub mod frame;
pub mod store;

#[cfg(test)]
mod frame_examples {
    plimsoll::spec_tests!("src/frame.rs.v.md", crate::frame);
}

#[cfg(test)]
mod connection_examples {
    use crate::connection::{ConnEvent, ConnState};

    plimsoll::spec_tests!("src/connection.rs.v.md", crate::connection);
}

#[cfg(test)]
mod store_examples {
    plimsoll::spec_tests!("src/store.rs.v.md", crate::store);
}
