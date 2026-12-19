//! Procedural macro crate for **Plimsoll** (`verifiedmark-rust/0.3`).
//!
//! Compiles inline GFM example tables in `*.rs.v.md` specifications into native Rust
//! `#[test]` functions via [`spec_tests!`].

mod lifetimes;
mod literals;
mod spec_tests;

use proc_macro::TokenStream;

/// Generates native Rust `#[test]` functions from inline GFM example tables in a `*.rs.v.md` spec.
///
/// ```ignore
/// #[cfg(test)]
/// plimsoll::spec_tests!("src/frame.rs.v.md", crate::frame);
/// ```
///
/// The path is resolved relative to `CARGO_MANIFEST_DIR` and tracked via `include_str!` so Cargo
/// automatically rebuilds whenever the Markdown specification changes.
#[proc_macro]
pub fn spec_tests(input: TokenStream) -> TokenStream {
    spec_tests::expand(input)
}
