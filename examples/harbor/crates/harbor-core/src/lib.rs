//! Pure `#![no_std]` verified domain core for **Harbor Checkout**.
//!
//! Zero runtime dependencies—every module is paired directly with a sibling `*.rs.v.md`
//! VerifiedMark specification and governed monotonically by `_crate.rs.v.md`.

#![no_std]

pub mod lifecycle;
pub mod money;
pub mod policies;
pub mod wire;

#[cfg(test)]
plimsoll::spec_tests!("src/money.rs.v.md", crate::money);

#[cfg(test)]
plimsoll::spec_tests!("src/lifecycle.rs.v.md", crate::lifecycle);

#[cfg(test)]
plimsoll::spec_tests!("src/wire.rs.v.md", crate::wire);

#[cfg(test)]
mod trait_tests {
    use crate::policies::{CappedFlatDiscount, DiscountPolicy, PercentDiscount};

    fn apply_policy(policy: &dyn DiscountPolicy, subtotal_cents: u64) -> u64 {
        policy.discount_for(subtotal_cents)
    }

    #[test]
    fn trait_implementations_satisfy_discount_policy_contract() {
        let flat = CappedFlatDiscount { cap_cents: 500 };
        let pct = PercentDiscount { pct: 20 };
        assert_eq!(apply_policy(&flat, 0), 0);
        assert_eq!(apply_policy(&flat, 300), 300);
        assert_eq!(apply_policy(&flat, 2_000), 500);
        assert_eq!(apply_policy(&pct, 0), 0);
        assert_eq!(apply_policy(&pct, 2_000), 400);
    }
}
