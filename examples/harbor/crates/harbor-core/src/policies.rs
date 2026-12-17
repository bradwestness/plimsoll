//! Concrete Rust [`DiscountPolicy`] trait implementations paired with `policies.rs.v.md`.

/// Abstract discount policy contract corresponding to `discount_policy.rs.v.md`.
pub trait DiscountPolicy {
    /// Computes the discount in cents for an order subtotal.
    fn discount_for(&self, subtotal_cents: u64) -> u64;
}

/// Flat-amount promotional discount capped at the order subtotal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CappedFlatDiscount {
    /// Maximum flat discount in cents.
    pub cap_cents: u64,
}

impl DiscountPolicy for CappedFlatDiscount {
    fn discount_for(&self, subtotal_cents: u64) -> u64 {
        if self.cap_cents > subtotal_cents {
            subtotal_cents
        } else {
            self.cap_cents
        }
    }
}

/// Percentage discount constrained by `## Invariants` (`pct <= 50`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PercentDiscount {
    /// Discount percentage (`0..=50`).
    pub pct: u8,
}

impl DiscountPolicy for PercentDiscount {
    fn discount_for(&self, subtotal_cents: u64) -> u64 {
        (subtotal_cents * u64::from(self.pct)) / 100
    }
}
