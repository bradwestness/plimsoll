//! Overflow-safe pricing, payload-enum discounts, and invoice invariants paired with `money.rs.v.md`.

/// Maximum allowed order subtotal in cents ($1,000,000.00).
const MAX_ORDER_CENTS: u64 = 100_000_000;
/// Maximum allowed percentage discount (50%).
const MAX_DISCOUNT_PCT: u8 = 50;
/// Maximum allowed tax rate in basis points (25.00%).
const MAX_TAX_BPS: u64 = 2_500;

/// Supported promotional discount kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discount {
    /// No discount applied.
    None,
    /// Fixed discount amount in cents.
    FlatCents(u64),
    /// Percentage discount (`0..=50`).
    Percent(u8),
}

/// Errors produced when validating or applying a [`Discount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscountErr {
    /// Flat discount exceeds the order subtotal.
    ExceedsSubtotal,
    /// Percentage discount exceeds `MAX_DISCOUNT_PCT`.
    PercentTooHigh,
}

/// Errors produced when building an [`Invoice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvoiceErr {
    /// Subtotal exceeds `MAX_ORDER_CENTS`.
    SubtotalTooLarge,
    /// Tax rate exceeds `MAX_TAX_BPS`.
    InvalidTaxRate,
    /// Discount validation failed.
    BadDiscount(DiscountErr),
}

impl From<DiscountErr> for InvoiceErr {
    fn from(err: DiscountErr) -> Self {
        Self::BadDiscount(err)
    }
}

/// Verified immutable/mutable checkout invoice satisfying the `## Invariants` balance equation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invoice {
    /// Pre-discount subtotal in cents.
    pub subtotal_cents: u64,
    /// Applied discount in cents (`<= subtotal_cents`).
    pub discount_cents: u64,
    /// Computed tax in cents on the discounted subtotal.
    pub tax_cents: u64,
    /// Final amount due (`subtotal_cents - discount_cents + tax_cents`).
    pub total_cents: u64,
}

/// Computes a bounded discount amount in cents for `subtotal_cents`.
pub fn compute_discount(subtotal_cents: u64, discount: Discount) -> Result<u64, DiscountErr> {
    match discount {
        Discount::None => Ok(0),
        Discount::FlatCents(flat) => {
            if flat > subtotal_cents {
                Err(DiscountErr::ExceedsSubtotal)
            } else {
                Ok(flat)
            }
        }
        Discount::Percent(pct) => {
            if pct > MAX_DISCOUNT_PCT {
                Err(DiscountErr::PercentTooHigh)
            } else {
                Ok((subtotal_cents * u64::from(pct)) / 100)
            }
        }
    }
}

/// Constructs an invariant-preserving [`Invoice`] with checked `?` discount propagation.
pub fn build_invoice(
    subtotal_cents: u64,
    discount: Discount,
    tax_bps: u64,
) -> Result<Invoice, InvoiceErr> {
    if subtotal_cents > MAX_ORDER_CENTS {
        return Err(InvoiceErr::SubtotalTooLarge);
    }
    if tax_bps > MAX_TAX_BPS {
        return Err(InvoiceErr::InvalidTaxRate);
    }
    let discount_res: Result<u64, DiscountErr> = match discount {
        Discount::None => Ok(0),
        Discount::FlatCents(flat) => {
            if flat > subtotal_cents {
                Err(DiscountErr::ExceedsSubtotal)
            } else {
                Ok(flat)
            }
        }
        Discount::Percent(pct) => {
            if pct > MAX_DISCOUNT_PCT {
                Err(DiscountErr::PercentTooHigh)
            } else {
                Ok((subtotal_cents * u64::from(pct)) / 100)
            }
        }
    };
    let discount_cents = discount_res?;
    let net_cents = subtotal_cents - discount_cents;
    let tax_cents = (net_cents * tax_bps) / 10_000;
    let total_cents = net_cents + tax_cents;
    Ok(Invoice {
        subtotal_cents,
        discount_cents,
        tax_cents,
        total_cents,
    })
}

impl Invoice {
    /// Applies an additional credit in cents when within remaining pre-tax balance.
    pub fn apply_credit(&mut self, credit_cents: u64) -> bool {
        let remaining = self.subtotal_cents - self.discount_cents;
        if credit_cents > remaining {
            return false;
        }
        *self = Self {
            discount_cents: self.discount_cents + credit_cents,
            total_cents: self.total_cents - credit_cents,
            ..*self
        };
        true
    }
}
