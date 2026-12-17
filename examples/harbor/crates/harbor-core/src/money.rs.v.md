# harbor/money

Overflow-safe pricing, payload-enum discounts, `?` error propagation, and invoice invariants.

## Permissions
- Only: `pure`

## Constants
- `MAX_ORDER_CENTS = 100000000`
- `MAX_DISCOUNT_PCT = 50`
- `MAX_TAX_BPS = 2500`

## Invariants
- `Invoice`: `discount_cents <= subtotal_cents and subtotal_cents <= MAX_ORDER_CENTS and total_cents == subtotal_cents - discount_cents + tax_cents`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `compute_discount(subtotal_cents: u64, discount: Discount) -> Result<u64, DiscountErr>`

Computes the discount in cents from a payload `Discount` enum while enforcing the `MAX_DISCOUNT_PCT` (50%) ceiling and never exceeding `subtotal_cents`.

- Given `subtotal_cents <= MAX_ORDER_CENTS`
- When `discount is None`, returns `result == Ok(0)`
- Returns `not (result is Ok) or unwrap(result) <= subtotal_cents`

| subtotal_cents | discount | returns |
| --- | --- | --- |
| 10000 | Discount::None | Ok(0) |
| 10000 | Discount::FlatCents(2500) | Ok(2500) |
| 1000 | Discount::FlatCents(2500) | Err(DiscountErr::ExceedsSubtotal) |
| 10000 | Discount::Percent(20) | Ok(2000) |
| 10000 | Discount::Percent(75) | Err(DiscountErr::PercentTooHigh) |

### `build_invoice(subtotal_cents: u64, discount: Discount, tax_bps: u64) -> Result<Invoice, InvoiceErr>`

Builds an invariant-preserving `Invoice` using `?` + `From<DiscountErr>` error propagation and checked arithmetic.

- When `subtotal_cents > MAX_ORDER_CENTS`, returns `result == Err(InvoiceErr::SubtotalTooLarge)`
- When `subtotal_cents <= MAX_ORDER_CENTS and tax_bps > MAX_TAX_BPS`, returns `result == Err(InvoiceErr::InvalidTaxRate)`
- Returns `not (result is Ok) or unwrap(result).total_cents >= unwrap(result).subtotal_cents - unwrap(result).discount_cents`

| subtotal_cents | discount | tax_bps | returns |
| --- | --- | --- | --- |
| 10000 | Discount::None | 800 | Ok(Invoice { subtotal_cents: 10000, discount_cents: 0, tax_cents: 800, total_cents: 10800 }) |
| 10000 | Discount::Percent(10) | 1000 | Ok(Invoice { subtotal_cents: 10000, discount_cents: 1000, tax_cents: 900, total_cents: 9900 }) |
| 10000 | Discount::Percent(80) | 500 | Err(InvoiceErr::BadDiscount(DiscountErr::PercentTooHigh)) |
| 100000001 | Discount::None | 500 | Err(InvoiceErr::SubtotalTooLarge) |

#### Fuzz (40 runs, `subtotal_cents`: int(0..=100000000), `tax_bps`: int(0..=3000))
- `build_invoice(subtotal_cents, Discount::None, tax_bps).is_ok() == (tax_bps <= 2500)`

### `Invoice::apply_credit(&mut self, credit_cents: u64) -> bool`

Applies an additional flat credit to an existing invoice via functional update when it does not exceed the remaining pre-tax balance, preserving the `Invoice` invariant.

- When `credit_cents <= old(self.subtotal_cents) - old(self.discount_cents)`, returns `result == true and self.discount_cents == old(self.discount_cents) + credit_cents and self.total_cents == old(self.total_cents) - credit_cents`
- When `credit_cents > old(self.subtotal_cents) - old(self.discount_cents)`, returns `result == false and self.discount_cents == old(self.discount_cents) and self.total_cents == old(self.total_cents)`

### `sum_four_items(items: &[u64; 4]) -> u64`

Sums four bounded line-item prices in cents via an exact unrolled fixed-array loop, guaranteeing the result fits within `MAX_ORDER_CENTS`.

- Given `forall(i, 0, 4, load(items, i) <= 1000000)`
- Returns `result == load(items, 0) + load(items, 1) + load(items, 2) + load(items, 3)`
- Returns `result <= MAX_ORDER_CENTS`
