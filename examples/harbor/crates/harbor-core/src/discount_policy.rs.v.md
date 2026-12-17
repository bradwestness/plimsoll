# harbor/discount_policy

Spec-only abstract discount policy contract (`## Interface`, no implementation file) verified against concrete Rust `DiscountPolicy` trait implementations via `## Bindings`.

## Permissions
- Only: `pure`

## Constants
- `MAX_ORDER_CENTS = 100000000`

## Limits
- Overflow: checked
- Panic: forbid

## Interface

### `DiscountPolicy::discount_for(&self, subtotal_cents: u64) -> u64`

Computes a bounded discount in cents that is always zero for a zero subtotal and never exceeds `subtotal_cents`.

- Given `subtotal_cents <= MAX_ORDER_CENTS`
- When `subtotal_cents == 0`, returns `result == 0`
- Returns `result <= subtotal_cents`
