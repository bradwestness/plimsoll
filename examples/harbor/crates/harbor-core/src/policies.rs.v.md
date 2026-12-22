# harbor/policies

Concrete Rust `DiscountPolicy` trait implementations (`CappedFlatDiscount` and `PercentDiscount`) satisfying the `discount_policy` interface contract.

## Permissions
- Only: `pure`

## Constants
- `MAX_ORDER_CENTS = 100000000`
- `MAX_POLICY_PCT = 50`

## Invariants
- `PercentDiscount`: `pct <= MAX_POLICY_PCT`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `CappedFlatDiscount::discount_for(&self, subtotal_cents: u64) -> u64`

Applies a flat discount capped at `subtotal_cents`.

- Given `subtotal_cents <= MAX_ORDER_CENTS`
- When `self.cap_cents <= subtotal_cents`, returns `result == self.cap_cents`
- When `self.cap_cents > subtotal_cents`, returns `result == subtotal_cents`

### `PercentDiscount::discount_for(&self, subtotal_cents: u64) -> u64`

Applies a percentage discount bounded by the `PercentDiscount` invariant (`pct <= 50`).

- Given `subtotal_cents <= MAX_ORDER_CENTS`
- When `self.pct == 0`, returns `result == 0`
- When `self.pct == 10 and subtotal_cents == 1000`, returns `result == 100`
- Returns `result <= subtotal_cents`
