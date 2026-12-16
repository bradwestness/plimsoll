# mini_redis/store

Bounded key-value occupancy quota and overflow-safe TTL deadline calculations.

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Invariants
- `StoreQuota`: `entries <= max_entries and max_entries > 0`

## Behavior

### `compute_expiry_ms(now_ms: u64, ttl_ms: u64) -> Option<u64>`

Computes the expiration timestamp `now_ms + ttl_ms`, returning `None` if `ttl_ms == 0` or addition would overflow `u64::MAX`.

- When `ttl_ms == 0`, returns `result == None`
- When `ttl_ms > 0 and now_ms + ttl_ms <= 18446744073709551615`, returns `result == Some(now_ms + ttl_ms)`
- When `now_ms + ttl_ms > 18446744073709551615`, returns `result == None`

| now_ms | ttl_ms | returns |
| --- | --- | --- |
| 1000 | 0 | None |
| 1000 | 5000 | Some(6000) |
| 18446744073709551615 | 1 | None |

### `StoreQuota::try_insert(&mut self) -> Result<usize, StoreError>`

Admits a new key if occupancy is strictly below `max_entries`, preserving the `StoreQuota` invariant.

- When `old(self.entries) < self.max_entries`, returns `result == Ok(old(self.entries) + 1) and self.entries == old(self.entries) + 1`
- When `old(self.entries) == self.max_entries`, returns `result == Err(StoreError::CapacityExceeded) and self.entries == old(self.entries)`

### `StoreQuota::release(&mut self) -> usize`

Decrements occupancy by one when non-empty, preserving the `StoreQuota` invariant without underflow.

- When `old(self.entries) > 0`, returns `result == old(self.entries) - 1 and self.entries == old(self.entries) - 1`
- When `old(self.entries) == 0`, returns `result == 0 and self.entries == 0`
