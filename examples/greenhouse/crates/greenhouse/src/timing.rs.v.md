# greenhouse/timing

Cooldown arithmetic for the watering service.

## Permissions
- Only: `pure`

## Behavior

### `cooldown_elapsed(now_ms: i64, last_ms: i64, interval_ms: i64) -> bool`

Reports whether the minimum interval has elapsed between two nonnegative timestamps. Invalid timestamps, a clock going backwards, and nonpositive intervals all return false.

- When `last_ms < 0 or now_ms < last_ms or interval_ms <= 0`, returns `result == false`
- When `last_ms >= 0 and now_ms >= last_ms and interval_ms > 0`, returns `result == (now_ms - last_ms >= interval_ms)`

| now_ms | last_ms | interval_ms | returns |
| --- | --- | --- | --- |
| 90 | 50 | 41 | false |
| 90 | 50 | 40 | true |
| 0 | 10 | 1 | false |
| 9223372036854775807 | 0 | 9223372036854775807 | true |
| 9223372036854775807 | -1 | 1 | false |
| 10 | 10 | 0 | false |
