# plimsoll/limits

Self-verified decision functions for Z3 solver timeout clamping and monotonic panic-policy checks.

## Permissions
- Only: `pure`

## Constants
- `MIN_TIMEOUT_SECS = 1`
- `MAX_TIMEOUT_SECS = 300`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `clamp_timeout_secs(requested: u32) -> u32`

Clamps a user-requested Z3 timeout in seconds into `[MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS]`.

- Returns `MIN_TIMEOUT_SECS <= result <= MAX_TIMEOUT_SECS`
- When `requested < MIN_TIMEOUT_SECS`, returns `result == MIN_TIMEOUT_SECS`
- When `requested > MAX_TIMEOUT_SECS`, returns `result == MAX_TIMEOUT_SECS`
- When `MIN_TIMEOUT_SECS <= requested <= MAX_TIMEOUT_SECS`, returns `result == requested`

| requested | returns |
| --- | --- |
| 0 | 1 |
| 15 | 15 |
| 999 | 300 |

### `can_tighten_panic_mode(parent_forbid: bool, child_forbid: bool) -> bool`

Returns `true` if and only if the child panic policy does not weaken the parent's `Panic: forbid` ceiling.

- When `parent_forbid and not child_forbid`, returns `result == false`
- When `not parent_forbid or child_forbid`, returns `result == true`

| parent_forbid | child_forbid | returns |
| --- | --- | --- |
| true | true | true |
| true | false | false |
| false | true | true |
| false | false | true |
