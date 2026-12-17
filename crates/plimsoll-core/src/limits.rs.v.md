# plimsoll/limits

Self-verified decision functions for Z3 solver timeout clamping and monotonic panic-policy checks.

## Permissions
- Only: `pure`

## Constants
- `MIN_TIMEOUT_SECS = 1`
- `MAX_TIMEOUT_SECS = 300`
- `MIN_SIM_SEEDS = 1`
- `MAX_SIM_SEEDS = 10000`
- `MAX_SIM_SEED_END = 9223372036854775807`
- `MIN_FUZZ_RUNS = 1`
- `MAX_FUZZ_RUNS = 10000`
- `MAX_FUZZ_LEN = 4096`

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

#### Fuzz (32 runs, `requested`: int(0..=1000))
- `result >= 1 and result <= 300`
- `clamp_timeout_secs(result) == result`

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

### `is_valid_simulate_bounds(seeds: u64, seed_start: u64) -> bool`

Returns `true` if and only if `seeds` is within `[MIN_SIM_SEEDS, MAX_SIM_SEEDS]` and `[seed_start, seed_start + seeds - 1]` fits within signed 64-bit bounds.

- When `seeds < MIN_SIM_SEEDS or seeds > MAX_SIM_SEEDS`, returns `result == false`
- When `seeds >= MIN_SIM_SEEDS and seeds <= MAX_SIM_SEEDS and seed_start > MAX_SIM_SEED_END - (seeds - 1)`, returns `result == false`
- When `seeds >= MIN_SIM_SEEDS and seeds <= MAX_SIM_SEEDS and seed_start <= MAX_SIM_SEED_END - (seeds - 1)`, returns `result == true`

| seeds | seed_start | returns |
| --- | --- | --- |
| 0 | 1 | false |
| 1 | 0 | true |
| 10000 | 1 | true |
| 10001 | 1 | false |
| 2 | 9223372036854775807 | false |
| 1 | 9223372036854775807 | true |

### `is_valid_fuzz_runs(runs: u64) -> bool`

Returns `true` if and only if `runs` is within `[MIN_FUZZ_RUNS, MAX_FUZZ_RUNS]`.

- When `runs < MIN_FUZZ_RUNS or runs > MAX_FUZZ_RUNS`, returns `result == false`
- When `MIN_FUZZ_RUNS <= runs <= MAX_FUZZ_RUNS`, returns `result == true`

| runs | returns |
| --- | --- |
| 0 | false |
| 1 | true |
| 10000 | true |
| 10001 | false |

### `is_valid_fuzz_len_range(lo: u64, hi: u64) -> bool`

Returns `true` if and only if `lo <= hi` and `hi <= MAX_FUZZ_LEN`.

- When `lo > hi or hi > MAX_FUZZ_LEN`, returns `result == false`
- When `lo <= hi and hi <= MAX_FUZZ_LEN`, returns `result == true`

| lo | hi | returns |
| --- | --- | --- |
| 0 | 32 | true |
| 16 | 16 | true |
| 32 | 16 | false |
| 0 | 4096 | true |
| 0 | 4097 | false |

### `is_valid_fuzz_int_range(lo: i64, hi: i64) -> bool`

Returns `true` if and only if `lo <= hi`.

- When `lo > hi`, returns `result == false`
- When `lo <= hi`, returns `result == true`

| lo | hi | returns |
| --- | --- | --- |
| -10 | 10 | true |
| 5 | 5 | true |
| 10 | -10 | false |

### `can_tighten_pointer_width(parent_mode: u8, child_mode: u8) -> bool`

Returns `true` if and only if `parent_mode` and `child_mode` are valid (`0=64`, `1=32`, `2=portable`) and the child does not weaken or conflict with the parent pointer-width policy.

- When `parent_mode > 2 or child_mode > 2`, returns `result == false`
- When `parent_mode <= 2 and child_mode <= 2 and (child_mode == parent_mode or child_mode == 2)`, returns `result == true`
- When `parent_mode <= 2 and child_mode <= 2 and child_mode != parent_mode and child_mode != 2`, returns `result == false`

| parent_mode | child_mode | returns |
| --- | --- | --- |
| 0 | 0 | true |
| 0 | 2 | true |
| 1 | 2 | true |
| 2 | 2 | true |
| 2 | 0 | false |
| 2 | 1 | false |
| 0 | 1 | false |
| 3 | 0 | false |

### `can_tighten_overflow_mode(parent_mode: u8, child_mode: u8) -> bool`

Returns `true` if and only if `parent_mode` and `child_mode` are valid (`0=unbounded`, `1=checked`, `2=bv`, `3=bv32`, `4=bv64`) and the child does not weaken or silently alter the parent overflow policy.

- When `parent_mode > 4 or child_mode > 4`, returns `result == false`
- When `parent_mode <= 4 and child_mode <= 4 and (child_mode == parent_mode or parent_mode == 0)`, returns `result == true`
- When `parent_mode <= 4 and child_mode <= 4 and child_mode != parent_mode and parent_mode != 0`, returns `result == false`

| parent_mode | child_mode | returns |
| --- | --- | --- |
| 0 | 0 | true |
| 0 | 1 | true |
| 0 | 2 | true |
| 1 | 1 | true |
| 1 | 0 | false |
| 1 | 2 | false |
| 2 | 2 | true |
| 2 | 0 | false |
| 5 | 1 | false |
