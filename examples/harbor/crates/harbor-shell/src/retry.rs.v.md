# harbor/retry

Bounded backoff calculation (Z3 + Fuzz) and deterministic multi-seed retry scheduling (`Simulate`).

## Permissions
- Only: `alloc, db, clock, rng, io`

## Constants
- `MIN_BACKOFF_MS = 100`
- `MAX_BACKOFF_MS = 60000`

## Behavior

### `clamp_backoff_ms(requested_ms: u64) -> u64`

Clamps a retry delay into `[MIN_BACKOFF_MS, MAX_BACKOFF_MS]`.

- Returns `MIN_BACKOFF_MS <= result <= MAX_BACKOFF_MS`
- When `requested_ms < MIN_BACKOFF_MS`, returns `result == MIN_BACKOFF_MS`
- When `requested_ms > MAX_BACKOFF_MS`, returns `result == MAX_BACKOFF_MS`
- When `MIN_BACKOFF_MS <= requested_ms <= MAX_BACKOFF_MS`, returns `result == requested_ms`

| requested_ms | returns |
| --- | --- |
| 0 | 100 |
| 500 | 500 |
| 120000 | 60000 |

#### Fuzz (40 runs, `requested_ms`: int(0..=200000))
- `result >= 100 and result <= 60000`
- `clamp_backoff_ms(result) == result`

### `schedule_retry(host: &mut impl RetryHost, job_id: &str, max_attempts: u32) -> u64`

Schedules the next deterministic jittered retry timestamp for `job_id` in `db`, returning the scheduled delay in milliseconds (`100..=60000`), or `0` once `max_attempts` is exhausted.

#### Simulate (40 seeds, seed_start: 1000)
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["retry:job_1"] = "1"`
- `schedule_retry("job_1", 5) >= 100`
- `schedule_retry("job_1", 5) <= 60000`
