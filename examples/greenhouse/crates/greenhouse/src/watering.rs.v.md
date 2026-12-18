# greenhouse/watering

Checks when a zone is due and records completed watering. The host supplies a clock and a key-value store. Zone names are non-empty and case-sensitive. The `water:<zone>` record contains the last watering time in Unix epoch milliseconds as decimal text. Invalid inputs and corrupt records leave the store untouched.

## Behavior

### `check_zone(host: &mut impl WateringHost, zone: &str, interval_ms: i64) -> &str`

Checks without modifying the log. Valid requests return `due` for a new zone or an elapsed cooldown, `waiting` before the cooldown expires, `clock_before_last_watering` after a backwards clock jump, or `invalid_record` for malformed or negative stored times. Empty zones, negative current times and nonpositive intervals return `invalid_request`.

#### Scenario: checking an unwatered zone leaves it unwatered
- Given `clock = "2026-01-01T00:00:00Z"`
- When `check_zone("seedlings", 60000)`
- Then `returns == "due"`
- Then `db["water:seedlings"] is absent`
- When `check_zone("seedlings", 0)`
- Then `returns == "invalid_request"`
- When `check_zone("", 60000)`
- Then `returns == "invalid_request"`

### `record_watering(host: &mut impl WateringHost, zone: &str, interval_ms: i64) -> &str`

If the zone is due, stores the current timestamp and returns `recorded`. Otherwise returns the same status as `check_zone` and preserves the record.

#### Scenario: cooldown prevents duplicate watering and permits it at the exact boundary
- Given `clock = "2026-01-01T00:00:00Z"`
- When `record_watering("seedlings", 60000)`
- Then `returns == "recorded"`
- Then `db["water:seedlings"] == "1767225600000"`
- When `advance_clock(59s)`
- When `record_watering("seedlings", 60000)`
- Then `returns == "waiting"`
- Then `db["water:seedlings"] == "1767225600000"`
- When `record_watering("herbs", 60000)`
- Then `returns == "recorded"`
- Then `db["water:herbs"] == "1767225659000"`
- When `advance_clock(1s)`
- When `record_watering("seedlings", 60000)`
- Then `returns == "recorded"`
- Then `db["water:seedlings"] == "1767225660000"`
- When `check_zone("herbs", 60000)`
- Then `returns == "waiting"`

#### Scenario: invalid stored timestamps and backwards clocks preserve the log
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["water:herbs"] = "unknown"`
- Given `db["water:greens"] = "-1"`
- Given `db["water:seedlings"] = "1767225660000"`
- When `record_watering("herbs", 60000)`
- Then `returns == "invalid_record"`
- Then `db["water:herbs"] == "unknown"`
- When `record_watering("greens", 60000)`
- Then `returns == "invalid_record"`
- Then `db["water:greens"] == "-1"`
- When `record_watering("seedlings", 60000)`
- Then `returns == "clock_before_last_watering"`
- Then `db["water:seedlings"] == "1767225660000"`
- When `record_watering("seedlings", -1)`
- Then `returns == "invalid_request"`
- Then `db["water:seedlings"] == "1767225660000"`
