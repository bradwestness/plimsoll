//! Pure arithmetic for watering cooldowns, shared by the service and its executable specs.

/// Reports whether a positive cooldown has elapsed since a valid last watering time.
pub fn cooldown_elapsed(now_ms: i64, last_ms: i64, interval_ms: i64) -> bool {
    last_ms >= 0 && now_ms >= last_ms && interval_ms > 0 && now_ms - last_ms >= interval_ms
}
