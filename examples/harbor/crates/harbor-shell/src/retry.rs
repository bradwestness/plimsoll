//! Bounded retry backoff and deterministic multi-seed scheduling paired with `retry.rs.v.md`.

/// Zero-dependency capability trait for deterministic retry scheduling.
pub trait RetryHost {
    /// Returns the current timestamp in Unix epoch milliseconds.
    fn now_millis(&self) -> i64;
    /// Draws the next deterministic pseudo-random `u64`.
    fn next_u64(&mut self) -> u64;
    /// Reads a KV database record.
    fn db_get(&self, key: &str) -> Option<&[u8]>;
    /// Persists a KV database record.
    fn db_put(&mut self, key: &str, value: &[u8]);
    /// Logs retry scheduling diagnostics.
    fn write_stdout(&mut self, text: &str);
}

/// Clamps a retry delay into `[100, 60_000]` milliseconds.
pub fn clamp_backoff_ms(requested_ms: u64) -> u64 {
    requested_ms.clamp(100, 60_000)
}

/// Schedules the next jittered retry for `job_id` and returns the chosen delay in ms (`0` if exhausted).
pub fn schedule_retry(host: &mut impl RetryHost, job_id: &str, max_attempts: u32) -> u64 {
    let key = format!("retry:{job_id}");
    let attempt: u32 = host
        .db_get(&key)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if attempt >= max_attempts {
        host.write_stdout(&format!("retry exhausted for {job_id}\n"));
        return 0;
    }
    let exp_shift = attempt.min(10);
    let base = 250u64.saturating_mul(1u64 << exp_shift);
    let jitter = host.next_u64() % 250;
    let delay = clamp_backoff_ms(base.saturating_add(jitter));
    let next_attempt = attempt.saturating_add(1);
    host.db_put(&key, next_attempt.to_string().as_bytes());
    let next_at = host
        .now_millis()
        .saturating_add(i64::try_from(delay).unwrap_or(60_000));
    host.write_stdout(&format!(
        "retry {job_id} attempt={next_attempt} delay={delay}ms at={next_at}\n"
    ));
    delay
}
