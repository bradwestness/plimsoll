//! Checks and records completed watering through an injected host.

use greenhouse_policy::timing::cooldown_elapsed;

/// Clock and record store used by the watering service.
pub trait WateringHost {
    /// Returns the current Unix epoch time in milliseconds.
    fn now_millis(&self) -> i64;
    /// Reads an existing record.
    fn db_get(&self, key: &str) -> Option<&[u8]>;
    /// Replaces a record with the supplied bytes.
    fn db_put(&mut self, key: &str, value: &[u8]);
}

/// Checks a zone's watering status without changing the log.
pub fn check_zone(host: &mut impl WateringHost, zone: &str, interval_ms: i64) -> &'static str {
    status(
        host,
        zone,
        &format!("water:{zone}"),
        host.now_millis(),
        interval_ms,
    )
}

/// Records completed watering if the zone is due and returns its status.
pub fn record_watering(host: &mut impl WateringHost, zone: &str, interval_ms: i64) -> &'static str {
    let key = format!("water:{zone}");
    let now_ms = host.now_millis();
    let status = status(host, zone, &key, now_ms, interval_ms);
    if status == "due" {
        host.db_put(&key, now_ms.to_string().as_bytes());
        "recorded"
    } else {
        status
    }
}

fn status(
    host: &impl WateringHost,
    zone: &str,
    key: &str,
    now_ms: i64,
    interval_ms: i64,
) -> &'static str {
    if zone.is_empty() || now_ms < 0 || interval_ms <= 0 {
        return "invalid_request";
    }
    let Some(stored) = host.db_get(key) else {
        return "due";
    };
    let Some(last_ms) = std::str::from_utf8(stored)
        .ok()
        .and_then(|text| text.parse::<i64>().ok())
    else {
        return "invalid_record";
    };
    if last_ms < 0 {
        "invalid_record"
    } else if now_ms < last_ms {
        "clock_before_last_watering"
    } else if cooldown_elapsed(now_ms, last_ms, interval_ms) {
        "due"
    } else {
        "waiting"
    }
}
