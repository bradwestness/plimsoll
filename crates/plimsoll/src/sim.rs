//! Deterministic in-memory virtual host (`SimHost`) for VerifiedMark `#### Scenario:`
//! and `#### Simulate:` tests (enabled via `feature = "sim"`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Deterministic HTTP response returned by [`SimHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g., `200`, `404`).
    pub status: u16,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Recorded outbound HTTP call captured by [`SimHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedHttpCall {
    /// HTTP verb (uppercase, e.g., `"POST"`).
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Exact request body bytes.
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpStub {
    Response(HttpResponse),
    Timeout,
}

/// Deterministic virtual host backing virtual clock, seeded RNG, stdout, `fs`, `db`, and `http`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimHost {
    now_ms: i64,
    rng_state: u64,
    stdin: Vec<u8>,
    stdout: String,
    stderr: String,
    fs: BTreeMap<String, Vec<u8>>,
    db: BTreeMap<String, Vec<u8>>,
    http_routes: BTreeMap<(String, String), HttpStub>,
    http_calls: Vec<RecordedHttpCall>,
    unmocked_http_calls: usize,
}

impl SimHost {
    /// Creates a fresh virtual host seeded with `seed` (using a non-zero fallback if `0`).
    pub fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self {
            now_ms: 1_700_000_000_000,
            rng_state: state,
            stdin: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            fs: BTreeMap::new(),
            db: BTreeMap::new(),
            http_routes: BTreeMap::new(),
            http_calls: Vec::new(),
            unmocked_http_calls: 0,
        }
    }

    /// Re-seeds the deterministic RNG without clearing virtual host state.
    pub fn set_seed(&mut self, seed: u64) {
        self.rng_state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
    }

    /// Returns the current virtual timestamp in milliseconds since Unix epoch.
    pub fn now_millis(&self) -> i64 {
        self.now_ms
    }

    /// Sets the virtual clock timestamp in milliseconds since Unix epoch.
    pub fn set_now_millis(&mut self, millis: i64) {
        self.now_ms = millis;
    }

    /// Parses an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) and sets the virtual clock.
    pub fn set_clock_rfc3339(&mut self, timestamp: &str) -> Result<i64, String> {
        let millis = parse_rfc3339_utc_millis(timestamp)?;
        self.now_ms = millis;
        Ok(millis)
    }

    /// Advances the virtual clock by a non-negative number of milliseconds.
    pub fn advance_millis(&mut self, delta_ms: i64) -> Result<i64, String> {
        if delta_ms < 0 {
            return Err(format!(
                "advance_clock duration must be non-negative, got {delta_ms}ms"
            ));
        }
        self.now_ms = self
            .now_ms
            .checked_add(delta_ms)
            .ok_or_else(|| "virtual clock overflow".to_string())?;
        Ok(self.now_ms)
    }

    /// Parses a VerifiedMark Core duration literal (`<int>(ms|s|m|h)`) and advances the virtual clock.
    pub fn advance_duration(&mut self, duration: &str) -> Result<i64, String> {
        let trimmed = duration.trim();
        let (digits, scale): (&str, i64) = if let Some(v) = trimmed.strip_suffix("ms") {
            (v, 1)
        } else if let Some(v) = trimmed.strip_suffix('s') {
            (v, 1_000)
        } else if let Some(v) = trimmed.strip_suffix('m') {
            (v, 60_000)
        } else if let Some(v) = trimmed.strip_suffix('h') {
            (v, 3_600_000)
        } else {
            return Err(format!(
                "invalid duration literal '{duration}'; expected <int>(ms|s|m|h)"
            ));
        };
        let amount: i64 = digits
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration amount in '{duration}'"))?;
        if amount < 0 {
            return Err(format!("duration '{duration}' must be non-negative"));
        }
        let delta_ms = amount
            .checked_mul(scale)
            .ok_or_else(|| format!("duration '{duration}' overflows i64 milliseconds"))?;
        self.advance_millis(delta_ms)
    }

    /// Returns the next deterministic xorshift64* random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Sets the scripted virtual stdin bytes.
    pub fn set_stdin(&mut self, bytes: impl AsRef<[u8]>) {
        self.stdin = bytes.as_ref().to_vec();
    }

    /// Returns the scripted virtual stdin bytes.
    pub fn stdin(&self) -> &[u8] {
        &self.stdin
    }

    /// Appends UTF-8 text to captured stdout.
    pub fn write_stdout(&mut self, text: &str) {
        self.stdout.push_str(text);
    }

    /// Returns captured stdout.
    pub fn stdout(&self) -> &str {
        &self.stdout
    }

    /// Returns `true` if captured stdout contains `needle`.
    pub fn stdout_contains(&self, needle: &str) -> bool {
        self.stdout.contains(needle)
    }

    /// Appends UTF-8 text to captured stderr.
    pub fn write_stderr(&mut self, text: &str) {
        self.stderr.push_str(text);
    }

    /// Returns captured stderr.
    pub fn stderr(&self) -> &str {
        &self.stderr
    }

    /// Returns `true` if captured stderr contains `needle`.
    pub fn stderr_contains(&self, needle: &str) -> bool {
        self.stderr.contains(needle)
    }

    /// Returns `true` if the virtual filesystem contains `path`.
    pub fn fs_exists(&self, path: &str) -> bool {
        self.fs.contains_key(path)
    }

    /// Returns `true` if the virtual KV database contains `key`.
    pub fn db_exists(&self, key: &str) -> bool {
        self.db.contains_key(key)
    }

    /// Reads a virtual filesystem entry.
    pub fn fs_read(&self, path: &str) -> Option<&[u8]> {
        self.fs.get(path).map(Vec::as_slice)
    }

    /// Writes a virtual filesystem entry.
    pub fn fs_write(&mut self, path: &str, bytes: impl AsRef<[u8]>) {
        self.fs.insert(path.to_string(), bytes.as_ref().to_vec());
    }

    /// Removes a virtual filesystem entry.
    pub fn fs_remove(&mut self, path: &str) {
        self.fs.remove(path);
    }

    /// Reads a virtual KV database key.
    pub fn db_get(&self, key: &str) -> Option<&[u8]> {
        self.db.get(key).map(Vec::as_slice)
    }

    /// Writes a virtual KV database key.
    pub fn db_put(&mut self, key: &str, value: impl AsRef<[u8]>) {
        self.db.insert(key.to_string(), value.as_ref().to_vec());
    }

    /// Deletes a virtual KV database key.
    pub fn db_delete(&mut self, key: &str) {
        self.db.remove(key);
    }

    /// Registers a scripted HTTP response for `(method, url)`.
    pub fn stub_http(&mut self, method: &str, url: &str, status: u16, body: impl AsRef<[u8]>) {
        self.http_routes.insert(
            (method.to_ascii_uppercase(), url.to_string()),
            HttpStub::Response(HttpResponse {
                status,
                body: body.as_ref().to_vec(),
            }),
        );
    }

    /// Registers a deterministic virtual HTTP timeout for `(method, url)`.
    pub fn stub_http_timeout(&mut self, method: &str, url: &str) {
        self.http_routes.insert(
            (method.to_ascii_uppercase(), url.to_string()),
            HttpStub::Timeout,
        );
    }

    /// Dispatches a deterministic virtual HTTP request and records the call.
    pub fn http_request(
        &mut self,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        let verb = method.to_ascii_uppercase();
        self.http_calls.push(RecordedHttpCall {
            method: verb.clone(),
            url: url.to_string(),
            body: body.to_vec(),
        });
        match self.http_routes.get(&(verb.clone(), url.to_string())) {
            Some(HttpStub::Response(resp)) => Ok(resp.clone()),
            Some(HttpStub::Timeout) => Err(format!("virtual HTTP timeout: {verb} {url}")),
            None => {
                self.unmocked_http_calls = self.unmocked_http_calls.saturating_add(1);
                Err(format!("unmocked virtual HTTP route: {verb} {url}"))
            }
        }
    }

    /// Returns all outbound HTTP requests recorded by this host.
    pub fn http_calls(&self) -> &[RecordedHttpCall] {
        &self.http_calls
    }

    /// Returns the number of outbound HTTP requests that hit an unmocked route.
    pub fn unmocked_http_count(&self) -> usize {
        self.unmocked_http_calls
    }
}

/// Parses a strict RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z` or `+00:00`) into epoch ms.
pub fn parse_rfc3339_utc_millis(ts: &str) -> Result<i64, String> {
    let trimmed = ts.trim();
    let core = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .ok_or_else(|| format!("RFC3339 UTC timestamp must end with 'Z' or '+00:00': '{ts}'"))?;
    let (date_part, time_part) = core
        .split_once('T')
        .or_else(|| core.split_once('t'))
        .ok_or_else(|| format!("invalid RFC3339 timestamp '{ts}'"))?;
    let (year, month, day) = parse_iso_date(date_part, ts)?;
    let (hour, minute, second, millis) = parse_iso_time(time_part, ts)?;

    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(|| format!("RFC3339 timestamp out of range: '{ts}'"))?;
    secs.checked_mul(1_000)
        .and_then(|ms| ms.checked_add(millis))
        .ok_or_else(|| format!("RFC3339 timestamp overflows i64 milliseconds: '{ts}'"))
}

fn parse_iso_date(date_part: &str, full: &str) -> Result<(i64, i64, i64), String> {
    let bytes = date_part.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("invalid RFC3339 date in '{full}'"));
    }
    let year: i64 = date_part[0..4]
        .parse()
        .map_err(|_| format!("invalid year in '{full}'"))?;
    let month: i64 = date_part[5..7]
        .parse()
        .map_err(|_| format!("invalid month in '{full}'"))?;
    let day: i64 = date_part[8..10]
        .parse()
        .map_err(|_| format!("invalid day in '{full}'"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("month out of range in '{full}'"));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if !(1..=max_day).contains(&day) {
        return Err(format!("day out of range in '{full}'"));
    }
    Ok((year, month, day))
}

fn parse_iso_time(time_part: &str, full: &str) -> Result<(i64, i64, i64, i64), String> {
    let (hms, frac) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    let bytes = hms.as_bytes();
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return Err(format!("invalid RFC3339 time in '{full}'"));
    }
    let hour: i64 = hms[0..2]
        .parse()
        .map_err(|_| format!("invalid hour in '{full}'"))?;
    let minute: i64 = hms[3..5]
        .parse()
        .map_err(|_| format!("invalid minute in '{full}'"))?;
    let second: i64 = hms[6..8]
        .parse()
        .map_err(|_| format!("invalid second in '{full}'"))?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Err(format!("time component out of range in '{full}'"));
    }
    let millis = if let Some(f) = frac {
        if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid fractional seconds in '{full}'"));
        }
        let mut padded = [b'0'; 3];
        for (i, b) in f.bytes().take(3).enumerate() {
            padded[i] = b;
        }
        i64::from(padded[0] - b'0') * 100
            + i64::from(padded[1] - b'0') * 10
            + i64::from(padded[2] - b'0')
    } else {
        0
    };
    Ok((hour, minute, second, millis))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_host_is_deterministic_across_seeds() {
        let mut a = SimHost::new(42);
        let mut b = SimHost::new(42);
        assert_eq!(a.next_u64(), b.next_u64());
        assert_eq!(a.next_u64(), b.next_u64());
        assert_eq!(a.now_millis(), b.now_millis());
    }

    #[test]
    fn sim_host_records_db_fs_and_http_calls() {
        let mut host = SimHost::new(1);
        host.db_put("order:1", b"unpaid");
        host.fs_write("cfg.txt", b"USD");
        host.stub_http("POST", "https://pay.test/charge", 200, b"ok");
        host.write_stdout("charged\n");

        assert_eq!(host.db_get("order:1"), Some(b"unpaid".as_slice()));
        assert_eq!(host.fs_read("cfg.txt"), Some(b"USD".as_slice()));
        let resp = host
            .http_request("post", "https://pay.test/charge", b"100")
            .expect("stubbed route");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        assert_eq!(host.http_calls().len(), 1);
        assert_eq!(host.stdout(), "charged\n");
        assert!(host.stdout_contains("charged"));
        assert!(host.fs_exists("cfg.txt"));
        assert!(host.db_exists("order:1"));
    }

    #[test]
    fn sim_host_advances_clock_and_stubs_http_timeouts() {
        let mut host = SimHost::new(7);
        host.set_now_millis(1_000);
        assert_eq!(host.advance_duration("500ms").expect("ms"), 1_500);
        assert_eq!(host.advance_duration("30s").expect("s"), 31_500);
        assert_eq!(host.advance_duration("2m").expect("m"), 151_500);
        assert_eq!(host.advance_duration("1h").expect("h"), 3_751_500);
        assert!(host.advance_duration("-5s").is_err());
        assert!(host.advance_duration("10d").is_err());

        host.stub_http_timeout("GET", "https://auth.test/check");
        let err = host
            .http_request("get", "https://auth.test/check", b"")
            .expect_err("timeout");
        assert!(err.contains("timeout"));
        assert_eq!(host.http_calls().len(), 1);
    }

    #[test]
    fn sim_host_parses_rfc3339_utc_clock_and_reseeds() {
        let mut host = SimHost::new(1);
        assert_eq!(
            host.set_clock_rfc3339("1970-01-01T00:00:00Z")
                .expect("epoch"),
            0
        );
        assert_eq!(
            host.set_clock_rfc3339("2026-01-01T00:00:00.25Z")
                .expect("2026"),
            1_767_225_600_250
        );
        assert_eq!(host.now_millis(), 1_767_225_600_250);
        assert!(host.set_clock_rfc3339("2026-02-29T00:00:00Z").is_err());
        assert!(host.set_clock_rfc3339("2024-02-29T23:59:59+00:00").is_ok());
        assert!(host.set_clock_rfc3339("2026-01-01T00:00:00+02:00").is_err());

        host.db_put("k", b"v");
        host.set_seed(99);
        let first = host.next_u64();
        host.set_seed(99);
        assert_eq!(host.next_u64(), first);
        assert_eq!(host.db_get("k"), Some(b"v".as_slice()));
    }
}
