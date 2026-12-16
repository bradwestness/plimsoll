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

/// Deterministic virtual host backing virtual clock, seeded RNG, stdout, `fs`, `db`, and `http`.
#[derive(Debug, Clone)]
pub struct SimHost {
    now_ms: i64,
    rng_state: u64,
    stdout: String,
    fs: BTreeMap<String, Vec<u8>>,
    db: BTreeMap<String, Vec<u8>>,
    http_routes: BTreeMap<(String, String), HttpResponse>,
    http_calls: Vec<RecordedHttpCall>,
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
            stdout: String::new(),
            fs: BTreeMap::new(),
            db: BTreeMap::new(),
            http_routes: BTreeMap::new(),
            http_calls: Vec::new(),
        }
    }

    /// Returns the current virtual timestamp in milliseconds since Unix epoch.
    pub fn now_millis(&self) -> i64 {
        self.now_ms
    }

    /// Sets the virtual clock timestamp in milliseconds since Unix epoch.
    pub fn set_now_millis(&mut self, millis: i64) {
        self.now_ms = millis;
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

    /// Appends UTF-8 text to captured stdout.
    pub fn write_stdout(&mut self, text: &str) {
        self.stdout.push_str(text);
    }

    /// Returns captured stdout.
    pub fn stdout(&self) -> &str {
        &self.stdout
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
            HttpResponse {
                status,
                body: body.as_ref().to_vec(),
            },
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
        self.http_routes
            .get(&(verb.clone(), url.to_string()))
            .cloned()
            .ok_or_else(|| format!("unmocked virtual HTTP route: {verb} {url}"))
    }

    /// Returns all outbound HTTP requests recorded by this host.
    pub fn http_calls(&self) -> &[RecordedHttpCall] {
        &self.http_calls
    }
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
    }
}
