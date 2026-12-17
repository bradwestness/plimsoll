//! Concrete in-memory capability adapter bridging [`harbor_service`] traits for `harbor-server`.

use std::collections::BTreeMap;

use harbor_service::checkout::CheckoutHost;
use harbor_service::retry::RetryHost;

/// In-memory capability host backing `harbor-server` (zero `plimsoll` runtime dependency).
#[derive(Debug, Clone)]
pub struct InMemoryHarborHost {
    now_ms: i64,
    rng_state: u64,
    db: BTreeMap<String, Vec<u8>>,
    fs: BTreeMap<String, Vec<u8>>,
    audit_log: String,
    gateway_ok: bool,
}

impl InMemoryHarborHost {
    /// Creates a new in-memory host initialized with default currency `"USD"`.
    pub fn new(now_ms: i64, seed: u64) -> Self {
        let mut fs = BTreeMap::new();
        fs.insert("config/currency.txt".to_string(), b"USD".to_vec());
        Self {
            now_ms,
            rng_state: if seed == 0 { 1 } else { seed },
            db: BTreeMap::new(),
            fs,
            audit_log: String::new(),
            gateway_ok: true,
        }
    }

    /// Seeds a quoted unpaid order record in the backing KV store.
    pub fn seed_unpaid_order(&mut self, order_id: &str, cents: u64, ttl_ms: i64) {
        let expires_ms = self.now_ms.saturating_add(ttl_ms);
        let payload =
            format!("{{\"status\":\"unpaid\",\"cents\":{cents},\"expires_ms\":{expires_ms}}}");
        self.db
            .insert(format!("order:{order_id}"), payload.into_bytes());
    }

    /// Returns captured audit log output.
    pub fn audit_log(&self) -> &str {
        &self.audit_log
    }
}

impl CheckoutHost for InMemoryHarborHost {
    fn now_millis(&self) -> i64 {
        self.now_ms
    }

    fn db_get(&self, key: &str) -> Option<&[u8]> {
        self.db.get(key).map(Vec::as_slice)
    }

    fn db_put(&mut self, key: &str, value: &[u8]) {
        self.db.insert(key.to_string(), value.to_vec());
    }

    fn fs_read(&self, path: &str) -> Option<&[u8]> {
        self.fs.get(path).map(Vec::as_slice)
    }

    fn fs_write(&mut self, path: &str, bytes: &[u8]) {
        self.fs.insert(path.to_string(), bytes.to_vec());
    }

    fn fs_remove(&mut self, path: &str) {
        self.fs.remove(path);
    }

    fn http_request(
        &mut self,
        _method: &str,
        _url: &str,
        _body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        if self.gateway_ok {
            Ok((200, b"{\"ok\":true}".to_vec()))
        } else {
            Err("gateway unavailable".to_string())
        }
    }

    fn write_stdout(&mut self, text: &str) {
        self.audit_log.push_str(text);
    }
}

impl RetryHost for InMemoryHarborHost {
    fn now_millis(&self) -> i64 {
        self.now_ms
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn db_get(&self, key: &str) -> Option<&[u8]> {
        self.db.get(key).map(Vec::as_slice)
    }

    fn db_put(&mut self, key: &str, value: &[u8]) {
        self.db.insert(key.to_string(), value.to_vec());
    }

    fn write_stdout(&mut self, text: &str) {
        self.audit_log.push_str(text);
    }
}
