//! Stateful order checkout and refund workflows paired with `checkout.rs.v.md`.

use harbor_core::wire::{is_safe_order_id, is_supported_currency};

/// Zero-dependency capability trait injected by callers (auto-bridged to `SimHost` by Plimsoll).
pub trait CheckoutHost {
    /// Returns the current timestamp in Unix epoch milliseconds.
    fn now_millis(&self) -> i64;
    /// Reads a KV database record.
    fn db_get(&self, key: &str) -> Option<&[u8]>;
    /// Persists a KV database record.
    fn db_put(&mut self, key: &str, value: &[u8]);
    /// Reads a virtual/configured file.
    fn fs_read(&self, path: &str) -> Option<&[u8]>;
    /// Writes a virtual/configured file.
    fn fs_write(&mut self, path: &str, bytes: &[u8]);
    /// Deletes a file.
    fn fs_remove(&mut self, path: &str);
    /// Dispatches an outbound HTTP request and returns `(status, body)`.
    fn http_request(
        &mut self,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String>;
    /// Writes structured audit output.
    fn write_stdout(&mut self, text: &str);
}

/// Charges an unpaid, unexpired order and records a timestamped receipt.
pub fn checkout_order(host: &mut impl CheckoutHost, order_id: &str) -> String {
    if !is_safe_order_id(order_id) {
        return format!("invalid_order_id:{order_id}");
    }
    let key = format!("order:{order_id}");
    let Some(raw) = host.db_get(&key) else {
        return format!("not_found:{order_id}");
    };
    let record = String::from_utf8_lossy(raw).into_owned();
    if record.contains("\"status\":\"paid\"") {
        host.write_stdout(&format!("skip {order_id} already paid\n"));
        return format!("already_paid:{order_id}");
    }
    if !record.contains("\"status\":\"unpaid\"") {
        return format!("invalid_state:{order_id}");
    }
    let cents = extract_u64_field(&record, "\"cents\":").unwrap_or(0);
    let expires_ms = extract_i64_field(&record, "\"expires_ms\":").unwrap_or(0);
    if host.now_millis() > expires_ms {
        let expired = record.replace("\"status\":\"unpaid\"", "\"status\":\"expired\"");
        host.db_put(&key, expired.as_bytes());
        host.write_stdout(&format!("expired {order_id}\n"));
        return format!("expired:{order_id}");
    }
    let raw_currency = host.fs_read("config/currency.txt").map_or_else(
        || "USD".to_string(),
        |b| String::from_utf8_lossy(b).trim().to_string(),
    );
    let currency = if is_supported_currency(&raw_currency) {
        raw_currency
    } else {
        "USD".to_string()
    };
    let req_body =
        format!("{{\"order_id\":\"{order_id}\",\"cents\":{cents},\"currency\":\"{currency}\"}}");
    match host.http_request(
        "POST",
        "https://pay.harbor.test/charge",
        req_body.as_bytes(),
    ) {
        Ok((200..=299, _)) => {
            let paid = record.replace("\"status\":\"unpaid\"", "\"status\":\"paid\"");
            host.db_put(&key, paid.as_bytes());
            let receipt = format!("{order_id}:{cents}:{currency}@{}", host.now_millis());
            host.fs_write(&format!("receipts/{order_id}.txt"), receipt.as_bytes());
            host.write_stdout(&format!("charged {order_id} {cents} {currency}\n"));
            format!("paid:{order_id}:{cents}:{currency}")
        }
        Ok((status, _)) => {
            host.write_stdout(&format!("gateway status {status} for {order_id}\n"));
            format!("gateway_error:{order_id}")
        }
        Err(err) => {
            host.write_stdout(&format!("gateway error for {order_id}: {err}\n"));
            format!("gateway_error:{order_id}")
        }
    }
}

/// Refunds a previously paid order and removes its persisted receipt.
pub fn refund_order(host: &mut impl CheckoutHost, order_id: &str) -> String {
    if !is_safe_order_id(order_id) {
        return format!("invalid_order_id:{order_id}");
    }
    let key = format!("order:{order_id}");
    let Some(raw) = host.db_get(&key) else {
        return format!("not_found:{order_id}");
    };
    let record = String::from_utf8_lossy(raw).into_owned();
    if !record.contains("\"status\":\"paid\"") {
        return format!("not_refundable:{order_id}");
    }
    let cents = extract_u64_field(&record, "\"cents\":").unwrap_or(0);
    let req_body = format!("{{\"order_id\":\"{order_id}\",\"cents\":{cents}}}");
    match host.http_request(
        "POST",
        "https://pay.harbor.test/refund",
        req_body.as_bytes(),
    ) {
        Ok((200..=299, _)) => {
            let refunded = record.replace("\"status\":\"paid\"", "\"status\":\"refunded\"");
            host.db_put(&key, refunded.as_bytes());
            host.fs_remove(&format!("receipts/{order_id}.txt"));
            host.write_stdout(&format!("refunded {order_id} {cents}\n"));
            format!("refunded:{order_id}:{cents}")
        }
        Ok(_) | Err(_) => format!("gateway_error:{order_id}"),
    }
}

fn extract_u64_field(json: &str, needle: &str) -> Option<u64> {
    let idx = json.find(needle)? + needle.len();
    let digits: String = json[idx..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn extract_i64_field(json: &str, needle: &str) -> Option<i64> {
    let idx = json.find(needle)? + needle.len();
    let mut chars = json[idx..].chars().peekable();
    let mut s = String::new();
    if chars.peek() == Some(&'-') {
        s.push('-');
        let _ = chars.next();
    }
    for ch in chars.take_while(char::is_ascii_digit) {
        s.push(ch);
    }
    s.parse().ok()
}
