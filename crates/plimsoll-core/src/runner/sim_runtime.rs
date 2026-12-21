//! Embedded `plimsoll::sim` rlib source and zero-dependency local host-trait discovery.

use std::fmt::Write as _;

use syn::{Item, ReturnType, TraitItem, Visibility};

use crate::analyzer::exports::type_to_compact_string;

/// Supported `SimHost` method signatures that can be auto-bridged onto a zero-dep local host trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgedMethod {
    /// `fn now_millis(&self) -> i64`
    NowMillis,
    /// `fn next_u64(&mut self) -> u64`
    NextU64,
    /// `fn stdin(&self) -> &[u8]`
    Stdin,
    /// `fn write_stdout(&mut self, text: &str)`
    WriteStdout,
    /// `fn stdout(&self) -> &str`
    Stdout,
    /// `fn stdout_contains(&self, needle: &str) -> bool`
    StdoutContains,
    /// `fn write_stderr(&mut self, text: &str)`
    WriteStderr,
    /// `fn stderr(&self) -> &str`
    Stderr,
    /// `fn stderr_contains(&self, needle: &str) -> bool`
    StderrContains,
    /// `fn fs_exists(&self, path: &str) -> bool`
    FsExists,
    /// `fn fs_read(&self, path: &str) -> Option<&[u8]>`
    FsRead,
    /// `fn fs_write(&mut self, path: &str, bytes: &[u8])`
    FsWrite,
    /// `fn fs_remove(&mut self, path: &str)`
    FsRemove,
    /// `fn db_exists(&self, key: &str) -> bool`
    DbExists,
    /// `fn db_get(&self, key: &str) -> Option<&[u8]>`
    DbGet,
    /// `fn db_put(&mut self, key: &str, value: &[u8])`
    DbPut,
    /// `fn db_delete(&mut self, key: &str)`
    DbDelete,
    /// `fn http_request(&mut self, method: &str, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String>`
    HttpRequestTuple,
    /// `fn http_request(&mut self, method: &str, url: &str, body: &[u8]) -> Result<HttpResponse, String>`
    HttpRequestResponse,
}

/// Discovered local `pub trait` compatible with `plimsoll::sim::SimHost`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHostTrait {
    /// Trait identifier name.
    pub name: String,
    /// Required methods to implement on `__PlimsollHostRef<'_>`.
    pub methods: Vec<BridgedMethod>,
}

/// Discovers top-level `pub trait` items whose required methods are a subset of `SimHost`.
pub fn discover_host_traits(file: &syn::File) -> Vec<LocalHostTrait> {
    let mut found = Vec::new();
    for item in &file.items {
        let Item::Trait(tr) = item else {
            continue;
        };
        if !matches!(tr.vis, Visibility::Public(_))
            || !tr.generics.params.is_empty()
            || !tr.supertraits.is_empty()
        {
            continue;
        }
        let mut methods = Vec::new();
        let mut compatible = true;
        for ti in &tr.items {
            match ti {
                TraitItem::Fn(tf) if tf.default.is_none() => {
                    if let Some(bm) = match_sim_host_method(&tf.sig) {
                        methods.push(bm);
                    } else {
                        compatible = false;
                        break;
                    }
                }
                TraitItem::Fn(_) => {}
                _ => {
                    compatible = false;
                    break;
                }
            }
        }
        if compatible && !methods.is_empty() {
            found.push(LocalHostTrait {
                name: tr.ident.to_string(),
                methods,
            });
        }
    }
    found
}

fn match_sim_host_method(sig: &syn::Signature) -> Option<BridgedMethod> {
    if !sig.generics.params.is_empty() {
        return None;
    }
    let name = sig.ident.to_string();
    let ret = match &sig.output {
        ReturnType::Default => "()".to_string(),
        ReturnType::Type(_, ty) => type_to_compact_string(ty),
    };
    let arg_count = sig.inputs.len();
    match (name.as_str(), arg_count, ret.as_str()) {
        ("now_millis", 1, "i64") => Some(BridgedMethod::NowMillis),
        ("next_u64", 1, "u64") => Some(BridgedMethod::NextU64),
        ("stdin", 1, "&[u8]") => Some(BridgedMethod::Stdin),
        ("write_stdout", 2, "()") => Some(BridgedMethod::WriteStdout),
        ("stdout", 1, "&str") => Some(BridgedMethod::Stdout),
        ("stdout_contains", 2, "bool") => Some(BridgedMethod::StdoutContains),
        ("write_stderr", 2, "()") => Some(BridgedMethod::WriteStderr),
        ("stderr", 1, "&str") => Some(BridgedMethod::Stderr),
        ("stderr_contains", 2, "bool") => Some(BridgedMethod::StderrContains),
        ("fs_exists", 2, "bool") => Some(BridgedMethod::FsExists),
        ("fs_read", 2, "Option<&[u8]>") => Some(BridgedMethod::FsRead),
        ("fs_write", 3, "()") => Some(BridgedMethod::FsWrite),
        ("fs_remove", 2, "()") => Some(BridgedMethod::FsRemove),
        ("db_exists", 2, "bool") => Some(BridgedMethod::DbExists),
        ("db_get", 2, "Option<&[u8]>") => Some(BridgedMethod::DbGet),
        ("db_put", 3, "()") => Some(BridgedMethod::DbPut),
        ("db_delete", 2, "()") => Some(BridgedMethod::DbDelete),
        ("http_request", 4, "Result<(u16,Vec<u8>),String>") => {
            Some(BridgedMethod::HttpRequestTuple)
        }
        (
            "http_request",
            4,
            "Result<HttpResponse,String>" | "Result<plimsoll::sim::HttpResponse,String>",
        ) => Some(BridgedMethod::HttpRequestResponse),
        _ => None,
    }
}

/// Emits `__PlimsollHostRef<'a>` trait bridge impls for discovered zero-dep local host traits.
pub fn emit_host_trait_bridges(out: &mut String, host_traits: &[LocalHostTrait]) {
    if host_traits.is_empty() {
        return;
    }
    out.push_str("struct __PlimsollHostRef<'a>(&'a mut plimsoll::sim::SimHost);\n");
    for tr in host_traits {
        let _ = writeln!(
            out,
            "impl plimsoll_target::{} for __PlimsollHostRef<'_> {{",
            tr.name
        );
        for method in &tr.methods {
            let body = match method {
                BridgedMethod::NowMillis => "fn now_millis(&self) -> i64 { self.0.now_millis() }",
                BridgedMethod::NextU64 => "fn next_u64(&mut self) -> u64 { self.0.next_u64() }",
                BridgedMethod::Stdin => "fn stdin(&self) -> &[u8] { self.0.stdin() }",
                BridgedMethod::WriteStdout => {
                    "fn write_stdout(&mut self, text: &str) { self.0.write_stdout(text); }"
                }
                BridgedMethod::Stdout => "fn stdout(&self) -> &str { self.0.stdout() }",
                BridgedMethod::StdoutContains => {
                    "fn stdout_contains(&self, needle: &str) -> bool { self.0.stdout_contains(needle) }"
                }
                BridgedMethod::WriteStderr => {
                    "fn write_stderr(&mut self, text: &str) { self.0.write_stderr(text); }"
                }
                BridgedMethod::Stderr => "fn stderr(&self) -> &str { self.0.stderr() }",
                BridgedMethod::StderrContains => {
                    "fn stderr_contains(&self, needle: &str) -> bool { self.0.stderr_contains(needle) }"
                }
                BridgedMethod::FsExists => {
                    "fn fs_exists(&self, path: &str) -> bool { self.0.fs_exists(path) }"
                }
                BridgedMethod::FsRead => {
                    "fn fs_read(&self, path: &str) -> Option<&[u8]> { self.0.fs_read(path) }"
                }
                BridgedMethod::FsWrite => {
                    "fn fs_write(&mut self, path: &str, bytes: &[u8]) { self.0.fs_write(path, bytes); }"
                }
                BridgedMethod::FsRemove => {
                    "fn fs_remove(&mut self, path: &str) { self.0.fs_remove(path); }"
                }
                BridgedMethod::DbExists => {
                    "fn db_exists(&self, key: &str) -> bool { self.0.db_exists(key) }"
                }
                BridgedMethod::DbGet => {
                    "fn db_get(&self, key: &str) -> Option<&[u8]> { self.0.db_get(key) }"
                }
                BridgedMethod::DbPut => {
                    "fn db_put(&mut self, key: &str, value: &[u8]) { self.0.db_put(key, value); }"
                }
                BridgedMethod::DbDelete => {
                    "fn db_delete(&mut self, key: &str) { self.0.db_delete(key); }"
                }
                BridgedMethod::HttpRequestTuple => {
                    "fn http_request(&mut self, method: &str, url: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> { self.0.http_request(method, url, body).map(|r| (r.status, r.body)) }"
                }
                BridgedMethod::HttpRequestResponse => {
                    "fn http_request(&mut self, method: &str, url: &str, body: &[u8]) -> Result<plimsoll::sim::HttpResponse, String> { self.0.http_request(method, url, body) }"
                }
            };
            let _ = writeln!(out, "    {body}");
        }
        out.push_str("}\n");
    }
}

/// Standalone `plimsoll` rlib source exposing `plimsoll::sim::SimHost` for Stage 8 execution.
///
/// Mirrors `crates/plimsoll/src/sim.rs` 1:1 (verified by integration parity tests).
pub const EMBEDDED_PLIMSOLL_SIM_LIB: &str = r#"
#![allow(warnings)]

pub mod sim {
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HttpResponse {
        pub status: u16,
        pub body: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RecordedHttpCall {
        pub method: String,
        pub url: String,
        pub body: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum HttpStub {
        Response(HttpResponse),
        Timeout,
    }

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
        pub fn new(seed: u64) -> Self {
            let state = if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed };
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

        pub fn set_seed(&mut self, seed: u64) {
            self.rng_state = if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed };
        }

        pub fn now_millis(&self) -> i64 { self.now_ms }
        pub fn set_now_millis(&mut self, millis: i64) { self.now_ms = millis; }

        pub fn set_clock_rfc3339(&mut self, timestamp: &str) -> Result<i64, String> {
            let millis = parse_rfc3339_utc_millis(timestamp)?;
            self.now_ms = millis;
            Ok(millis)
        }

        pub fn advance_millis(&mut self, delta_ms: i64) -> Result<i64, String> {
            if delta_ms < 0 {
                return Err(format!("advance_clock duration must be non-negative, got {delta_ms}ms"));
            }
            self.now_ms = self.now_ms.checked_add(delta_ms).ok_or_else(|| "virtual clock overflow".to_string())?;
            Ok(self.now_ms)
        }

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
                return Err(format!("invalid duration literal '{duration}'; expected <int>(ms|s|m|h)"));
            };
            let amount: i64 = digits.trim().parse().map_err(|_| format!("invalid duration amount in '{duration}'"))?;
            if amount < 0 {
                return Err(format!("duration '{duration}' must be non-negative"));
            }
            let delta_ms = amount.checked_mul(scale).ok_or_else(|| format!("duration '{duration}' overflows i64 milliseconds"))?;
            self.advance_millis(delta_ms)
        }

        pub fn next_u64(&mut self) -> u64 {
            let mut x = self.rng_state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.rng_state = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        pub fn set_stdin(&mut self, bytes: impl AsRef<[u8]>) { self.stdin = bytes.as_ref().to_vec(); }
        pub fn stdin(&self) -> &[u8] { &self.stdin }
        pub fn write_stdout(&mut self, text: &str) { self.stdout.push_str(text); }
        pub fn stdout(&self) -> &str { &self.stdout }
        pub fn stdout_contains(&self, needle: &str) -> bool { self.stdout.contains(needle) }
        pub fn write_stderr(&mut self, text: &str) { self.stderr.push_str(text); }
        pub fn stderr(&self) -> &str { &self.stderr }
        pub fn stderr_contains(&self, needle: &str) -> bool { self.stderr.contains(needle) }
        pub fn fs_exists(&self, path: &str) -> bool { self.fs.contains_key(path) }
        pub fn db_exists(&self, key: &str) -> bool { self.db.contains_key(key) }
        pub fn fs_read(&self, path: &str) -> Option<&[u8]> { self.fs.get(path).map(Vec::as_slice) }
        pub fn fs_write(&mut self, path: &str, bytes: impl AsRef<[u8]>) { self.fs.insert(path.to_string(), bytes.as_ref().to_vec()); }
        pub fn fs_remove(&mut self, path: &str) { self.fs.remove(path); }
        pub fn db_get(&self, key: &str) -> Option<&[u8]> { self.db.get(key).map(Vec::as_slice) }
        pub fn db_put(&mut self, key: &str, value: impl AsRef<[u8]>) { self.db.insert(key.to_string(), value.as_ref().to_vec()); }
        pub fn db_delete(&mut self, key: &str) { self.db.remove(key); }

        pub fn stub_http(&mut self, method: &str, url: &str, status: u16, body: impl AsRef<[u8]>) {
            self.http_routes.insert(
                (method.to_ascii_uppercase(), url.to_string()),
                HttpStub::Response(HttpResponse { status, body: body.as_ref().to_vec() }),
            );
        }

        pub fn stub_http_timeout(&mut self, method: &str, url: &str) {
            self.http_routes.insert((method.to_ascii_uppercase(), url.to_string()), HttpStub::Timeout);
        }

        pub fn http_request(&mut self, method: &str, url: &str, body: &[u8]) -> Result<HttpResponse, String> {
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

        pub fn http_calls(&self) -> &[RecordedHttpCall] { &self.http_calls }
        pub fn unmocked_http_count(&self) -> usize { self.unmocked_http_calls }
    }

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
        let db = date_part.as_bytes();
        if db.len() != 10 || db[4] != b'-' || db[7] != b'-' {
            return Err(format!("invalid RFC3339 date in '{ts}'"));
        }
        let year: i64 = date_part[0..4].parse().map_err(|_| format!("invalid year in '{ts}'"))?;
        let month: i64 = date_part[5..7].parse().map_err(|_| format!("invalid month in '{ts}'"))?;
        let day: i64 = date_part[8..10].parse().map_err(|_| format!("invalid day in '{ts}'"))?;
        if !(1..=12).contains(&month) { return Err(format!("month out of range in '{ts}'")); }
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let max_day = match month { 1|3|5|7|8|10|12 => 31, 4|6|9|11 => 30, 2 if leap => 29, _ => 28 };
        if !(1..=max_day).contains(&day) { return Err(format!("day out of range in '{ts}'")); }
        let (hms, frac) = match time_part.split_once('.') { Some((h, f)) => (h, Some(f)), None => (time_part, None) };
        let tb = hms.as_bytes();
        if tb.len() != 8 || tb[2] != b':' || tb[5] != b':' { return Err(format!("invalid RFC3339 time in '{ts}'")); }
        let hour: i64 = hms[0..2].parse().map_err(|_| format!("invalid hour in '{ts}'"))?;
        let minute: i64 = hms[3..5].parse().map_err(|_| format!("invalid minute in '{ts}'"))?;
        let second: i64 = hms[6..8].parse().map_err(|_| format!("invalid second in '{ts}'"))?;
        if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
            return Err(format!("time component out of range in '{ts}'"));
        }
        let millis = if let Some(f) = frac {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid fractional seconds in '{ts}'"));
            }
            let mut padded = [b'0'; 3];
            for (i, b) in f.bytes().take(3).enumerate() { padded[i] = b; }
            i64::from(padded[0] - b'0') * 100 + i64::from(padded[1] - b'0') * 10 + i64::from(padded[2] - b'0')
        } else { 0 };
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let m_adj = if month > 2 { month - 3 } else { month + 9 };
        let doy = (153 * m_adj + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        let secs = days.checked_mul(86_400).and_then(|s| s.checked_add(hour * 3_600 + minute * 60 + second))
            .ok_or_else(|| format!("RFC3339 timestamp out of range: '{ts}'"))?;
        secs.checked_mul(1_000).and_then(|ms| ms.checked_add(millis))
            .ok_or_else(|| format!("RFC3339 timestamp overflows i64 milliseconds: '{ts}'"))
    }
}
"#;
