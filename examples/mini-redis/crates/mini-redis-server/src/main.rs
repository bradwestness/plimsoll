//! Thin TCP server adapter wrapping the Z3-verified `#![no_std]` [`mini_redis_core`].
//!
//! All protocol state transitions (`connection`), frame length bounds (`frame`), and
//! bounded occupancy quotas (`store`) live in `mini-redis-core` and are proved mechanically
//! by `cargo plimsoll verify`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

use mini_redis_core::connection::{ConnEvent, ConnState, transition};
use mini_redis_core::frame::validate_bulk_len;
use mini_redis_core::store::StoreQuota;

/// In-memory session state for one client connection.
pub struct Session {
    state: ConnState,
    quota: StoreQuota,
    data: BTreeMap<String, String>,
}

impl Session {
    /// Creates a new client session capped at `max_entries` keys.
    pub fn new(max_entries: usize) -> Self {
        Self {
            state: ConnState::Ready,
            quota: StoreQuota {
                entries: 0,
                max_entries: max_entries.max(1),
            },
            data: BTreeMap::new(),
        }
    }

    /// Executes one line-delimited command and returns the protocol reply.
    pub fn handle_command(&mut self, line: &str) -> String {
        let mut parts = line.split_whitespace();
        let Some(cmd) = parts.next() else {
            return "-ERR empty command".to_string();
        };
        match cmd.to_ascii_uppercase().as_str() {
            "PING" => "+PONG".to_string(),
            "MULTI" => self.apply_event(ConnEvent::Multi, "+OK"),
            "EXEC" => self.apply_event(ConnEvent::Exec, "+OK"),
            "DISCARD" => self.apply_event(ConnEvent::Discard, "+OK"),
            "QUIT" => self.apply_event(ConnEvent::Quit, "+OK"),
            "SET" => {
                let (Some(key), Some(val)) = (parts.next(), parts.next()) else {
                    return "-ERR usage: SET <key> <value>".to_string();
                };
                let Ok(len) = i64::try_from(val.len()) else {
                    return "-ERR value too large".to_string();
                };
                if validate_bulk_len(len).is_none() {
                    return "-ERR value exceeds MAX_BULK_LEN".to_string();
                }
                if !self.data.contains_key(key) && self.quota.try_insert().is_err() {
                    return "-ERR store capacity exceeded".to_string();
                }
                self.data.insert(key.to_string(), val.to_string());
                "+OK".to_string()
            }
            "GET" => {
                let Some(key) = parts.next() else {
                    return "-ERR usage: GET <key>".to_string();
                };
                match self.data.get(key) {
                    Some(v) => format!("+{v}"),
                    None => "$-1".to_string(),
                }
            }
            "DEL" => {
                let Some(key) = parts.next() else {
                    return "-ERR usage: DEL <key>".to_string();
                };
                if self.data.remove(key).is_some() {
                    self.quota.release();
                    ":1".to_string()
                } else {
                    ":0".to_string()
                }
            }
            other => format!("-ERR unknown command '{other}'"),
        }
    }

    fn apply_event(&mut self, ev: ConnEvent, ok_reply: &str) -> String {
        if let Some(next) = transition(self.state, ev) {
            self.state = next;
            ok_reply.to_string()
        } else {
            format!("-ERR invalid transition {ev:?} from {:?}", self.state)
        }
    }
}

/// Serves a single TCP client stream until EOF or `QUIT`.
pub fn serve_client(stream: TcpStream, max_entries: usize) -> std::io::Result<()> {
    let mut writer = stream.try_clone()?;
    let reader = BufReader::new(stream);
    let mut session = Session::new(max_entries);

    for line in reader.lines() {
        let line = line?;
        let reply = session.handle_command(&line);
        writeln!(writer, "{reply}")?;
        writer.flush()?;
        if session.state == ConnState::Closed {
            break;
        }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:6379".to_string());
    let listener = TcpListener::bind(&addr)?;
    eprintln!("mini-redis-server listening on {addr}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = serve_client(stream, 1024);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_enforces_verified_quota_and_fsm() {
        let mut s = Session::new(1);
        assert_eq!(s.handle_command("PING"), "+PONG");
        assert_eq!(s.handle_command("SET a 1"), "+OK");
        assert_eq!(s.handle_command("SET b 2"), "-ERR store capacity exceeded");
        assert_eq!(s.handle_command("GET a"), "+1");
        assert_eq!(s.handle_command("DEL a"), ":1");
        assert_eq!(s.handle_command("SET b 2"), "+OK");
        assert_eq!(
            s.handle_command("EXEC"),
            "-ERR invalid transition Exec from Ready"
        );
        assert_eq!(s.handle_command("MULTI"), "+OK");
        assert_eq!(s.handle_command("EXEC"), "+OK");
    }
}
