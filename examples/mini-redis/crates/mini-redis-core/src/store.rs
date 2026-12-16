//! Verified store quota & TTL arithmetic paired with `store.rs.v.md`.

/// Error returned when a bounded KV store refuses a new entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// Store reached its configured `max_entries` ceiling.
    CapacityExceeded,
}

/// Bounded occupancy tracker for an in-memory Redis keyspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreQuota {
    /// Current number of live keys.
    pub entries: usize,
    /// Maximum permitted live keys (strictly positive).
    pub max_entries: usize,
}

/// Computes `now_ms + ttl_ms` without overflow, returning `None` if `ttl_ms == 0` or overflow occurs.
pub fn compute_expiry_ms(now_ms: u64, ttl_ms: u64) -> Option<u64> {
    if ttl_ms == 0 {
        None
    } else {
        now_ms.checked_add(ttl_ms)
    }
}

impl StoreQuota {
    /// Admits one new key if capacity permits.
    pub fn try_insert(&mut self) -> Result<usize, StoreError> {
        if self.entries < self.max_entries {
            self.entries += 1;
            Ok(self.entries)
        } else {
            Err(StoreError::CapacityExceeded)
        }
    }

    /// Releases one key slot without underflowing below zero.
    pub fn release(&mut self) -> usize {
        if self.entries > 0 {
            self.entries -= 1;
        }
        self.entries
    }
}
