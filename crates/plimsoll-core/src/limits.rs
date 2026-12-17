//! Self-verified implementation paired with `limits.rs.v.md`.

/// Clamps a requested Z3 timeout in seconds into `[1, 300]`.
pub fn clamp_timeout_secs(requested: u32) -> u32 {
    requested.clamp(1, 300)
}

/// Returns `true` iff `child_forbid` monotonically preserves `parent_forbid`.
pub fn can_tighten_panic_mode(parent_forbid: bool, child_forbid: bool) -> bool {
    !parent_forbid || child_forbid
}

/// Returns `true` iff `seeds` is in `1..=10_000` and `[seed_start, seed_start + seeds - 1]` fits in `i64::MAX`.
pub fn is_valid_simulate_bounds(seeds: u64, seed_start: u64) -> bool {
    if !(1..=10_000).contains(&seeds) {
        return false;
    }
    seed_start <= 9_223_372_036_854_775_807 - (seeds - 1)
}

/// Returns `true` iff `runs` is within `1..=10_000`.
pub fn is_valid_fuzz_runs(runs: u64) -> bool {
    (1..=10_000).contains(&runs)
}

/// Returns `true` iff `lo <= hi` and `hi <= 4096`.
pub fn is_valid_fuzz_len_range(lo: u64, hi: u64) -> bool {
    lo <= hi && hi <= 4_096
}

/// Returns `true` iff `lo <= hi`.
pub fn is_valid_fuzz_int_range(lo: i64, hi: i64) -> bool {
    lo <= hi
}

/// Returns `true` iff `child_mode` monotonically preserves or tightens `parent_mode`
/// (`0 = 64`, `1 = 32`, `2 = portable`).
pub fn can_tighten_pointer_width(parent_mode: u8, child_mode: u8) -> bool {
    parent_mode <= 2 && child_mode <= 2 && (child_mode == parent_mode || child_mode == 2)
}

/// Returns `true` iff `child_mode` monotonically preserves or tightens `parent_mode`
/// (`0 = unbounded`, `1 = checked`, `2 = bv`, `3 = bv32`, `4 = bv64`).
pub fn can_tighten_overflow_mode(parent_mode: u8, child_mode: u8) -> bool {
    parent_mode <= 4 && child_mode <= 4 && (child_mode == parent_mode || parent_mode == 0)
}
