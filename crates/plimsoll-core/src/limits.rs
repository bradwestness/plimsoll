//! Self-verified implementation paired with `limits.rs.v.md`.

/// Clamps a requested Z3 timeout in seconds into `[1, 300]`.
pub fn clamp_timeout_secs(requested: u32) -> u32 {
    requested.clamp(1, 300)
}

/// Returns `true` iff `child_forbid` monotonically preserves `parent_forbid`.
pub fn can_tighten_panic_mode(parent_forbid: bool, child_forbid: bool) -> bool {
    !parent_forbid || child_forbid
}
