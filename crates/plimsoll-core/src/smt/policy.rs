//! Self-verified Z3 resolution precedence and bounded archive extraction rules
//! paired with `policy.rs.v.md`.

/// Maximum downloaded archive size in bytes (256 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum cumulative uncompressed bytes extracted from a Z3 archive (256 MiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum uncompressed size of a single extracted entry (128 MiB).
pub const MAX_EXTRACTED_ENTRY_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum number of files extracted from a pinned Z3 archive.
pub const MAX_EXTRACTED_ENTRIES: u32 = 16;

/// Resolution action chosen for locating or provisioning the `z3` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Z3ResolutionAction {
    /// Use the explicit `PLIMSOLL_Z3` environment override.
    UseEnv,
    /// Use a `z3` executable discovered on `PATH` or standard system locations.
    UsePath,
    /// Use the pinned `z3` binary already installed in `~/.plimsoll/tools/z3/`.
    UseManagedCache,
    /// Download and SHA-256-verify the pinned Z3 release binary into the managed cache.
    Download,
    /// Z3 cannot be resolved without violating offline/no-download constraints.
    Unavailable,
}

/// Determines how Plimsoll resolves or provisions the `z3` executable.
// Five explicit booleans allow Z3 to formally prove the full precedence table directly.
#[allow(clippy::fn_params_excessive_bools)]
pub fn decide_z3_action(
    has_env_override: bool,
    on_path: bool,
    in_managed_cache: bool,
    allow_download: bool,
    force_install: bool,
) -> Z3ResolutionAction {
    if force_install {
        return if allow_download {
            Z3ResolutionAction::Download
        } else {
            Z3ResolutionAction::Unavailable
        };
    }
    if has_env_override {
        return Z3ResolutionAction::UseEnv;
    }
    if on_path {
        return Z3ResolutionAction::UsePath;
    }
    if in_managed_cache {
        return Z3ResolutionAction::UseManagedCache;
    }
    if allow_download {
        Z3ResolutionAction::Download
    } else {
        Z3ResolutionAction::Unavailable
    }
}

/// Returns `true` iff `archive_bytes` fits within `max_bytes`.
pub fn can_accept_archive_bytes(archive_bytes: u64, max_bytes: u64) -> bool {
    archive_bytes <= max_bytes
}

/// Returns `true` iff extracting one more entry satisfies count, entry-size, and total-size budgets.
pub fn can_extract_next_entry(
    extracted_entries: u32,
    max_entries: u32,
    total_bytes: u64,
    entry_bytes: u64,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> bool {
    extracted_entries < max_entries
        && entry_bytes <= max_entry_bytes
        && total_bytes <= max_total_bytes
        && entry_bytes <= max_total_bytes - total_bytes
}
