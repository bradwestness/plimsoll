//! Self-verified Z3 resolution precedence, download policy, path/DLL classifiers,
//! and bounded archive extraction rules paired with `policy.rs.v.md`.

/// Maximum downloaded archive size in bytes (256 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum cumulative uncompressed bytes extracted from a Z3 archive (256 MiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum uncompressed size of a single extracted entry (128 MiB).
pub const MAX_EXTRACTED_ENTRY_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum number of files extracted from a pinned Z3 archive.
pub const MAX_EXTRACTED_ENTRIES: u32 = 16;

/// Effective download mode derived from CLI flags and `PLIMSOLL_NO_DOWNLOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadPolicy {
    /// Downloads are disabled; use only locally available binaries.
    Offline,
    /// Download the pinned Z3 release if no local binary is available.
    Auto,
    /// Force re-downloading the pinned Z3 release even if a local binary exists.
    Force,
    /// Force install was requested while downloads are forbidden (fail closed).
    ForceBlocked,
}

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

/// Classifies the effective [`DownloadPolicy`] from `(allow_download, force_install)`.
pub fn decide_download_policy(allow_download: bool, force_install: bool) -> DownloadPolicy {
    if force_install {
        if allow_download {
            DownloadPolicy::Force
        } else {
            DownloadPolicy::ForceBlocked
        }
    } else if allow_download {
        DownloadPolicy::Auto
    } else {
        DownloadPolicy::Offline
    }
}

/// Determines how Plimsoll resolves or provisions the `z3` executable.
pub fn decide_z3_action(
    has_env_override: bool,
    on_path: bool,
    in_managed_cache: bool,
    download_policy: DownloadPolicy,
) -> Z3ResolutionAction {
    if download_policy == DownloadPolicy::Force {
        return Z3ResolutionAction::Download;
    }
    if download_policy == DownloadPolicy::ForceBlocked {
        return Z3ResolutionAction::Unavailable;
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
    if download_policy == DownloadPolicy::Auto {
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

/// Returns `true` iff `url` uses the `https://` scheme.
pub fn is_https_url(url: &str) -> bool {
    url.starts_with("https://")
}

/// Returns `true` iff a slash-normalized ZIP entry path is non-empty, relative,
/// non-directory, and free of traversal (`..`), drive prefixes (`:`), backslashes, and NUL bytes.
pub fn is_safe_archive_path(normalized: &str) -> bool {
    !normalized.is_empty()
        && !normalized.starts_with('/')
        && !normalized.ends_with('/')
        && !normalized.contains("..")
        && !normalized.contains(':')
        && !normalized.contains('\\')
        && !normalized.contains('\0')
}

/// Returns `true` iff a pre-lowercased filename is an allowlisted Windows VC++ runtime DLL.
// Caller normalizes ASCII casing first so Z3 can verify the exact suffix contract.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
pub fn is_windows_runtime_dll_lower(lower_name: &str) -> bool {
    lower_name.ends_with(".dll")
        && (lower_name.starts_with("msvcp")
            || lower_name.starts_with("vcruntime")
            || lower_name.starts_with("vcomp"))
}
