//! Locates `z3` (`PLIMSOLL_Z3` -> `PATH` -> managed cache) or provisions the pinned,
//! SHA-256-verified Z3 release binary into `~/.plimsoll/tools/z3/`.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::PlimsollError;
use crate::smt::archive::{download_and_hash, extract_and_install_atomically, verify_sha256_hex};
use crate::smt::download::{
    acquire_install_lock, download_from_url, find_on_path, is_usable_executable,
};
use crate::smt::manifest::{
    PINNED_Z3_VERSION, Z3Arch, Z3Platform, Z3ReleaseAsset, current_arch, current_platform,
    default_tools_root, managed_executable_path, normalize_non_empty_path, resolve_asset,
};
use crate::smt::policy::{
    MAX_ARCHIVE_BYTES, Z3ResolutionAction, decide_download_policy, decide_z3_action,
};

const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(180);

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Custom archive download hook for deterministic, offline testing.
pub type ArchiveDownloader =
    Box<dyn Fn(&str, &mut dyn Write) -> Result<(), PlimsollError> + Send + Sync>;

/// Origin or failure category reported by [`resolve_z3`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Z3ResolutionSource {
    /// Resolved via the explicit `PLIMSOLL_Z3` environment variable.
    EnvironmentVariable,
    /// Resolved from `PATH` or standard system/Homebrew locations.
    SystemPath,
    /// Resolved from an existing binary in `~/.plimsoll/tools/z3/`.
    ManagedCache,
    /// Freshly downloaded and SHA-256-verified into `~/.plimsoll/tools/z3/`.
    Downloaded,
    /// Host OS/architecture has no pinned official Z3 archive.
    UnsupportedPlatform,
    /// Downloaded archive failed SHA-256 digest verification.
    ChecksumMismatch,
    /// Download, locking, or archive extraction failed.
    DownloadFailed,
    /// Z3 was not found locally and auto-download is disabled.
    Unavailable,
}

impl fmt::Display for Z3ResolutionSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvironmentVariable => f.write_str("environment_variable"),
            Self::SystemPath => f.write_str("system_path"),
            Self::ManagedCache => f.write_str("managed_cache"),
            Self::Downloaded => f.write_str("downloaded"),
            Self::UnsupportedPlatform => f.write_str("unsupported_platform"),
            Self::ChecksumMismatch => f.write_str("checksum_mismatch"),
            Self::DownloadFailed => f.write_str("download_failed"),
            Self::Unavailable => f.write_str("unavailable"),
        }
    }
}

/// Structured result returned when locating or provisioning the `z3` executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Z3ResolutionResult {
    /// `true` when a usable `z3` executable path was resolved or installed.
    pub success: bool,
    /// Resolved path to the `z3` executable, when `success == true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<PathBuf>,
    /// Resolution source or failure classification.
    pub source: Z3ResolutionSource,
    /// Pinned official Z3 release version managed by Plimsoll.
    pub pinned_version: String,
    /// Human- and agent-readable error message, when `success == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Z3ResolutionResult {
    fn ok(path: PathBuf, source: Z3ResolutionSource) -> Self {
        Self {
            success: true,
            executable_path: Some(path),
            source,
            pinned_version: PINNED_Z3_VERSION.to_string(),
            error: None,
        }
    }

    fn err(source: Z3ResolutionSource, message: impl Into<String>) -> Self {
        Self {
            success: false,
            executable_path: None,
            source,
            pinned_version: PINNED_Z3_VERSION.to_string(),
            error: Some(message.into()),
        }
    }
}

/// Injectable environment seam for deterministic, offline testing of Z3 provisioning.
pub struct Z3ProvisionEnv {
    /// Target OS family.
    pub platform: Z3Platform,
    /// Target CPU architecture.
    pub arch: Z3Arch,
    /// Value of `PLIMSOLL_Z3`, if set.
    pub env_z3_path: Option<String>,
    /// `true` when `PLIMSOLL_NO_DOWNLOAD` disables network downloads.
    pub env_no_download: bool,
    /// Value of `PATH`, if set.
    pub path_env: Option<String>,
    /// Additional well-known executable paths checked after `PATH` (e.g., Homebrew).
    pub extra_search_paths: Vec<PathBuf>,
    /// Root tool cache directory (`~/.plimsoll/tools/z3/` or `$PLIMSOLL_HOME/tools/z3/`).
    pub tools_root: Option<PathBuf>,
    /// Optional manifest asset override (used in offline tests).
    pub asset_override: Option<Z3ReleaseAsset>,
    /// Optional custom archive download function (defaults to HTTPS via `ureq` + `rustls`).
    pub downloader: Option<ArchiveDownloader>,
    /// End-to-end download timeout.
    pub download_timeout: Duration,
    /// Maximum time to wait for the cross-process install lock.
    pub lock_timeout: Duration,
}

impl fmt::Debug for Z3ProvisionEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Z3ProvisionEnv")
            .field("platform", &self.platform)
            .field("arch", &self.arch)
            .field("env_z3_path", &self.env_z3_path)
            .field("env_no_download", &self.env_no_download)
            .field("path_env", &self.path_env)
            .field("extra_search_paths", &self.extra_search_paths)
            .field("tools_root", &self.tools_root)
            .field("asset_override", &self.asset_override)
            .field("has_custom_downloader", &self.downloader.is_some())
            .field("download_timeout", &self.download_timeout)
            .field("lock_timeout", &self.lock_timeout)
            .finish()
    }
}

impl Z3ProvisionEnv {
    /// Builds a [`Z3ProvisionEnv`] populated from the current host OS and environment variables.
    pub fn from_system() -> Self {
        let platform = current_platform();
        let no_download = std::env::var("PLIMSOLL_NO_DOWNLOAD").is_ok_and(|raw| {
            let t = raw.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        });
        let extra_search_paths = if platform == Z3Platform::Windows {
            Vec::new()
        } else {
            vec![
                PathBuf::from("/home/linuxbrew/.linuxbrew/bin/z3"),
                PathBuf::from("/opt/homebrew/bin/z3"),
                PathBuf::from("/usr/local/bin/z3"),
                PathBuf::from("/usr/bin/z3"),
            ]
        };

        Self {
            platform,
            arch: current_arch(),
            env_z3_path: std::env::var("PLIMSOLL_Z3").ok(),
            env_no_download: no_download,
            path_env: std::env::var("PATH").ok(),
            extra_search_paths,
            tools_root: default_tools_root(),
            asset_override: None,
            downloader: None,
            download_timeout: DEFAULT_DOWNLOAD_TIMEOUT,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
        }
    }
}

/// Resolves or provisions the `z3` solver binary using the self-verified precedence policy
/// (`PLIMSOLL_Z3` -> `PATH` -> `~/.plimsoll/tools/z3/` -> pinned SHA-256 download).
pub fn resolve_z3(
    allow_download: bool,
    force_install: bool,
    status_writer: Option<&mut dyn Write>,
    env: &Z3ProvisionEnv,
) -> Z3ResolutionResult {
    let effective_allow_download = allow_download && !env.env_no_download;
    let env_override = env
        .env_z3_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let path_executable = find_on_path(
        env.path_env.as_deref(),
        &env.extra_search_paths,
        env.platform,
    );

    let asset = env
        .asset_override
        .clone()
        .or_else(|| resolve_asset(env.platform, env.arch));

    let managed_path = asset.as_ref().and_then(|a| {
        env.tools_root
            .as_ref()
            .and_then(|root| normalize_tools_root(root))
            .map(|root| managed_executable_path(&root, a))
    });
    let in_managed_cache = managed_path
        .as_deref()
        .is_some_and(|p| is_usable_executable(p, env.platform));

    let download_policy = decide_download_policy(effective_allow_download, force_install);
    let action = decide_z3_action(
        env_override.is_some(),
        path_executable.is_some(),
        in_managed_cache,
        download_policy,
    );

    match action {
        Z3ResolutionAction::UseEnv => {
            if let Some(raw) = env_override {
                resolve_env_override(raw, env.platform)
            } else {
                build_unavailable_result(env.env_no_download)
            }
        }
        Z3ResolutionAction::UsePath => {
            if let Some(path) = path_executable {
                Z3ResolutionResult::ok(path, Z3ResolutionSource::SystemPath)
            } else {
                build_unavailable_result(env.env_no_download)
            }
        }
        Z3ResolutionAction::UseManagedCache => {
            if let Some(path) = managed_path {
                Z3ResolutionResult::ok(path, Z3ResolutionSource::ManagedCache)
            } else {
                build_unavailable_result(env.env_no_download)
            }
        }
        Z3ResolutionAction::Download => {
            download_and_install(env, asset.as_ref(), force_install, status_writer)
        }
        Z3ResolutionAction::Unavailable => build_unavailable_result(env.env_no_download),
    }
}

fn resolve_env_override(raw: &str, platform: Z3Platform) -> Z3ResolutionResult {
    let Some(full_path) = normalize_non_empty_path(raw) else {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::EnvironmentVariable,
            "PLIMSOLL_Z3 is empty or contains invalid characters.",
        );
    };

    if !full_path.is_file() {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::EnvironmentVariable,
            format!(
                "PLIMSOLL_Z3 points to a missing file: '{}'.",
                full_path.display()
            ),
        );
    }

    if !is_usable_executable(&full_path, platform) {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::EnvironmentVariable,
            format!(
                "PLIMSOLL_Z3 points to a non-executable file: '{}'. Grant execute permission or point PLIMSOLL_Z3 to an executable z3 binary.",
                full_path.display()
            ),
        );
    }

    Z3ResolutionResult::ok(full_path, Z3ResolutionSource::EnvironmentVariable)
}

fn build_unavailable_result(blocked_by_env: bool) -> Z3ResolutionResult {
    let reason = if blocked_by_env {
        "Z3 was not found on PATH or in the Plimsoll tool cache, and PLIMSOLL_NO_DOWNLOAD is set."
    } else {
        "Z3 was not found on PATH or in the Plimsoll tool cache, and auto-download is disabled."
    };
    Z3ResolutionResult::err(
        Z3ResolutionSource::Unavailable,
        format!("{reason} Install z3 on PATH, set PLIMSOLL_Z3, or run 'cargo plimsoll setup'."),
    )
}

fn download_and_install(
    env: &Z3ProvisionEnv,
    asset: Option<&Z3ReleaseAsset>,
    force_install: bool,
    status_writer: Option<&mut dyn Write>,
) -> Z3ResolutionResult {
    let Some(asset) = asset else {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::UnsupportedPlatform,
            format!(
                "No pinned Z3 {PINNED_Z3_VERSION} binary is available for {}/{}. Install z3 on PATH or set PLIMSOLL_Z3.",
                env.platform, env.arch
            ),
        );
    };

    let Some(tools_root) = env
        .tools_root
        .as_ref()
        .and_then(|r| normalize_tools_root(r))
    else {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::DownloadFailed,
            "Unable to determine a user-private Plimsoll tool cache directory (HOME/USERPROFILE is not set or invalid). Set PLIMSOLL_HOME, set PLIMSOLL_Z3, or install z3 on PATH.",
        );
    };

    let version_dir = tools_root.join(&asset.version);
    let target_dir = version_dir.join(&asset.rid);
    let lock_path = version_dir.join(format!(".{}.lock", asset.rid));

    if let Err(err) = fs::create_dir_all(&version_dir) {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::DownloadFailed,
            format!(
                "Failed to create Z3 cache directory '{}': {err}",
                version_dir.display()
            ),
        );
    }

    let _lock = match acquire_install_lock(&lock_path, env.lock_timeout) {
        Ok(guard) => guard,
        Err(err) => {
            return Z3ResolutionResult::err(
                Z3ResolutionSource::DownloadFailed,
                format!(
                    "Failed to acquire Z3 install lock '{}': {err}",
                    lock_path.display()
                ),
            );
        }
    };

    let managed_path = target_dir.join(&asset.executable_name);
    if !force_install && is_usable_executable(&managed_path, env.platform) {
        return Z3ResolutionResult::ok(managed_path, Z3ResolutionSource::ManagedCache);
    }

    if let Err(err) = fs::create_dir_all(&target_dir) {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::DownloadFailed,
            format!(
                "Failed to create Z3 target directory '{}': {err}",
                target_dir.display()
            ),
        );
    }

    download_and_extract_locked(env, asset, &target_dir, status_writer)
}

fn download_and_extract_locked(
    env: &Z3ProvisionEnv,
    asset: &Z3ReleaseAsset,
    target_dir: &Path,
    status_writer: Option<&mut dyn Write>,
) -> Z3ResolutionResult {
    let token = unique_token();
    let temp_zip = target_dir.join(format!(".z3-{token}.zip.tmp"));
    let stage_dir = target_dir.join(format!(".stage-{token}"));
    let _cleanup = CleanupGuard {
        temp_zip: temp_zip.clone(),
        stage_dir: stage_dir.clone(),
    };

    if let Some(writer) = status_writer {
        let _ = writeln!(
            writer,
            "Provisioning pinned Z3 {} ({}) to '{}'...",
            asset.version,
            asset.rid,
            target_dir.display()
        );
    }

    let actual_sha = match &env.downloader {
        Some(custom) => {
            download_and_hash(&asset.download_url, &temp_zip, MAX_ARCHIVE_BYTES, |u, w| {
                custom(u, w)
            })
        }
        None => download_and_hash(&asset.download_url, &temp_zip, MAX_ARCHIVE_BYTES, |u, w| {
            download_from_url(u, w, env.download_timeout)
        }),
    };

    let actual_sha = match actual_sha {
        Ok(hex) => hex,
        Err(err) => {
            return Z3ResolutionResult::err(
                Z3ResolutionSource::DownloadFailed,
                format!(
                    "Failed to provision Z3 {} ({}): {err}",
                    asset.version, asset.rid
                ),
            );
        }
    };

    if !verify_sha256_hex(&asset.sha256_hex, &actual_sha) {
        return Z3ResolutionResult::err(
            Z3ResolutionSource::ChecksumMismatch,
            format!(
                "SHA-256 verification failed for '{}': expected {}, got {actual_sha}.",
                asset.file_name, asset.sha256_hex
            ),
        );
    }

    match extract_and_install_atomically(&temp_zip, &stage_dir, target_dir, asset, env.platform) {
        Ok(installed_path) => {
            Z3ResolutionResult::ok(installed_path, Z3ResolutionSource::Downloaded)
        }
        Err(err) => Z3ResolutionResult::err(
            Z3ResolutionSource::DownloadFailed,
            format!(
                "Failed to extract Z3 {} ({}): {err}",
                asset.version, asset.rid
            ),
        ),
    }
}

fn normalize_tools_root(root: &Path) -> Option<PathBuf> {
    let raw = root.to_str()?;
    normalize_non_empty_path(raw)
}

fn unique_token() -> String {
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos:x}-{seq}", std::process::id())
}

struct CleanupGuard {
    temp_zip: PathBuf,
    stage_dir: PathBuf,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp_zip);
        let _ = fs::remove_dir_all(&self.stage_dir);
    }
}
