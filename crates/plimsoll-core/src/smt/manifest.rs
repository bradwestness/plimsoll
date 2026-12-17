//! Pinned official `Z3Prover/z3` release manifest with per-platform SHA-256 digests.

use std::fmt;
use std::path::{Path, PathBuf};

/// Pinned official Z3 release version provisioned by `cargo plimsoll setup`.
pub const PINNED_Z3_VERSION: &str = "5.4.1";

const RELEASE_BASE_URL: &str = "https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/";

/// Target operating system family for Z3 binary selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Z3Platform {
    /// Linux (glibc).
    Linux,
    /// macOS (Darwin).
    MacOs,
    /// Microsoft Windows.
    Windows,
    /// Any other operating system without a pinned official Z3 archive.
    Other,
}

impl fmt::Display for Z3Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Linux => f.write_str("linux"),
            Self::MacOs => f.write_str("macos"),
            Self::Windows => f.write_str("windows"),
            Self::Other => f.write_str("other"),
        }
    }
}

/// Target CPU architecture for Z3 binary selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Z3Arch {
    /// 64-bit x86 (`x86_64` / `x64`).
    X86_64,
    /// 64-bit ARM (`aarch64` / `arm64`).
    Aarch64,
    /// 32-bit x86 (`x86`).
    X86,
    /// Any other CPU architecture without a pinned official Z3 archive.
    Other,
}

impl fmt::Display for Z3Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X86_64 => f.write_str("x86_64"),
            Self::Aarch64 => f.write_str("aarch64"),
            Self::X86 => f.write_str("x86"),
            Self::Other => f.write_str("other"),
        }
    }
}

/// A pinned, SHA-256-verified official Z3 release archive for a specific OS and CPU architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Z3ReleaseAsset {
    /// Pinned Z3 release version (e.g., `"5.4.1"`).
    pub version: String,
    /// Canonical runtime identifier (e.g., `"linux-x64"`, `"osx-arm64"`, `"win-x64"`).
    pub rid: String,
    /// Official release zip filename.
    pub file_name: String,
    /// HTTPS download URL on `github.com/Z3Prover/z3`.
    pub download_url: String,
    /// Expected lowercase 64-character SHA-256 hex digest of the zip archive.
    pub sha256_hex: String,
    /// Executable filename inside the archive's `bin/` directory (`"z3"` or `"z3.exe"`).
    pub executable_name: String,
}

impl Z3ReleaseAsset {
    fn new(rid: &str, file_name: &str, sha256_hex: &str, executable_name: &str) -> Self {
        Self {
            version: PINNED_Z3_VERSION.to_string(),
            rid: rid.to_string(),
            file_name: file_name.to_string(),
            download_url: format!("{RELEASE_BASE_URL}{file_name}"),
            sha256_hex: sha256_hex.to_string(),
            executable_name: executable_name.to_string(),
        }
    }
}

/// Returns the current host [`Z3Platform`].
pub fn current_platform() -> Z3Platform {
    match std::env::consts::OS {
        "linux" => Z3Platform::Linux,
        "macos" => Z3Platform::MacOs,
        "windows" => Z3Platform::Windows,
        _ => Z3Platform::Other,
    }
}

/// Returns the current host [`Z3Arch`].
pub fn current_arch() -> Z3Arch {
    match std::env::consts::ARCH {
        "x86_64" => Z3Arch::X86_64,
        "aarch64" => Z3Arch::Aarch64,
        "x86" => Z3Arch::X86,
        _ => Z3Arch::Other,
    }
}

/// Resolves the pinned [`Z3ReleaseAsset`] for the current host OS and architecture.
pub fn resolve_current_asset() -> Option<Z3ReleaseAsset> {
    resolve_asset(current_platform(), current_arch())
}

/// Resolves the pinned [`Z3ReleaseAsset`] for an explicit `(platform, arch)` pair.
pub fn resolve_asset(platform: Z3Platform, arch: Z3Arch) -> Option<Z3ReleaseAsset> {
    match (platform, arch) {
        (Z3Platform::Linux, Z3Arch::X86_64) => Some(Z3ReleaseAsset::new(
            "linux-x64",
            "z3-5.4.1-x64-glibc-2.39.zip",
            "b548bac48ef2452b4e09ea2945cf4b011d5f43fcf39e4799df268ee7e0769d85",
            "z3",
        )),
        (Z3Platform::Linux, Z3Arch::Aarch64) => Some(Z3ReleaseAsset::new(
            "linux-arm64",
            "z3-5.4.1-arm64-glibc-2.38.zip",
            "9e8f781f15a423ede5bd491b665966dbb607d9f9c4f9f9b502116f271d1b050f",
            "z3",
        )),
        (Z3Platform::MacOs, Z3Arch::Aarch64) => Some(Z3ReleaseAsset::new(
            "osx-arm64",
            "z3-5.4.1-arm64-osx-13.3.zip",
            "a4a878121e81dfc297d027dd0b51dc4f08feb4296d6ecace42bfbc87a29d6d58",
            "z3",
        )),
        (Z3Platform::MacOs, Z3Arch::X86_64) => Some(Z3ReleaseAsset::new(
            "osx-x64",
            "z3-5.4.1-x64-osx-13.3.zip",
            "79e93b0564b82bf2c1b355df130bab543b1ff88d597c985632770fea05f1b249",
            "z3",
        )),
        (Z3Platform::Windows, Z3Arch::X86_64) => Some(Z3ReleaseAsset::new(
            "win-x64",
            "z3-5.4.1-x64-win.zip",
            "f16e991e1c883b0cee30c78eb445343e1a3f49c142aa7dead7d6c35f9cc44934",
            "z3.exe",
        )),
        (Z3Platform::Windows, Z3Arch::Aarch64) => Some(Z3ReleaseAsset::new(
            "win-arm64",
            "z3-5.4.1-arm64-win.zip",
            "1159ecd4cb008838471d816f09bdf69654a1908b47a7279fca2fc8dadbb81e0f",
            "z3.exe",
        )),
        (Z3Platform::Windows, Z3Arch::X86) => Some(Z3ReleaseAsset::new(
            "win-x86",
            "z3-5.4.1-x86-win.zip",
            "d6773e5384c272181fe94d6b839c393ab2d172e08ebc3853f5cc625c6aa13c12",
            "z3.exe",
        )),
        _ => None,
    }
}

/// Computes the default user-private Z3 tool cache root (`~/.plimsoll/tools/z3/` or
/// `$PLIMSOLL_HOME/tools/z3/`). Never falls back to world-writable temporary storage.
pub fn default_tools_root() -> Option<PathBuf> {
    let plimsoll_home = std::env::var("PLIMSOLL_HOME").ok();
    let home = std::env::var("HOME").ok();
    let user_profile = std::env::var("USERPROFILE").ok();
    let local_app_data = std::env::var("LOCALAPPDATA").ok();
    resolve_tools_root(
        plimsoll_home.as_deref(),
        home.as_deref(),
        user_profile.as_deref(),
        local_app_data.as_deref(),
    )
}

/// Resolves the Z3 tool cache directory from explicit environment values.
pub fn resolve_tools_root(
    plimsoll_home: Option<&str>,
    home: Option<&str>,
    user_profile: Option<&str>,
    local_app_data: Option<&str>,
) -> Option<PathBuf> {
    if let Some(raw) = plimsoll_home
        && !raw.trim().is_empty()
    {
        return normalize_non_empty_path(raw).map(|base| base.join("tools").join("z3"));
    }

    for candidate in [home, user_profile, local_app_data].into_iter().flatten() {
        if let Some(base) = normalize_non_empty_path(candidate) {
            return Some(base.join(".plimsoll").join("tools").join("z3"));
        }
    }

    None
}

/// Computes the managed cache executable path for `asset` under `tools_root`.
pub fn managed_executable_path(tools_root: &Path, asset: &Z3ReleaseAsset) -> PathBuf {
    tools_root
        .join(&asset.version)
        .join(&asset.rid)
        .join(&asset.executable_name)
}

pub(crate) fn normalize_non_empty_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() {
        Some(path)
    } else {
        std::env::current_dir().ok().map(|cwd| cwd.join(path))
    }
}
