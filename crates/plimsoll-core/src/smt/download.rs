//! HTTPS archive download (`ureq` + `rustls`), cross-process install locking,
//! and platform-aware `PATH` executable discovery for Z3 provisioning.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::PlimsollError;
use crate::smt::manifest::Z3Platform;
use crate::smt::policy::{MAX_ARCHIVE_BYTES, can_accept_archive_bytes, is_https_url};

const MAX_REDIRECTS: u32 = 10;

/// Streams an HTTPS archive from `url` into `writer` with an end-to-end `timeout`,
/// rejecting non-HTTPS URLs and `Content-Length` headers exceeding [`MAX_ARCHIVE_BYTES`].
pub(crate) fn download_from_url(
    url: &str,
    writer: &mut dyn Write,
    timeout: Duration,
) -> Result<(), PlimsollError> {
    if !is_https_url(url) {
        return Err(PlimsollError::Z3(format!(
            "refusing non-HTTPS Z3 download URL '{url}'"
        )));
    }

    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .build();
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .max_redirects(MAX_REDIRECTS)
        .user_agent(format!("plimsoll/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent();

    let response = agent
        .get(url)
        .call()
        .map_err(|e| PlimsollError::Z3(format!("HTTP download failed for '{url}': {e}")))?;

    if let Some(len_val) = response.headers().get("content-length")
        && let Ok(len_str) = len_val.to_str()
        && let Ok(content_len) = len_str.trim().parse::<u64>()
        && !can_accept_archive_bytes(content_len, MAX_ARCHIVE_BYTES)
    {
        return Err(PlimsollError::Z3(format!(
            "remote archive size ({content_len} bytes) exceeds maximum allowed limit ({MAX_ARCHIVE_BYTES} bytes)"
        )));
    }

    let mut reader = response.into_body().into_reader();
    io::copy(&mut reader, writer)?;
    Ok(())
}

/// Acquires an exclusive advisory OS lock on `lock_path` with bounded backoff up to `timeout`.
pub(crate) fn acquire_install_lock(lock_path: &Path, timeout: Duration) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;

    let start = Instant::now();
    let mut delay_ms: u64 = 25;

    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "timed out waiting for Z3 install lock '{}'",
                            lock_path.display()
                        ),
                    ));
                }
                let remaining = timeout.saturating_sub(elapsed);
                let wait = remaining.min(Duration::from_millis(delay_ms));
                std::thread::sleep(wait);
                delay_ms = (delay_ms * 2).min(100);
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

/// Searches `path_env` and `extra_search_paths` for a usable `z3` executable.
pub(crate) fn find_on_path(
    path_env: Option<&str>,
    extra_search_paths: &[PathBuf],
    platform: Z3Platform,
) -> Option<PathBuf> {
    if let Some(raw_path) = path_env {
        let sep = if platform == Z3Platform::Windows {
            ';'
        } else {
            ':'
        };
        let names: &[&str] = if platform == Z3Platform::Windows {
            &["z3.exe", "z3.cmd", "z3.bat"]
        } else {
            &["z3"]
        };

        for raw_dir in raw_path.split(sep) {
            let dir = raw_dir.trim().trim_matches('"').trim();
            if dir.is_empty() {
                continue;
            }
            let dir_path = Path::new(dir);
            if !dir_path.is_dir() {
                continue;
            }
            for name in names {
                let candidate = dir_path.join(name);
                if is_usable_executable(&candidate, platform) {
                    return Some(candidate);
                }
            }
        }
    }

    for candidate in extra_search_paths {
        if is_usable_executable(candidate, platform) {
            return Some(candidate.clone());
        }
    }

    None
}

/// Returns `true` when `path` is a regular file (and has execute permission on Unix hosts).
pub(crate) fn is_usable_executable(path: &Path, platform: Z3Platform) -> bool {
    if !path.is_file() {
        return false;
    }
    if platform == Z3Platform::Windows {
        return true;
    }
    is_unix_executable(path)
}

#[cfg(unix)]
fn is_unix_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| (m.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_unix_executable(_path: &Path) -> bool {
    true
}
