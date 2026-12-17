//! Bounded SHA-256 archive streaming and hardened, atomic ZIP extraction for pinned Z3 binaries.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::PlimsollError;
use crate::smt::manifest::{Z3Platform, Z3ReleaseAsset};
use crate::smt::policy::{
    MAX_EXTRACTED_ENTRIES, MAX_EXTRACTED_ENTRY_BYTES, MAX_TOTAL_EXTRACTED_BYTES,
    can_accept_archive_bytes, can_extract_next_entry,
};

const POSIX_FILE_TYPE_MASK: u32 = 0o170_000;
const POSIX_REGULAR_FILE: u32 = 0o100_000;
const COPY_BUF_LEN: usize = 64 * 1024;

/// Streams an archive through `downloader` into a newly created `dest_path`, enforcing
/// `max_bytes` and returning the lowercase 64-char SHA-256 hex digest.
pub fn download_and_hash<F>(
    url: &str,
    dest_path: &Path,
    max_bytes: u64,
    downloader: F,
) -> Result<String, PlimsollError>
where
    F: FnOnce(&str, &mut dyn Write) -> Result<(), PlimsollError>,
{
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest_path)?;
    let mut writer = BoundedHashingWriter::new(file, max_bytes);
    downloader(url, &mut writer)?;
    writer.finish().map_err(PlimsollError::from)
}

/// Verifies two 64-character SHA-256 hex strings using constant-time byte comparison.
pub fn verify_sha256_hex(expected_hex: &str, actual_hex: &str) -> bool {
    let (Some(expected), Some(actual)) = (
        decode_sha256_hex(expected_hex),
        decode_sha256_hex(actual_hex),
    ) else {
        return false;
    };
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(actual.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extracts `bin/<executable>` (and allowlisted Windows VC++ runtime DLLs) from a verified
/// ZIP archive into `stage_dir`, then atomically installs them into `target_dir`.
pub fn extract_and_install_atomically(
    zip_path: &Path,
    stage_dir: &Path,
    target_dir: &Path,
    asset: &Z3ReleaseAsset,
    platform: Z3Platform,
) -> Result<PathBuf, PlimsollError> {
    extract_and_install_with_limits(
        zip_path,
        stage_dir,
        target_dir,
        asset,
        platform,
        MAX_EXTRACTED_ENTRY_BYTES,
        MAX_TOTAL_EXTRACTED_BYTES,
        MAX_EXTRACTED_ENTRIES,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_and_install_with_limits(
    zip_path: &Path,
    stage_dir: &Path,
    target_dir: &Path,
    asset: &Z3ReleaseAsset,
    platform: Z3Platform,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    max_entries: u32,
) -> Result<PathBuf, PlimsollError> {
    fs::create_dir_all(stage_dir)?;
    let is_windows = platform == Z3Platform::Windows;
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file).map_err(|e| {
        PlimsollError::Z3(format!("invalid ZIP archive '{}': {e}", asset.file_name))
    })?;

    let mut seen_names = BTreeSet::new();
    let mut staged_support = Vec::new();
    let mut staged_executable: Option<PathBuf> = None;
    let mut total_bytes: u64 = 0;
    let mut extracted_entries: u32 = 0;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| PlimsollError::Z3(format!("failed to read ZIP entry #{idx}: {e}")))?;
        let Some((safe_name, is_main)) =
            classify_entry(entry.name(), &asset.executable_name, is_windows)
        else {
            continue;
        };

        validate_regular_entry(&entry)?;

        if !seen_names.insert(safe_name.to_ascii_lowercase()) {
            return Err(PlimsollError::Z3(format!(
                "archive contains duplicate entry for '{safe_name}'"
            )));
        }

        if !can_extract_next_entry(
            extracted_entries,
            max_entries,
            total_bytes,
            entry.size(),
            max_entry_bytes,
            max_total_bytes,
        ) {
            return Err(PlimsollError::Z3(format!(
                "archive entry '{}' exceeds extraction count or byte budget",
                entry.name()
            )));
        }

        let staged_path = stage_dir.join(&safe_name);
        extract_bounded_entry(
            &mut entry,
            &staged_path,
            max_entry_bytes,
            max_total_bytes,
            &mut total_bytes,
        )?;
        extracted_entries = extracted_entries.saturating_add(1);

        if is_main {
            staged_executable = Some(staged_path);
        } else {
            staged_support.push((safe_name, staged_path));
        }
    }

    let Some(staged_exe) = staged_executable else {
        return Err(PlimsollError::Z3(format!(
            "pinned archive '{}' did not contain 'bin/{}'",
            asset.file_name, asset.executable_name
        )));
    };

    set_executable_permissions(&staged_exe, platform)?;

    // Move support DLLs before the main executable so executable presence acts as an atomic commit marker.
    for (file_name, staged_path) in staged_support {
        let dest = target_dir.join(file_name);
        fs::rename(staged_path, dest)?;
    }

    let final_exe = target_dir.join(&asset.executable_name);
    fs::rename(staged_exe, &final_exe)?;
    Ok(final_exe)
}

fn classify_entry(
    raw_name: &str,
    executable_name: &str,
    is_windows: bool,
) -> Option<(String, bool)> {
    let normalized = raw_name.replace('\\', "/");
    if !is_safe_archive_path(&normalized) {
        return None;
    }

    let segments: Vec<&str> = normalized.split('/').collect();
    if !(segments.len() == 2 || segments.len() == 3)
        || !segments
            .iter()
            .all(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
    {
        return None;
    }

    let parent = segments[segments.len() - 2];
    if !parent.eq_ignore_ascii_case("bin") {
        return None;
    }

    let file_name = segments[segments.len() - 1];
    if !is_safe_ascii_file_name(file_name) {
        return None;
    }

    if file_name.eq_ignore_ascii_case(executable_name) {
        return Some((executable_name.to_string(), true));
    }

    if is_windows && is_windows_runtime_dll(file_name) {
        return Some((file_name.to_string(), false));
    }

    None
}

fn is_safe_archive_path(normalized: &str) -> bool {
    !normalized.is_empty()
        && !normalized.starts_with('/')
        && !normalized.ends_with('/')
        && !normalized.contains("..")
        && !normalized.contains(':')
        && !normalized.chars().any(char::is_control)
}

fn is_safe_ascii_file_name(file_name: &str) -> bool {
    !file_name.is_empty()
        && !file_name.starts_with('.')
        && !file_name.contains("..")
        && file_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_windows_runtime_dll(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    Path::new(&lower)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
        && (lower.starts_with("msvcp")
            || lower.starts_with("vcruntime")
            || lower.starts_with("vcomp"))
}

fn validate_regular_entry<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> Result<(), PlimsollError> {
    if entry.is_symlink() {
        return Err(PlimsollError::Z3(format!(
            "archive entry '{}' is a symlink and was rejected",
            entry.name()
        )));
    }
    if let Some(mode) = entry.unix_mode() {
        let file_type = mode & POSIX_FILE_TYPE_MASK;
        if file_type != 0 && file_type != POSIX_REGULAR_FILE {
            return Err(PlimsollError::Z3(format!(
                "archive entry '{}' is not a regular file (POSIX file type 0x{file_type:04X} rejected)",
                entry.name()
            )));
        }
    }
    Ok(())
}

fn extract_bounded_entry<R: Read>(
    entry: &mut zip::read::ZipFile<'_, R>,
    dest_path: &Path,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    total_bytes: &mut u64,
) -> Result<(), PlimsollError> {
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest_path)?;
    let mut buf = vec![0u8; COPY_BUF_LEN];
    let mut entry_written: u64 = 0;

    loop {
        let read = entry.read(&mut buf)?;
        if read == 0 {
            break;
        }
        let chunk_len = u64::try_from(read).unwrap_or(u64::MAX);
        entry_written = entry_written
            .checked_add(chunk_len)
            .filter(|&v| v <= max_entry_bytes)
            .ok_or_else(|| {
                PlimsollError::Z3(format!(
                    "extracted entry '{}' exceeded {max_entry_bytes} bytes",
                    entry.name()
                ))
            })?;
        *total_bytes = total_bytes
            .checked_add(chunk_len)
            .filter(|&v| v <= max_total_bytes)
            .ok_or_else(|| {
                PlimsollError::Z3(format!(
                    "total extracted archive size exceeded {max_total_bytes} bytes"
                ))
            })?;
        target.write_all(&buf[..read])?;
    }
    target.flush()?;
    Ok(())
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path, platform: Z3Platform) -> Result<(), PlimsollError> {
    use std::os::unix::fs::PermissionsExt;
    if platform != Z3Platform::Windows {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path, _platform: Z3Platform) -> Result<(), PlimsollError> {
    Ok(())
}

struct BoundedHashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
}

impl<W: Write> BoundedHashingWriter<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
        }
    }

    fn finish(mut self) -> io::Result<String> {
        self.inner.flush()?;
        let digest = self.hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(hex)
    }
}

impl<W: Write> Write for BoundedHashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let next = self.written.checked_add(len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "downloaded archive size overflowed",
            )
        })?;
        if !can_accept_archive_bytes(next, self.max_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "downloaded archive exceeded maximum allowed size of {} bytes",
                    self.max_bytes
                ),
            ));
        }
        self.written = next;
        self.hasher.update(buf);
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn write_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).expect("create zip");
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, opts).expect("start_file");
            writer.write_all(data).expect("write");
        }
        writer.finish().expect("finish");
    }

    #[test]
    fn enforces_tight_entry_count_and_size_budgets() {
        let dir = TempDir::new().expect("temp dir");
        let zip_path = dir.path().join("z3.zip");
        write_test_zip(
            &zip_path,
            &[
                ("z3/bin/z3.exe", &[b'A'; 64]),
                ("z3/bin/vcruntime140.dll", &[b'B'; 64]),
            ],
        );
        let asset = Z3ReleaseAsset {
            version: "5.4.1".to_string(),
            rid: "win-x64".to_string(),
            file_name: "z3.zip".to_string(),
            download_url: "https://example.invalid/z3.zip".to_string(),
            sha256_hex: "0".repeat(64),
            executable_name: "z3.exe".to_string(),
        };

        // Entry byte limit exceeded (64 > 32)
        let err_entry = extract_and_install_with_limits(
            &zip_path,
            &dir.path().join("s1"),
            &dir.path().join("t1"),
            &asset,
            Z3Platform::Windows,
            32,
            1024,
            16,
        )
        .expect_err("entry limit");
        assert!(err_entry.to_string().contains("budget"));

        // Cumulative total byte limit exceeded (64 + 64 > 100)
        let err_total = extract_and_install_with_limits(
            &zip_path,
            &dir.path().join("s2"),
            &dir.path().join("t2"),
            &asset,
            Z3Platform::Windows,
            64,
            100,
            16,
        )
        .expect_err("total limit");
        assert!(err_total.to_string().contains("budget"));

        // Max entry count exceeded (2 > 1)
        let err_count = extract_and_install_with_limits(
            &zip_path,
            &dir.path().join("s3"),
            &dir.path().join("t3"),
            &asset,
            Z3Platform::Windows,
            64,
            1024,
            1,
        )
        .expect_err("count limit");
        assert!(err_count.to_string().contains("budget"));
    }
}
