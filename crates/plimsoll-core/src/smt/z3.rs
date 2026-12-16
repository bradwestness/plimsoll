//! Deterministic Z3 subprocess bridge and SHA-256 disk proof cache (`.plimsoll-cache/`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::PlimsollError;

/// Configuration for Z3 execution and proof caching.
#[derive(Debug, Clone)]
pub struct Z3Config {
    /// Explicit path to the `z3` binary (defaults to `PLIMSOLL_Z3` or `z3` on `PATH`).
    pub binary: PathBuf,
    /// Per-query timeout in seconds.
    pub timeout_secs: u32,
    /// Optional cache directory (e.g., `.plimsoll-cache/`).
    pub cache_dir: Option<PathBuf>,
}

impl Default for Z3Config {
    fn default() -> Self {
        Self {
            binary: detect_z3().unwrap_or_else(|| PathBuf::from("z3")),
            timeout_secs: 15,
            cache_dir: Some(PathBuf::from(".plimsoll-cache")),
        }
    }
}

/// Result of discharging a single SMT-LIB2 obligation in Z3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Z3Verdict {
    /// Obligation is valid (`unsat` for the negated goal).
    Proved {
        /// `true` if served from the on-disk SHA-256 cache.
        cached: bool,
    },
    /// Counterexample found (`sat` for the negated goal).
    Refuted {
        /// Decoded variable assignments from Z3's model.
        witness: BTreeMap<String, String>,
    },
    /// Solver returned `unknown` or timed out.
    Unknown(String),
}

/// Content-addressed SHA-256 proof cache storing `Proved` verdicts on disk.
#[derive(Debug, Clone)]
pub struct ProofCache {
    dir: PathBuf,
}

impl ProofCache {
    /// Creates a handle for a cache directory.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Computes a deterministic SHA-256 hex key for an SMT-LIB2 script.
    pub fn hash_script(script: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"plimsoll-smt-v1\n");
        hasher.update(script.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    }

    /// Returns `true` if `key` is already recorded as `Proved`.
    pub fn is_proved(&self, key: &str) -> bool {
        let path = self.dir.join(format!("{key}.proved"));
        path.is_file()
    }

    /// Persists a `Proved` verdict for `key` (best-effort atomic write).
    pub fn mark_proved(&self, key: &str) {
        if std::fs::create_dir_all(&self.dir).is_err() {
            return;
        }
        let path = self.dir.join(format!("{key}.proved"));
        let _ = std::fs::write(path, b"unsat\n");
    }
}

/// Locates `z3` via `PLIMSOLL_Z3` or `PATH` (including Homebrew on Linux/macOS).
pub fn detect_z3() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PLIMSOLL_Z3")
        && !env_path.trim().is_empty()
    {
        let p = PathBuf::from(env_path.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if Command::new("z3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(PathBuf::from("z3"));
    }
    for candidate in [
        "/home/linuxbrew/.linuxbrew/bin/z3",
        "/opt/homebrew/bin/z3",
        "/usr/local/bin/z3",
        "/usr/bin/z3",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Returns the version string reported by `z3 --version`.
pub fn z3_version(binary: &Path) -> Result<String, PlimsollError> {
    let out = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|e| PlimsollError::Z3(format!("failed to invoke '{}': {e}", binary.display())))?;
    if !out.status.success() {
        return Err(PlimsollError::Z3(format!(
            "'{}' exited with status {}",
            binary.display(),
            out.status
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs an SMT-LIB2 script in Z3 (expecting `(check-sat)` and `(get-model)` on `sat`).
pub fn run_smt(script: &str, cfg: &Z3Config) -> Result<Z3Verdict, PlimsollError> {
    let cache_key = ProofCache::hash_script(script);
    let cache = cfg.cache_dir.as_ref().map(ProofCache::new);
    if let Some(c) = &cache
        && c.is_proved(&cache_key)
    {
        return Ok(Z3Verdict::Proved { cached: true });
    }

    let timeout_arg = format!("-T:{}", cfg.timeout_secs.max(1));
    let mut child = Command::new(&cfg.binary)
        .args(["-in", "-smt2", &timeout_arg])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            PlimsollError::Z3(format!(
                "failed to launch Z3 ('{}'): {e}. Install z3 or set PLIMSOLL_Z3.",
                cfg.binary.display()
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }

    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");

    match first_line {
        "unsat" => {
            if let Some(c) = &cache {
                c.mark_proved(&cache_key);
            }
            Ok(Z3Verdict::Proved { cached: false })
        }
        "sat" => {
            let witness = parse_z3_model(&stdout);
            Ok(Z3Verdict::Refuted { witness })
        }
        "unknown" | "timeout" => Ok(Z3Verdict::Unknown(format!(
            "Z3 returned '{first_line}'{}",
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", stderr.trim())
            }
        ))),
        _ => Err(PlimsollError::Z3(format!(
            "unexpected Z3 output: stdout={stdout:?} stderr={stderr:?}"
        ))),
    }
}

/// Parses `(define-fun <name> () <Sort> <value>)` entries from a Z3 `(get-model)` response.
pub fn parse_z3_model(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let lines: Vec<&str> = stdout.lines().collect();
    let mut idx = 0;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("(define-fun ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if let Some(name) = parts.first() {
                // Value is either on the same line or the immediately following line.
                let val_line = if trimmed.ends_with(')')
                    && trimmed.matches('(').count() == trimmed.matches(')').count()
                {
                    trimmed
                        .rsplit_once(')')
                        .and_then(|(head, _)| head.split_whitespace().last())
                        .unwrap_or("")
                        .to_string()
                } else if idx + 1 < lines.len() {
                    idx += 1;
                    lines[idx].trim().trim_end_matches(')').trim().to_string()
                } else {
                    String::new()
                };
                if !val_line.is_empty() {
                    map.insert((*name).to_string(), normalize_smt_value(&val_line));
                }
            }
        }
        idx += 1;
    }
    map
}

fn normalize_smt_value(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("(- ").and_then(|r| r.strip_suffix(')')) {
        return format!("-{}", inner.trim());
    }
    if let Some(hex) = s.strip_prefix("#x")
        && let Ok(v) = u128::from_str_radix(hex, 16)
    {
        return v.to_string();
    }
    if let Some(bin) = s.strip_prefix("#b")
        && let Ok(v) = u128::from_str_radix(bin, 2)
    {
        return v.to_string();
    }
    s.to_string()
}
