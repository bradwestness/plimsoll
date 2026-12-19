//! Content digest utilities (`sha256:` / `blake3:`) and foreign-profile spec metadata extraction.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::manifest::blake3_mini::blake3_hex;
use crate::spec::directives::parse_import_bullet;
use crate::spec::syntax::detect_fence_open;
use crate::spec::{PermissionMode, SpecImport, SpecPermissions};

/// Minimal Core metadata extracted from a foreign-profile specification (`*.cs.v.md`, `*.wasm.v.md`, etc.).
#[derive(Debug, Clone)]
pub(crate) struct ForeignSpecMeta {
    pub permissions: SpecPermissions,
    pub imports: Vec<SpecImport>,
}

/// Computes `sha256:<64 lowercase hex>` for raw bytes.
pub(crate) fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes `blake3:<64 lowercase hex>` for raw bytes.
pub(crate) fn blake3_prefixed(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3_hex(bytes))
}

/// Verifies `bytes` against a prefixed content digest (`sha256:<64 hex>` or `blake3:<64 hex>`).
pub(crate) fn verify_content_digest(bytes: &[u8], expected: &str) -> Result<bool, String> {
    if let Some(hex) = expected.strip_prefix("sha256:") {
        if !is_hex_64(hex) {
            return Err(format!("malformed sha256 digest '{expected}'"));
        }
        return Ok(sha256_prefixed(bytes) == expected);
    }
    if let Some(hex) = expected.strip_prefix("blake3:") {
        if !is_hex_64(hex) {
            return Err(format!("malformed blake3 digest '{expected}'"));
        }
        return Ok(blake3_prefixed(bytes) == expected);
    }
    Err(format!(
        "unsupported content digest algorithm in '{expected}' (expected 'sha256:' or 'blake3:')"
    ))
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Normalizes a verified specification path into a relative POSIX key for `VerifyReport.digests`.
pub(crate) fn relative_digest_key(spec_path: &Path) -> String {
    let rel = if spec_path.is_relative() {
        spec_path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir()
        && let Ok(stripped) = spec_path.strip_prefix(&cwd)
    {
        stripped.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir()
        && let Ok(cwd_canon) = std::fs::canonicalize(&cwd)
        && let Ok(spec_canon) = std::fs::canonicalize(spec_path)
        && let Ok(stripped) = spec_canon.strip_prefix(&cwd_canon)
    {
        stripped.to_path_buf()
    } else if let Some(ws) = spec_path
        .parent()
        .and_then(crate::manifest::find_workspace_root)
        && let Ok(stripped) = spec_path.strip_prefix(&ws)
    {
        stripped.to_path_buf()
    } else {
        spec_path
            .file_name()
            .map_or_else(|| spec_path.to_path_buf(), PathBuf::from)
    };
    let s = rel.to_string_lossy().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

/// Extracts `## Permissions` and `## Imports` from a foreign-profile specification without
/// rejecting foreign profile sections or profile-specific capability tokens.
pub(crate) fn parse_foreign_spec_meta(text: &str) -> Result<ForeignSpecMeta, String> {
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut section = String::new();
    let mut mode: Option<PermissionMode> = None;
    let mut caps = Vec::new();
    let mut denied = Vec::new();
    let mut imports = Vec::new();
    let mut in_fence = false;
    let mut fence_char = '`';
    let mut fence_len = 0usize;

    for (idx, raw) in clean.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = raw.trim();
        if in_fence {
            if !stripped.is_empty()
                && stripped.chars().all(|c| c == fence_char)
                && stripped.len() >= fence_len
            {
                in_fence = false;
            }
            continue;
        }
        if let Some((ch, len, _)) = detect_fence_open(stripped) {
            fence_char = ch;
            fence_len = len;
            in_fence = true;
            continue;
        }
        if let Some(heading) = stripped.strip_prefix("## ") {
            section = heading.trim().to_ascii_lowercase();
            continue;
        }
        if stripped.starts_with("# ") {
            section.clear();
            continue;
        }
        match section.as_str() {
            "permissions" => parse_foreign_perm_line(stripped, &mut mode, &mut caps, &mut denied)?,
            "imports" if stripped.starts_with("- ") => {
                let imp = parse_import_bullet(stripped, line_no)?;
                imports.push(imp);
            }
            _ => {}
        }
    }

    Ok(ForeignSpecMeta {
        permissions: SpecPermissions {
            mode: mode.unwrap_or(PermissionMode::Unspecified),
            capabilities: caps,
            denied,
        },
        imports,
    })
}

fn parse_foreign_perm_line(
    stripped: &str,
    mode: &mut Option<PermissionMode>,
    caps: &mut Vec<String>,
    denied: &mut Vec<String>,
) -> Result<(), String> {
    let Some(body) = stripped.strip_prefix("- ").map(str::trim) else {
        return Ok(());
    };
    let prefixes = [
        ("Only:", PermissionMode::Only),
        ("Allow:", PermissionMode::Allow),
        ("Deny:", PermissionMode::Deny),
    ];
    for (prefix, directive_mode) in prefixes {
        if let Some(raw_val) = body.strip_prefix(prefix) {
            let parsed: Vec<String> = raw_val
                .split(',')
                .map(|p| p.trim().trim_matches('`').trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if parsed.is_empty() {
                return Err("foreign spec permission directive has empty capability list".into());
            }
            match directive_mode {
                PermissionMode::Only => {
                    if *mode == Some(PermissionMode::Only) || *mode == Some(PermissionMode::Allow) {
                        return Err("conflicting permission directives in foreign spec".into());
                    }
                    *mode = Some(PermissionMode::Only);
                    caps.extend(parsed);
                }
                PermissionMode::Allow => {
                    if *mode == Some(PermissionMode::Only) {
                        return Err("conflicting permission directives in foreign spec".into());
                    }
                    *mode = Some(PermissionMode::Allow);
                    caps.extend(parsed);
                }
                PermissionMode::Deny => {
                    denied.extend(parsed);
                    if mode.is_none() {
                        *mode = Some(PermissionMode::Deny);
                    }
                }
                PermissionMode::Unspecified => {}
            }
            return Ok(());
        }
    }
    Ok(())
}
