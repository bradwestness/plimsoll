//! Pure directive parsers for `## Permissions`, `## Limits`, `## Implements`, and `## Imports`.

use std::collections::BTreeMap;

use crate::spec::model::{
    OverflowMode, PanicMode, PermissionMode, PointerWidth, SpecImplements, SpecImport, SpecLimits,
    SpecPermissions,
};
use crate::spec::syntax::{is_safe_relative_path, is_valid_ident, unwrap_backticks};

/// Canonical capability tokens defined by VerifiedMark Core `v0.4` §4.2 and Rust Profile `v0.4` §4.1.
pub const CANONICAL_CAPABILITIES: &[&str] = &[
    "pure", "alloc", "io", "clock", "rng", "async", "fs", "http", "db", "net", "proc", "unsafe",
    "env", "process", "threads",
];

/// Returns `true` if `cap` (case-insensitive) is a canonical `verifiedmark-rust/0.2` capability token.
pub fn is_canonical_capability(cap: &str) -> bool {
    CANONICAL_CAPABILITIES.contains(&cap.trim().to_ascii_lowercase().as_str())
}

/// Mutable state accumulated while parsing `## Permissions`.
#[derive(Debug, Default)]
pub struct PermissionState {
    /// Active mode.
    pub mode: Option<PermissionMode>,
    /// Allowed capability tokens.
    pub caps: Vec<String>,
    /// Explicitly denied tokens.
    pub denied: Vec<String>,
}

impl PermissionState {
    /// Finalizes accumulated permissions into a [`SpecPermissions`].
    pub fn to_spec(&self) -> SpecPermissions {
        SpecPermissions {
            mode: self.mode.unwrap_or(PermissionMode::Unspecified),
            capabilities: self.caps.clone(),
            denied: self.denied.clone(),
        }
    }
}

/// Parses one bullet line under `## Permissions` (`Only:`, `Allow:`, `Deny:` only in v0.2).
pub fn parse_permissions_line(state: &mut PermissionState, stripped: &str) -> Result<(), String> {
    let Some(body) = stripped.strip_prefix("- ").map(str::trim) else {
        return Ok(());
    };
    let prefixes = [
        ("Only:", PermissionMode::Only),
        ("Allow:", PermissionMode::Allow),
        ("Deny:", PermissionMode::Deny),
    ];
    for (prefix, mode) in prefixes {
        if let Some(raw_val) = body.strip_prefix(prefix) {
            let caps = parse_capability_list(raw_val, "'## Permissions'")?;
            if caps.is_empty() {
                return Err("permission directive must declare at least one capability".to_string());
            }
            match mode {
                PermissionMode::Only => {
                    if state.mode == Some(PermissionMode::Only) {
                        return Err("duplicate '- Only:' permission directive".to_string());
                    }
                    if state.mode == Some(PermissionMode::Allow) {
                        return Err(
                            "cannot mix '- Only:' and '- Allow:' permission directives".to_string()
                        );
                    }
                    state.mode = Some(PermissionMode::Only);
                    state.caps.extend(caps);
                }
                PermissionMode::Allow => {
                    if state.mode == Some(PermissionMode::Only) {
                        return Err(
                            "cannot mix '- Only:' and '- Allow:' permission directives".to_string()
                        );
                    }
                    state.mode = Some(PermissionMode::Allow);
                    state.caps.extend(caps);
                }
                PermissionMode::Deny => {
                    state.denied.extend(caps);
                    if state.mode.is_none() {
                        state.mode = Some(PermissionMode::Deny);
                    }
                }
                PermissionMode::Unspecified => {}
            }
            return Ok(());
        }
    }
    Err(format!(
        "unrecognized permission directive '- {body}'; expected '- Only:', '- Allow:', or '- Deny:'"
    ))
}

fn parse_capability_list(raw_val: &str, context: &str) -> Result<Vec<String>, String> {
    let mut caps = Vec::new();
    for part in raw_val.split(',') {
        let token = part.trim().trim_matches('`').trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if !is_canonical_capability(&token) {
            return Err(format!(
                "unknown or removed capability '{token}' in {context}"
            ));
        }
        caps.push(token);
    }
    Ok(caps)
}

/// Mutable state accumulated while parsing `## Limits`.
#[derive(Debug)]
pub struct LimitsState {
    /// Overflow mode (default `Checked`).
    pub overflow: OverflowMode,
    /// Explicit overflow flag for duplicate rejection.
    pub has_overflow: bool,
    /// Panic mode (default `Forbid`).
    pub panic: PanicMode,
    /// Explicit panic flag for duplicate rejection.
    pub has_panic: bool,
    /// Pointer width (default `Bits64`).
    pub pointer_width: PointerWidth,
    /// Explicit pointer width flag for duplicate rejection.
    pub has_pointer_width: bool,
    /// Extra directives.
    pub directives: BTreeMap<String, String>,
}

impl Default for LimitsState {
    fn default() -> Self {
        Self {
            overflow: OverflowMode::Checked,
            has_overflow: false,
            panic: PanicMode::Forbid,
            has_panic: false,
            pointer_width: PointerWidth::Bits64,
            has_pointer_width: false,
            directives: BTreeMap::new(),
        }
    }
}

impl LimitsState {
    /// Finalizes accumulated limits into a [`SpecLimits`].
    pub fn to_spec(&self) -> SpecLimits {
        SpecLimits {
            overflow: self.overflow,
            overflow_explicit: self.has_overflow,
            panic: self.panic,
            panic_explicit: self.has_panic,
            pointer_width: self.pointer_width,
            pointer_width_explicit: self.has_pointer_width,
            directives: self.directives.clone(),
        }
    }
}

/// Parses one bullet line under `## Limits` (strict v0.2 canonical keys and values).
pub fn parse_limits_line(state: &mut LimitsState, stripped: &str) -> Result<(), String> {
    let Some(body) = stripped.strip_prefix("- ") else {
        return Ok(());
    };
    let Some((key, val)) = body.split_once(':') else {
        return Err(format!("malformed '## Limits' bullet '- {body}'"));
    };
    let key_trim = key.trim();
    let clean_val = val.trim().trim_matches('`').trim();
    match key_trim.to_ascii_lowercase().as_str() {
        "overflow" => {
            if state.has_overflow {
                return Err("duplicate '- Overflow:' directive in '## Limits'".to_string());
            }
            state.overflow = match clean_val.to_ascii_lowercase().as_str() {
                "checked" => OverflowMode::Checked,
                "unbounded" => OverflowMode::Unbounded,
                "bv" => OverflowMode::Bv,
                _ => {
                    return Err(format!(
                        "invalid overflow mode '{clean_val}'; expected 'checked', 'unbounded', or 'bv'"
                    ));
                }
            };
            state.has_overflow = true;
        }
        "smt mode" | "arithmetic" => {
            return Err(format!(
                "removed '## Limits' directive '- {key_trim}:'; use '- Overflow:'"
            ));
        }
        "panic" => {
            if state.has_panic {
                return Err("duplicate '- Panic:' directive in '## Limits'".to_string());
            }
            let norm = clean_val.to_ascii_lowercase();
            state.panic = match norm.as_str() {
                "forbid" => PanicMode::Forbid,
                "allow" => PanicMode::Allow,
                _ => {
                    return Err(format!(
                        "invalid panic mode '{clean_val}'; expected 'forbid' or 'allow'"
                    ));
                }
            };
            state.has_panic = true;
            state.directives.insert("Panic".to_string(), norm);
        }
        "panics" => {
            return Err("removed '## Limits' directive '- Panics:'; use '- Panic:'".to_string());
        }
        "pointer width" => {
            if state.has_pointer_width {
                return Err("duplicate '- Pointer width:' directive in '## Limits'".to_string());
            }
            let norm = clean_val.to_ascii_lowercase();
            state.pointer_width = match norm.as_str() {
                "64" => PointerWidth::Bits64,
                "32" => PointerWidth::Bits32,
                "portable" => PointerWidth::Portable,
                _ => {
                    return Err(format!(
                        "invalid pointer width '{clean_val}'; expected 64, 32, or portable"
                    ));
                }
            };
            state.has_pointer_width = true;
            state.directives.insert("Pointer width".to_string(), norm);
        }
        "pointer_width" => {
            return Err(
                "removed '## Limits' directive '- pointer_width:'; use '- Pointer width:'"
                    .to_string(),
            );
        }
        _ => {
            state
                .directives
                .insert(key_trim.to_string(), clean_val.to_string());
        }
    }
    Ok(())
}

/// Parses a `## Implements` bullet (``- `Type` : `iface` `` or ``- `iface` ``).
pub fn parse_implements_bullet(stripped: &str, line: usize) -> Result<SpecImplements, String> {
    let body = stripped
        .strip_prefix("- ")
        .ok_or_else(|| format!("malformed '## Implements' declaration '{stripped}'"))?
        .trim();
    if let Some((first, rest)) = take_leading_backticks(body) {
        let rest_trim = rest.trim();
        if rest_trim.is_empty() {
            if first.trim().is_empty() {
                return Err(format!(
                    "malformed '## Implements' declaration '{stripped}'"
                ));
            }
            return Ok(SpecImplements {
                target: None,
                interface: first.trim().to_string(),
                line,
            });
        }
        let Some(after_colon) = rest_trim.strip_prefix(':').filter(|s| !s.starts_with(':')) else {
            return Err(format!(
                "malformed '## Implements' declaration '{stripped}' (expected `` `Type` : `iface` `` or `` `iface` ``)"
            ));
        };
        let iface = unwrap_backticks(after_colon).unwrap_or_else(|| after_colon.trim());
        if first.trim().is_empty() || iface.is_empty() {
            return Err(format!(
                "malformed '## Implements' declaration '{stripped}'"
            ));
        }
        return Ok(SpecImplements {
            target: Some(first.trim().to_string()),
            interface: iface.to_string(),
            line,
        });
    }
    Err(format!(
        "malformed '## Implements' declaration '{stripped}' (expected backtick-quoted target/interface)"
    ))
}

/// Parses a `## Imports` bullet (``- `alias` from `path` `` or ``- `path` (allow: `...`)``).
pub fn parse_import_bullet(stripped: &str, line: usize) -> Result<SpecImport, String> {
    let body = stripped
        .strip_prefix("- ")
        .ok_or_else(|| format!("malformed '## Imports' declaration '{stripped}'"))?
        .trim();

    let (head, allow) = split_import_allow_clause(body)?;
    let head = head.trim();

    let (first, rest) = take_leading_backticks(head).ok_or_else(|| {
        format!(
            "malformed '## Imports' declaration '{stripped}' (expected `` `alias` from `path` `` or `` `path` ``)"
        )
    })?;
    let rest_trim = rest.trim();

    let (alias, raw_path) = if rest_trim.is_empty() {
        (None, first)
    } else if let Some(after_from) = rest_trim.strip_prefix("from")
        && after_from.starts_with(char::is_whitespace)
    {
        if !is_valid_ident(first.trim()) {
            return Err(format!(
                "invalid import alias '{}' in '{stripped}'",
                first.trim()
            ));
        }
        let path_inner = unwrap_backticks(after_from).ok_or_else(|| {
            format!("malformed '## Imports' path in '{stripped}' (must be backtick-quoted)")
        })?;
        (Some(first.trim().to_string()), path_inner)
    } else {
        return Err(format!(
            "malformed '## Imports' declaration '{stripped}' (expected `from` or end of line)"
        ));
    };

    if !is_safe_relative_path(raw_path, true) {
        return Err(format!("unsafe import path '{raw_path}' in '## Imports'"));
    }

    Ok(SpecImport {
        alias,
        path: raw_path.to_string(),
        allow,
        line,
    })
}

fn split_import_allow_clause(body: &str) -> Result<(&str, Vec<String>), String> {
    if !body.ends_with(')') {
        return Ok((body, Vec::new()));
    }
    let Some(open) = body.rfind('(') else {
        return Err(format!("malformed '## Imports' clause '{body}'"));
    };
    let head = &body[..open];
    let inner = body[open + 1..body.len() - 1].trim();
    let Some(raw_caps) = inner
        .strip_prefix("allow:")
        .or_else(|| inner.strip_prefix("Allow:"))
    else {
        return Err(format!(
            "unsupported '## Imports' modifier '({inner})'; expected '(allow: <caps>)'"
        ));
    };
    let caps = parse_capability_list(raw_caps, "'## Imports'")?;
    if caps.is_empty() {
        return Err("'## Imports' '(allow: ...)' must declare at least one capability".to_string());
    }
    Ok((head, caps))
}

/// Parses a single bullet under `## Expect Failure` (`- Stage:` or `- Contains:`).
pub fn parse_expect_failure_line(
    stripped: &str,
    stage: &mut Option<String>,
    contains: &mut Option<String>,
) -> Result<(), String> {
    let Some((key, val)) = stripped.strip_prefix("- ").and_then(|s| s.split_once(':')) else {
        return Ok(());
    };
    let clean = unwrap_backticks(val)
        .unwrap_or_else(|| val.trim())
        .to_string();
    match key.trim().to_ascii_lowercase().as_str() {
        "stage" if crate::spec::report::is_canonical_stage(&clean) => *stage = Some(clean),
        "stage" => return Err(format!("invalid '## Expect Failure' stage '{clean}'")),
        "contains" => *contains = Some(clean),
        other => {
            return Err(format!(
                "unrecognized '## Expect Failure' directive '- {other}:'"
            ));
        }
    }
    Ok(())
}

fn take_leading_backticks(s: &str) -> Option<(&str, &str)> {
    let after_open = s.strip_prefix('`')?;
    let close = after_open.find('`')?;
    Some((&after_open[..close], &after_open[close + 1..]))
}
