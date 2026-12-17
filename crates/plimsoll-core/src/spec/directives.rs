//! Pure directive parsers for `## Permissions` and `## Limits` sections.

use std::collections::BTreeMap;

use crate::spec::model::{
    OverflowMode, PanicMode, PermissionMode, PointerWidth, SpecLimits, SpecPermissions,
};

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

/// Parses one bullet line under `## Permissions`.
pub fn parse_permissions_line(state: &mut PermissionState, stripped: &str) -> Result<(), String> {
    let Some(body) = stripped.strip_prefix("- ").map(str::trim) else {
        return Ok(());
    };
    let prefixes = [
        ("Only:", PermissionMode::Only),
        ("Allow:", PermissionMode::Allow),
        ("Allows:", PermissionMode::Allow),
        ("Deny:", PermissionMode::Deny),
        ("Denies:", PermissionMode::Deny),
        ("Forbid:", PermissionMode::Deny),
        ("Forbids:", PermissionMode::Deny),
    ];
    for (prefix, mode) in prefixes {
        if let Some(raw_val) = body.strip_prefix(prefix) {
            let caps: Vec<String> = raw_val
                .split(',')
                .map(|p| p.trim().trim_matches('`').trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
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
    Ok(())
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

/// Parses one bullet line under `## Limits`.
pub fn parse_limits_line(state: &mut LimitsState, stripped: &str) -> Result<(), String> {
    let Some(body) = stripped.strip_prefix("- ") else {
        return Ok(());
    };
    let Some((key, val)) = body.split_once(':') else {
        return Ok(());
    };
    let key_trim = key.trim();
    let clean_val = val.trim().trim_matches('`').trim();
    match key_trim.to_ascii_lowercase().as_str() {
        "overflow" | "smt mode" | "arithmetic" => {
            if state.has_overflow {
                return Err("duplicate '- Overflow:' directive in '## Limits'".to_string());
            }
            state.overflow = match clean_val.to_ascii_lowercase().as_str() {
                "checked" => OverflowMode::Checked,
                "unbounded" | "int" => OverflowMode::Unbounded,
                "bv" | "wrapping" => OverflowMode::Bv,
                "bv32" => OverflowMode::Bv32,
                "bv64" => OverflowMode::Bv64,
                _ => return Err(format!("invalid overflow mode '{clean_val}'")),
            };
            state.has_overflow = true;
        }
        "panic" | "panics" => {
            if state.has_panic {
                return Err("duplicate '- Panic:' directive in '## Limits'".to_string());
            }
            state.panic = match clean_val.to_ascii_lowercase().as_str() {
                "forbid" => PanicMode::Forbid,
                "allow" => PanicMode::Allow,
                _ => {
                    return Err(format!(
                        "invalid panic mode '{clean_val}'; expected 'forbid' or 'allow'"
                    ));
                }
            };
            state.has_panic = true;
        }
        "pointer width" | "pointer_width" => {
            if state.has_pointer_width {
                return Err("duplicate '- Pointer width:' directive in '## Limits'".to_string());
            }
            state.pointer_width = match clean_val.to_ascii_lowercase().as_str() {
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
        }
        _ => {
            state
                .directives
                .insert(key_trim.to_string(), clean_val.to_string());
        }
    }
    Ok(())
}
