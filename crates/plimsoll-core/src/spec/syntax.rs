//! Pure lexical and single-line directive helpers for VerifiedMark `*.rs.v.md` specs.

use std::collections::BTreeMap;

use crate::spec::model::{
    SpecBinding, SpecConstant, SpecContract, SpecContractKind, SpecFuzz, SpecInvariant,
    SpecParameter, SpecSimulate,
};

const THEN_OPS: &[&str] = &["==", "!=", "<=", ">=", "<", ">"];

/// Unwraps a single backtick-quoted span (rejecting nested backticks).
pub fn unwrap_backticks(value: &str) -> Option<&str> {
    let s = value.trim();
    if s.len() >= 3 && s.starts_with('`') && s.ends_with('`') {
        let inner = &s[1..s.len() - 1];
        if !inner.contains('`') {
            return Some(inner);
        }
    }
    None
}

/// Checks if a string is a valid VerifiedMark identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Checks if a string is a valid function or `Type::method` name.
pub fn is_valid_fn_name(s: &str) -> bool {
    !s.is_empty() && s.split("::").all(is_valid_ident)
}

/// Detects opening of a Markdown fenced code block (backticks or tildes).
pub fn detect_fence_open(stripped: &str) -> Option<(char, usize, String)> {
    for ch in ['`', '~'] {
        let count = stripped.chars().take_while(|&c| c == ch).count();
        if count >= 3 {
            let info = stripped[count..].trim();
            if !info.contains(ch) {
                return Some((ch, count, info.to_string()));
            }
        }
    }
    None
}

/// Validates that an `@file("...")` fixture path is safe and relative.
pub fn is_safe_at_file_path(path: &str) -> bool {
    if path.is_empty() || path != path.trim() {
        return false;
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains(':') {
        return false;
    }
    if path.contains("..") {
        return false;
    }
    !path.chars().any(|c| (c as u32) < 32)
}

/// Finds all unsafe `@file("...")` paths appearing anywhere on a line.
pub fn find_unsafe_at_file_refs(line: &str) -> Vec<String> {
    let mut bad = Vec::new();
    let mut rest = line;
    while let Some(pos) = rest.find("@file(\"") {
        let after = &rest[pos + 7..];
        let Some(end) = after.find('"') else {
            break;
        };
        let candidate = &after[..end];
        if !is_safe_at_file_path(candidate) {
            bad.push(candidate.to_string());
        }
        rest = &after[end + 1..];
    }
    bad
}

/// Splits a GFM pipe table row while respecting quotes, backticks, and escapes.
pub fn split_table_row(line: &str) -> Vec<String> {
    let mut inner = line.trim();
    if let Some(s) = inner.strip_prefix('|') {
        inner = s;
    }
    if let Some(s) = inner.strip_suffix('|') {
        inner = s;
    }
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_ticks = false;
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && (in_quotes || !in_ticks) {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '`' && !in_quotes {
            in_ticks = !in_ticks;
            cur.push(ch);
        } else if ch == '"' && !in_ticks {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == '|' && !in_ticks && !in_quotes {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Returns `true` if `line` is a valid GFM table separator row (`| --- | --- |`).
pub fn is_table_separator(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
        return false;
    }
    let cells = split_table_row(trimmed);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let s = c.trim();
            let core = s.trim_start_matches(':').trim_end_matches(':');
            core.len() >= 3 && core.chars().all(|ch| ch == '-')
        })
}

/// Splits comma-separated items while respecting `(...)`, `<...>`, and `[...]` nesting.
pub fn split_top_level_commas(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth_paren: usize = 0;
    let mut depth_angle: usize = 0;
    let mut depth_bracket: usize = 0;
    for ch in text.chars() {
        match ch {
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            '<' => depth_angle += 1,
            '>' => depth_angle = depth_angle.saturating_sub(1),
            '[' => depth_bracket += 1,
            ']' => depth_bracket = depth_bracket.saturating_sub(1),
            ',' if depth_paren == 0 && depth_angle == 0 && depth_bracket == 0 => {
                parts.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    parts.push(cur);
    parts
}

/// Parses an H3 function signature (`fn_name(params) -> ret`).
pub fn parse_function_signature(
    sig: &str,
) -> Option<(String, Vec<SpecParameter>, String, Vec<String>)> {
    let inner = unwrap_backticks(sig)?;
    let open_idx = inner.find('(')?;
    let fn_name = inner[..open_idx].trim();
    if !is_valid_fn_name(fn_name) {
        return None;
    }
    let mut depth = 0usize;
    let mut close_idx = None;
    for (offset, ch) in inner[open_idx..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close_idx = Some(open_idx + offset);
                    break;
                }
            }
            _ => {}
        }
    }
    let close_idx = close_idx?;
    let params_raw = inner[open_idx + 1..close_idx].trim();
    let tail = inner[close_idx + 1..].trim();
    let ret_type = tail.strip_prefix("->")?.trim();
    if ret_type.is_empty() {
        return None;
    }

    let mut params = Vec::new();
    let mut errors = Vec::new();
    if !params_raw.is_empty() {
        for raw_param in split_top_level_commas(params_raw) {
            let part = raw_param.trim();
            if matches!(part, "self" | "&self" | "&mut self") {
                params.push(SpecParameter {
                    name: "self".to_string(),
                    ty: part.to_string(),
                });
                continue;
            }
            let Some((pname, ptype)) = part.split_once(':') else {
                errors.push(format!("malformed parameter '{part}' in '{fn_name}'"));
                continue;
            };
            let pname = pname.trim();
            let ptype = ptype.trim();
            if pname.is_empty() || ptype.is_empty() {
                errors.push(format!("malformed parameter '{part}' in '{fn_name}'"));
                continue;
            }
            if pname.eq_ignore_ascii_case("result") {
                errors.push("forbidden reserved parameter name 'result'".to_string());
            }
            params.push(SpecParameter {
                name: pname.to_string(),
                ty: ptype.to_string(),
            });
        }
    }
    Some((fn_name.to_string(), params, ret_type.to_string(), errors))
}

/// Parses a constant bullet (`NAME = VALUE`).
pub fn parse_constant_bullet(stripped: &str, line: usize) -> Result<SpecConstant, String> {
    let body = stripped.strip_prefix("- ").unwrap_or(stripped).trim();
    let Some(inner) = unwrap_backticks(body) else {
        return Err(format!("malformed constant declaration '{stripped}'"));
    };
    let Some((name, val)) = inner.split_once('=') else {
        return Err(format!("malformed constant declaration '{stripped}'"));
    };
    let name = name.trim();
    let val = val.trim();
    if !is_valid_ident(name) || val.is_empty() {
        return Err(format!("invalid constant identifier or value in '{inner}'"));
    }
    if name.eq_ignore_ascii_case("result") {
        return Err("forbidden reserved constant name 'result'".to_string());
    }
    Ok(SpecConstant {
        name: name.to_string(),
        raw_value: val.to_string(),
        line,
    })
}

/// Parses a structural invariant bullet (`TypeName`: `<expr>`).
pub fn parse_invariant_bullet(stripped: &str, line: usize) -> Result<SpecInvariant, String> {
    let body = stripped.strip_prefix("- ").unwrap_or(stripped).trim();
    let Some(after_open) = body.strip_prefix('`') else {
        return Err(format!("malformed invariant declaration '{stripped}'"));
    };
    let Some(close) = after_open.find('`') else {
        return Err(format!("malformed invariant declaration '{stripped}'"));
    };
    let type_name = after_open[..close].trim();
    let rest = after_open[close + 1..].trim();
    let expr = rest.strip_prefix(':').and_then(unwrap_backticks);
    if !is_valid_ident(type_name) {
        return Err(format!("malformed invariant declaration '{stripped}'"));
    }
    let Some(expr) = expr else {
        return Err(format!("malformed invariant declaration '{stripped}'"));
    };
    Ok(SpecInvariant {
        type_name: type_name.to_string(),
        expression: expr.to_string(),
        line,
    })
}

/// Parses an interface binding bullet (`iface` = `impl`).
pub fn parse_binding_bullet(stripped: &str, line: usize) -> Result<SpecBinding, String> {
    let body = stripped
        .strip_prefix("- ")
        .ok_or_else(|| format!("malformed binding declaration '{stripped}'"))?;
    let (left, right) = body.split_once('=').ok_or_else(|| {
        format!("malformed binding declaration '{stripped}' (expected `iface` = `impl`)")
    })?;
    let iface = unwrap_backticks(left).unwrap_or_else(|| left.trim());
    let imp = unwrap_backticks(right).unwrap_or_else(|| right.trim());
    if iface.is_empty() || imp.is_empty() {
        return Err(format!("malformed binding declaration '{stripped}'"));
    }
    Ok(SpecBinding {
        interface: iface.to_string(),
        implementation: imp.to_string(),
        line,
    })
}

/// Parses a `Fuzz (N runs, ...)` H4 heading.
pub fn parse_fuzz_heading(heading: &str) -> Result<SpecFuzz, String> {
    let rest = heading
        .strip_prefix("Fuzz")
        .map(str::trim)
        .and_then(|s| s.strip_prefix('('))
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| format!("malformed Fuzz heading '{heading}'"))?;
    let mut parts = split_top_level_commas(rest).into_iter();
    let first = parts
        .next()
        .ok_or_else(|| format!("malformed Fuzz heading '{heading}'"))?;
    let trimmed_first = first.trim();
    let runs_str = trimmed_first
        .strip_suffix("runs")
        .or_else(|| trimmed_first.strip_suffix("run"))
        .map(str::trim)
        .ok_or_else(|| format!("malformed Fuzz heading '{heading}'"))?;
    let runs: u32 = runs_str
        .parse()
        .map_err(|_| format!("invalid Fuzz run count in '{heading}'"))?;
    if !crate::limits::is_valid_fuzz_runs(u64::from(runs)) {
        return Err(format!("Fuzz runs '{runs}' must be in 1..=10000"));
    }
    let mut generators = BTreeMap::new();
    for entry in parts {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(format!(
                "malformed Fuzz generator entry '{trimmed}' in '{heading}'"
            ));
        };
        let key = unwrap_backticks(k).unwrap_or_else(|| k.trim());
        let val = v.trim();
        if !is_valid_ident(key) || val.is_empty() {
            return Err(format!("invalid Fuzz generator '{trimmed}' in '{heading}'"));
        }
        if generators
            .insert(key.to_string(), val.to_string())
            .is_some()
        {
            return Err(format!(
                "duplicate Fuzz generator variable '{key}' in '{heading}'"
            ));
        }
    }
    Ok(SpecFuzz {
        runs,
        generators,
        properties: Vec::new(),
    })
}

/// Parses a `Simulate (N seeds [, seed_start: M])` H4 heading.
pub fn parse_simulate_heading(heading: &str) -> Result<SpecSimulate, String> {
    let rest = heading
        .strip_prefix("Simulate")
        .map(str::trim)
        .and_then(|s| s.strip_prefix('('))
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| format!("malformed Simulate heading '{heading}'"))?;
    let mut parts = split_top_level_commas(rest).into_iter();
    let first = parts
        .next()
        .ok_or_else(|| format!("malformed Simulate heading '{heading}'"))?;
    let trimmed_first = first.trim();
    let seeds_str = trimmed_first
        .strip_suffix("seeds")
        .or_else(|| trimmed_first.strip_suffix("seed"))
        .map(str::trim)
        .ok_or_else(|| format!("malformed Simulate heading '{heading}'"))?;
    let seeds: u32 = seeds_str
        .parse()
        .map_err(|_| format!("invalid Simulate seed count in '{heading}'"))?;
    let mut seed_start = 1u64;
    if let Some(second) = parts.next() {
        let Some((k, v)) = second.split_once(':') else {
            return Err(format!(
                "malformed Simulate option '{second}' in '{heading}'"
            ));
        };
        if k.trim() != "seed_start" {
            return Err(format!(
                "unknown Simulate option '{}' in '{heading}'",
                k.trim()
            ));
        }
        seed_start = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid seed_start in '{heading}'"))?;
    }
    if parts.next().is_some() {
        return Err(format!(
            "unexpected extra option in Simulate heading '{heading}'"
        ));
    }
    if !crate::limits::is_valid_simulate_bounds(u64::from(seeds), seed_start) {
        return Err(format!(
            "Simulate bounds (seeds={seeds}, seed_start={seed_start}) are out of valid range"
        ));
    }
    Ok(SpecSimulate {
        seeds,
        seed_start,
        given: Vec::new(),
        properties: Vec::new(),
    })
}

/// Parses a BDD contract bullet (`Given`, `Returns`, `Then`, `When ..., returns ...`).
pub fn parse_contract_bullet(body: &str, line: usize) -> Option<SpecContract> {
    if let Some(rest) = body.strip_prefix("Given ") {
        let expr = unwrap_backticks(rest)?;
        return Some(SpecContract {
            kind: SpecContractKind::Given,
            condition: None,
            expression: expr.to_string(),
            line,
        });
    }
    if let Some(rest) = body.strip_prefix("Returns ") {
        let expr = unwrap_backticks(rest)?;
        return Some(SpecContract {
            kind: SpecContractKind::Returns,
            condition: None,
            expression: expr.to_string(),
            line,
        });
    }
    if let Some(rest) = body.strip_prefix("Then ") {
        let expr = unwrap_backticks(rest)?;
        let normalized = if THEN_OPS.iter().any(|op| expr.starts_with(op)) {
            format!("result {expr}")
        } else {
            expr.to_string()
        };
        return Some(SpecContract {
            kind: SpecContractKind::Returns,
            condition: None,
            expression: normalized,
            line,
        });
    }
    if let Some(rest) = body.strip_prefix("When ") {
        let after_tick = rest.trim_start().strip_prefix('`')?;
        let end_cond = after_tick.find('`')?;
        let cond = &after_tick[..end_cond];
        let tail = after_tick[end_cond + 1..].trim();
        let after_comma = tail.strip_prefix(',')?.trim();
        let post_raw = after_comma
            .strip_prefix("returns ")
            .or_else(|| after_comma.strip_prefix("then "))?;
        let post = unwrap_backticks(post_raw)?;
        return Some(SpecContract {
            kind: SpecContractKind::WhenReturns,
            condition: Some(cond.to_string()),
            expression: post.to_string(),
            line,
        });
    }
    None
}
