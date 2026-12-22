//! VerifiedMark Core `v0.3` parse-time syntax validators (`#43`, `#45`, `#67`, `#68`, `#70`).

use std::collections::{BTreeMap, BTreeSet};

use crate::runner::literals::parse_quoted_literal;
use crate::spec::model::{
    SpecConstant, SpecFunction, SpecFuzz, SpecSequenceParticipant, SpecSimulateBinding,
    SpecSimulateItem,
};
use crate::spec::syntax::{is_valid_ident, split_top_level_commas, unwrap_backticks};

const STANDARD_HTTP_METHODS: &[&str] =
    &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Returns `true` if any standard generator in `fuzz` has distinct lower and upper bounds
/// after substituting declared `## Constants` (`SPEC.md` §8.4, `#43`).
pub fn fuzz_has_distinct_endpoints(fuzz: &SpecFuzz, constants: &[SpecConstant]) -> bool {
    let const_map: BTreeMap<&str, &str> = constants
        .iter()
        .map(|c| (c.name.as_str(), c.raw_value.as_str()))
        .collect();
    for generator in fuzz.generators.values() {
        let trimmed = generator.trim();
        let Some(open) = trimmed.find('(') else {
            continue;
        };
        if !trimmed.ends_with(')') {
            continue;
        }
        let kind = trimmed[..open].trim();
        if !matches!(
            kind,
            "int"
                | "bytes"
                | "ascii"
                | "buf"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "usize"
        ) {
            continue;
        }
        let inner = &trimmed[open + 1..trimmed.len() - 1];
        for bounds in split_top_level_commas(inner) {
            let Some((first, last)) = bounds.split_once("..=") else {
                continue;
            };
            if let (Some(lo), Some(hi)) = (
                parse_fuzz_bound_i128(first, &const_map),
                parse_fuzz_bound_i128(last, &const_map),
            ) && lo != hi
            {
                return true;
            }
        }
    }
    false
}

/// Resolves a Fuzz range endpoint literal or `## Constants` reference into an `i128`.
pub fn parse_fuzz_bound_i128(raw: &str, constants: &BTreeMap<&str, &str>) -> Option<i128> {
    let token = raw.trim();
    let resolved = constants.get(token).copied().unwrap_or(token).trim();
    let cleaned = resolved.replace(['_', ','], "");
    if let Some(neg) = cleaned.strip_prefix('-') {
        let rest = neg.trim();
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            return i128::from_str_radix(hex, 16)
                .ok()
                .and_then(i128::checked_neg);
        }
        return rest.parse::<i128>().ok().and_then(i128::checked_neg);
    }
    let pos = cleaned.strip_prefix('+').unwrap_or(&cleaned).trim();
    if let Some(hex) = pos.strip_prefix("0x").or_else(|| pos.strip_prefix("0X")) {
        return i128::from_str_radix(hex, 16).ok();
    }
    pos.parse::<i128>().ok()
}

/// Parses an immutable `let <ident> = <expr>` binding inside `#### Simulate` (`SPEC.md` §8.5, `#70`).
pub fn parse_simulate_let(expr: &str, line: usize) -> Result<Option<SpecSimulateBinding>, String> {
    let stripped = expr.trim();
    let Some(rest) = stripped.strip_prefix("let") else {
        return Ok(None);
    };
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return Ok(None);
    }
    let after_let = rest.trim();
    let Some((raw_name, raw_rhs)) = after_let.split_once('=') else {
        return Err(format!("malformed Simulate 'let' binding '{stripped}'"));
    };
    let name = raw_name.trim();
    let rhs = raw_rhs.trim();
    if !is_valid_ident(name) {
        return Err(format!("malformed Simulate 'let' binding '{stripped}'"));
    }
    if name.eq_ignore_ascii_case("result") {
        return Err("Simulate 'let' binding must not use reserved name 'result'".to_string());
    }
    if rhs.is_empty() {
        return Err(format!(
            "Simulate 'let' binding '{name}' requires an initializer expression"
        ));
    }
    Ok(Some(SpecSimulateBinding {
        name: name.to_string(),
        expression: rhs.to_string(),
        line,
    }))
}

/// Parses a single bullet line inside a `#### Simulate` subsection (`SPEC.md` §8.5).
pub fn parse_simulate_line(
    func: &mut SpecFunction,
    stripped: &str,
    line_no: usize,
) -> Option<String> {
    let body = stripped.strip_prefix("- ").map(str::trim)?;
    let sim = func.simulate.last_mut()?;
    if let Some(rest) = body.strip_prefix("Given ") {
        if !sim.properties.is_empty() || !sim.bindings.is_empty() {
            return Some(
                "Simulate '- Given' directives must appear before bindings and property bullets"
                    .to_string(),
            );
        }
        let Some(expr) = unwrap_backticks(rest) else {
            return Some("Simulate '- Given' directive must be backtick-delimited".to_string());
        };
        let trimmed = expr.trim();
        if trimmed
            .strip_prefix("seed")
            .is_some_and(|after| after.trim_start().starts_with('='))
        {
            return Some(
                "Simulate '- Given' must not declare 'seed = ...'; seed range is controlled by the Simulate header"
                    .to_string(),
            );
        }
        sim.given.push(expr.to_string());
        return None;
    }
    if body.starts_with("Fault ") {
        return Some("'- Fault' directive is not supported by verifiedmark-rust/0.5".to_string());
    }
    let Some(prop) = unwrap_backticks(body) else {
        return Some("Simulate property bullet must be backtick-delimited".to_string());
    };
    match parse_simulate_let(prop, line_no) {
        Ok(Some(binding)) => {
            if sim.bindings.iter().any(|b| b.name == binding.name) {
                return Some(format!(
                    "duplicate Simulate 'let' binding '{}'",
                    binding.name
                ));
            }
            sim.bindings.push(binding.clone());
            sim.items.push(SpecSimulateItem::Binding(binding));
        }
        Ok(None) => {
            sim.properties.push(prop.to_string());
            sim.items.push(SpecSimulateItem::Property(prop.to_string()));
        }
        Err(msg) => return Some(msg),
    }
    None
}

/// Validates Core `v0.4` `#### Case:` binding keys (`SPEC.md` §8.2, `#95`):
/// rejects mixing bare `returns` with `returns.<field>`, malformed field paths, and unknown
/// `after <param>[.<field>]` parameter names at parse time.
pub fn validate_case_binding_key(
    func: &SpecFunction,
    existing: &BTreeMap<String, String>,
    key: &str,
) -> Result<(), String> {
    if key == "returns" {
        if existing.keys().any(|k| k.starts_with("returns.")) {
            return Err(
                "cannot mix 'returns' and 'returns.<field>' in the same '#### Case:' block"
                    .to_string(),
            );
        }
        return Ok(());
    }
    if let Some(field_path) = key.strip_prefix("returns.") {
        if existing.contains_key("returns") {
            return Err(
                "cannot mix 'returns' and 'returns.<field>' in the same '#### Case:' block"
                    .to_string(),
            );
        }
        if field_path.is_empty() || !field_path.split('.').all(is_valid_ident) {
            return Err(format!(
                "invalid field path '{key}' in '#### Case:' binding"
            ));
        }
        return Ok(());
    }
    if let Some(rest) = key.strip_prefix("after ") {
        let target = rest.trim();
        let parts: Vec<&str> = target.split('.').collect();
        if parts.is_empty() || !parts.iter().all(|p| is_valid_ident(p)) {
            return Err(format!(
                "invalid post-call assertion target '{key}' in '#### Case:' binding"
            ));
        }
        let param_name = parts[0];
        if !func.parameters.iter().any(|p| p.name == param_name) {
            return Err(format!(
                "unknown parameter '{param_name}' in '#### Case:' binding '{key}'"
            ));
        }
    }
    Ok(())
}

/// Validates Core `v0.3`/`v0.4` scenario `- Then` HTTP request-count (`#67`), `fails with` (`#68`),
/// `proc` call-count (`#96`), and inbound `http response status` (`#96`) clauses at parse time.
pub fn validate_scenario_then_clause(expr: &str) -> Option<String> {
    let stripped = expr.trim();
    if stripped == "fails" || stripped.starts_with("fails ") || stripped.starts_with("fails\t") {
        return validate_fails_with(stripped).err();
    }
    if let Some(rest) = stripped.strip_prefix("http response status ") {
        return validate_http_response_status(stripped, rest).err();
    }
    if stripped.starts_with("proc ") && stripped.contains(" times") {
        return validate_proc_called_count(stripped).err();
    }
    if stripped.starts_with("http ") && stripped.contains(" times") {
        return validate_http_called_count(stripped).err();
    }
    None
}

fn validate_http_response_status(full: &str, rest: &str) -> Result<u16, String> {
    let err = || {
        format!(
            "invalid HTTP response status assertion '{full}'; expected 'http response status == <100..=599>'"
        )
    };
    let rhs = rest.trim_start().strip_prefix("==").ok_or_else(err)?.trim();
    if rhs.is_empty() || !rhs.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    let code: u16 = rhs.parse().map_err(|_| err())?;
    if !(100..=599).contains(&code) {
        return Err(err());
    }
    Ok(code)
}

fn validate_proc_called_count(stripped: &str) -> Result<usize, String> {
    let err = || {
        format!(
            "malformed proc call-count assertion '{stripped}'; expected 'proc \"<cmd>\" ... was called <N> times [in last call]' with non-negative integer N"
        )
    };
    let idx = stripped.find(" was called ").ok_or_else(err)?;
    if idx < 5 {
        return Err(err());
    }
    let tail = stripped[idx + " was called ".len()..].trim();
    let count_tok = if let Some(prefix) = tail.strip_suffix(" times in last call") {
        prefix.trim()
    } else if let Some(prefix) = tail.strip_suffix(" times") {
        prefix.trim()
    } else {
        return Err(err());
    };
    if count_tok.is_empty() || !count_tok.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    count_tok.parse().map_err(|_| err())
}

/// Parses and validates `fails with "<fault>"` or `fails with '<fault>'` (`SPEC.md` §8.3, `#68`).
pub fn validate_fails_with(stripped: &str) -> Result<String, String> {
    let err = || {
        format!(
            "malformed scenario failure assertion '{stripped}'; expected 'fails with \"<fault>\"'"
        )
    };
    let after_fails = stripped.strip_prefix("fails").ok_or_else(err)?;
    let after_ws = after_fails.trim_start();
    if after_ws.len() == after_fails.len() {
        return Err(err());
    }
    let after_with = after_ws.strip_prefix("with").ok_or_else(err)?;
    let after_with_ws = after_with.trim_start();
    if after_with_ws.len() == after_with.len() {
        return Err(err());
    }
    let (bytes, is_bytes, rest) = parse_quoted_literal(after_with_ws).map_err(|_| err())?;
    if is_bytes || !rest.trim().is_empty() {
        return Err(err());
    }
    let fault = String::from_utf8(bytes).map_err(|_| err())?;
    if fault.is_empty() {
        return Err(err());
    }
    Ok(fault)
}

/// Parses and validates `http <METHOD> "<url>" was called <N> times [in last call]` (`#67`).
///
/// Returns `(method, url, count, in_last_call)`.
pub fn validate_http_called_count(stripped: &str) -> Result<(String, String, usize, bool), String> {
    let err = || {
        format!(
            "malformed HTTP request-count assertion '{stripped}'; expected 'http <METHOD> \"<url>\" was called <N> times [in last call]' with non-negative integer N"
        )
    };
    let after_http = stripped.strip_prefix("http ").ok_or_else(err)?.trim_start();
    let split = after_http.find(char::is_whitespace).ok_or_else(err)?;
    let method = after_http[..split].to_ascii_uppercase();
    if !STANDARD_HTTP_METHODS.contains(&method.as_str()) {
        return Err(err());
    }
    let (url_bytes, is_bytes, tail) =
        parse_quoted_literal(&after_http[split..]).map_err(|_| err())?;
    if is_bytes {
        return Err(err());
    }
    let url = String::from_utf8(url_bytes).map_err(|_| err())?;
    if url.is_empty() {
        return Err(err());
    }
    let t = tail.trim();
    let after_called = t.strip_prefix("was called").ok_or_else(err)?;
    if !after_called.starts_with(char::is_whitespace) {
        return Err(err());
    }
    let tokens: Vec<&str> = after_called.split_whitespace().collect();
    let (count_tok, in_last_call) = match tokens.as_slice() {
        [n, "times"] => (*n, false),
        [n, "times", "in", "last", "call"] => (*n, true),
        _ => return Err(err()),
    };
    if count_tok.is_empty() || !count_tok.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    let count: usize = count_tok.parse().map_err(|_| err())?;
    Ok((method, url, count, in_last_call))
}

/// Parses `participant <Alias> [as <target>]` and `actor <Alias> [as <target>]` lines from a
/// Mermaid `sequenceDiagram`, rejecting malformed declarations and duplicate aliases (`#45`).
pub fn parse_sequence_participants(mermaid: &str) -> (Vec<SpecSequenceParticipant>, Vec<String>) {
    let mut participants = Vec::new();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for raw_line in mermaid.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("%%") {
            continue;
        }
        let Some(rest) = line
            .strip_prefix("participant ")
            .or_else(|| line.strip_prefix("actor "))
        else {
            continue;
        };
        let rest = rest.trim();
        let (alias, target) = if let Some((a, t)) = rest.split_once(" as ") {
            let a = a.trim();
            let t = t.trim();
            if !is_valid_ident(a) || t.is_empty() {
                errors.push(format!(
                    "malformed sequence participant declaration '{line}'"
                ));
                continue;
            }
            (a.to_string(), Some(t.to_string()))
        } else {
            if !is_valid_ident(rest) {
                errors.push(format!(
                    "malformed sequence participant declaration '{line}'"
                ));
                continue;
            }
            (rest.to_string(), None)
        };
        if !seen.insert(alias.clone()) {
            errors.push(format!("duplicate sequence participant alias '{alias}'"));
            continue;
        }
        participants.push(SpecSequenceParticipant { alias, target });
    }
    (participants, errors)
}
