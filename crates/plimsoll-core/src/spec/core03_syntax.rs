//! VerifiedMark Core `v0.3` parse-time syntax validators (`#43`, `#45`, `#67`, `#68`, `#70`).

use std::collections::{BTreeMap, BTreeSet};

use crate::runner::literals::parse_quoted_literal;
use crate::spec::model::{SpecConstant, SpecFuzz, SpecSequenceParticipant, SpecSimulateBinding};
use crate::spec::syntax::{is_valid_ident, split_top_level_commas};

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

/// Validates Core `v0.3` scenario `- Then` HTTP request-count (`#67`) and `fails with` (`#68`)
/// clauses at parse time.
pub fn validate_scenario_then_clause(expr: &str) -> Option<String> {
    let stripped = expr.trim();
    if stripped == "fails" || stripped.starts_with("fails ") || stripped.starts_with("fails\t") {
        return validate_fails_with(stripped).err();
    }
    if stripped.starts_with("http ") && stripped.contains(" times") {
        return validate_http_called_count(stripped).err();
    }
    None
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
