//! Parser for VerifiedMark Core §8.3 `#### Scenario:` `- Then` post-state assertions.

use crate::runner::literals::{
    emit_byte_slice_expr, parse_exact_bytes_literal, parse_quoted_literal,
    translate_core_expr_to_rust,
};
use crate::runner::scenario_ast::ThenStep;
use crate::spec::core03_syntax::{validate_fails_with, validate_http_called_count};

pub(crate) fn parse_then(
    expr: &str,
    last_call_return_ty: Option<&str>,
) -> Result<ThenStep, String> {
    if expr == "fails" || expr.starts_with("fails ") || expr.starts_with("fails\t") {
        if last_call_return_ty.is_none() {
            return Err(
                "'Then fails with ...' requires a preceding 'When <fn>(...)' step".to_string(),
            );
        }
        let fault = validate_fails_with(expr)?;
        return Ok(ThenStep::FailsWith { fault });
    }
    if let Some(rest) = expr.strip_prefix("returns") {
        let Some(ret_ty) = last_call_return_ty else {
            return Err(
                "'Then returns ...' requires a preceding 'When <fn>(...)' step".to_string(),
            );
        };
        let tail = rest.trim_start();
        if let Some(rhs) = tail.strip_prefix("==") {
            let is_bytes_ret = matches!(ret_ty, "&[u8]" | "Vec<u8>");
            let expected_rust = if is_bytes_ret && let Ok(bytes) = parse_exact_bytes_literal(rhs) {
                emit_byte_slice_expr(&bytes)
            } else {
                translate_core_expr_to_rust(rhs.trim())?
            };
            return Ok(ThenStep::ReturnsEq {
                expected_rust,
                is_bytes_return: is_bytes_ret,
            });
        }
        if let Some(rhs) = tail.strip_prefix("contains ") {
            return Ok(ThenStep::ReturnsContains {
                needle: parse_exact_bytes_literal(rhs)?,
            });
        }
        return Err(format!("unsupported 'returns' assertion '{expr}'"));
    }
    if let Some(rest) = expr.strip_prefix("stdout") {
        if last_call_return_ty.is_none() {
            return Err("'Then stdout ...' requires a preceding 'When <fn>(...)' step".to_string());
        }
        let tail = rest.trim_start();
        if let Some(rhs) = tail.strip_prefix("==") {
            return Ok(ThenStep::StdoutEq {
                expected: parse_exact_bytes_literal(rhs)?,
            });
        }
        if let Some(rhs) = tail.strip_prefix("contains ") {
            return Ok(ThenStep::StdoutContains {
                needle: parse_exact_bytes_literal(rhs)?,
            });
        }
        return Err(format!("unsupported 'stdout' assertion '{expr}'"));
    }
    if let Some(rest) = expr.strip_prefix("stderr") {
        if last_call_return_ty.is_none() {
            return Err("'Then stderr ...' requires a preceding 'When <fn>(...)' step".to_string());
        }
        let tail = rest.trim_start();
        if let Some(rhs) = tail.strip_prefix("==") {
            return Ok(ThenStep::StderrEq {
                expected: parse_exact_bytes_literal(rhs)?,
            });
        }
        if let Some(rhs) = tail.strip_prefix("contains ") {
            return Ok(ThenStep::StderrContains {
                needle: parse_exact_bytes_literal(rhs)?,
            });
        }
        return Err(format!("unsupported 'stderr' assertion '{expr}'"));
    }
    if let Some((key, rest)) = parse_bracket_store(expr, "db")? {
        if rest == "is absent" {
            return Ok(ThenStep::DbAbsent { key });
        }
        let rhs = rest
            .strip_prefix("==")
            .ok_or_else(|| format!("expected '== <bytes>' or 'is absent' in '{expr}'"))?;
        return Ok(ThenStep::DbEq {
            key,
            expected: parse_exact_bytes_literal(rhs)?,
        });
    }
    if let Some((path, rest)) = parse_bracket_store(expr, "fs")? {
        if rest == "is absent" {
            return Ok(ThenStep::FsAbsent { path });
        }
        let rhs = rest
            .strip_prefix("==")
            .ok_or_else(|| format!("expected '== <bytes>' or 'is absent' in '{expr}'"))?;
        return Ok(ThenStep::FsEq {
            path,
            expected: parse_exact_bytes_literal(rhs)?,
        });
    }
    if let Some(rest) = expr.strip_prefix("http ") {
        return parse_then_http(expr, rest, last_call_return_ty);
    }
    Err(format!("unsupported Then clause '{expr}'"))
}

fn parse_then_http(
    full_expr: &str,
    rest: &str,
    last_call_return_ty: Option<&str>,
) -> Result<ThenStep, String> {
    if full_expr.contains(" times") {
        let (method, url, expected_count, in_last_call) = validate_http_called_count(full_expr)?;
        if in_last_call {
            if last_call_return_ty.is_none() {
                return Err(
                    "'Then http ... was called <N> times in last call' requires a preceding 'When <fn>(...)' step"
                        .to_string(),
                );
            }
            return Ok(ThenStep::HttpCalledTimesInLastCall {
                method,
                url,
                expected_count,
            });
        }
        return Ok(ThenStep::HttpCalledTimes {
            method,
            url,
            expected_count,
        });
    }
    let (method, url, tail) = parse_http_method_url(rest)?;
    let t = tail.trim();
    if t == "was called" {
        return Ok(ThenStep::HttpCalled { method, url });
    }
    if t == "was not called" {
        return Ok(ThenStep::HttpNotCalled { method, url });
    }
    if let Some(body_raw) = t.strip_prefix("was called with ") {
        return Ok(ThenStep::HttpCalledWith {
            method,
            url,
            body: parse_exact_bytes_literal(body_raw)?,
        });
    }
    Err(format!("unsupported HTTP Then clause '{full_expr}'"))
}

pub(crate) fn parse_bracket_store<'a>(
    expr: &'a str,
    prefix: &str,
) -> Result<Option<(String, &'a str)>, String> {
    let Some(after_prefix) = expr.strip_prefix(prefix) else {
        return Ok(None);
    };
    let Some(after_bracket) = after_prefix.strip_prefix('[') else {
        return Ok(None);
    };
    let (key_bytes, is_bytes, after_lit) = parse_quoted_literal(after_bracket)?;
    if is_bytes {
        return Err(format!("{prefix}[...] key must be a UTF-8 string literal"));
    }
    let key = String::from_utf8(key_bytes)
        .map_err(|_| format!("{prefix}[...] key is not valid UTF-8"))?;
    let after_close = after_lit
        .trim_start()
        .strip_prefix(']')
        .ok_or_else(|| format!("missing ']' in '{expr}'"))?;
    Ok(Some((key, after_close.trim())))
}

pub(crate) fn parse_http_method_url(rest: &str) -> Result<(String, String, &str), String> {
    let trimmed = rest.trim_start();
    let split = trimmed
        .find(char::is_whitespace)
        .ok_or_else(|| format!("expected '<METHOD> \"<url>\"' in 'http {rest}'"))?;
    let method = trimmed[..split].to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!("invalid HTTP method '{method}' in 'http {rest}'"));
    }
    let (url_bytes, is_bytes, tail) = parse_quoted_literal(&trimmed[split..])?;
    if is_bytes {
        return Err("HTTP URL must be a UTF-8 string literal".to_string());
    }
    let url =
        String::from_utf8(url_bytes).map_err(|_| "HTTP URL is not valid UTF-8".to_string())?;
    Ok((method, url, tail))
}
