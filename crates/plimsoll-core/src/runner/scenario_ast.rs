//! Typed AST and validator for VerifiedMark Core §8.3 `#### Scenario:` clauses.

use std::collections::BTreeSet;

use crate::analyzer::ParsedModule;
use crate::runner::literals::{
    emit_byte_slice_expr, parse_exact_bytes_literal, parse_exact_utf8_literal,
    parse_quoted_literal, translate_core_expr_to_rust, validate_rfc3339_utc,
};
use crate::runner::scenario_call::parse_when;
use crate::spec::{SpecScenario, SpecScenarioStep};

/// Whether an injected host parameter expects `plimsoll::sim::SimHost` directly or a local trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostParamKind {
    /// Direct `SimHost` / `plimsoll::sim::SimHost` parameter.
    SimHost,
    /// Zero-dependency local host trait auto-bridged to `SimHost`.
    LocalTrait,
}

/// How a `When <fn>(...)` invocation passes the virtual `SimHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostInjection {
    /// Function does not take a host parameter.
    None,
    /// Prepend `&mut __host` (or trait adapter) before the explicit arguments.
    PrependMutRef(HostParamKind),
    /// Prepend `&__host` (or trait adapter) before the explicit arguments.
    PrependSharedRef(HostParamKind),
    /// Replace explicit first `host` argument with `&mut __host` (or trait adapter).
    ReplaceFirstMutRef(HostParamKind),
    /// Replace explicit first `host` argument with `&__host` (or trait adapter).
    ReplaceFirstSharedRef(HostParamKind),
}

/// Parsed `- Given` setup directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GivenStep {
    /// `db["<key>"] = <bytes>`
    DbPut {
        /// KV database key.
        key: String,
        /// Initial raw bytes.
        value: Vec<u8>,
    },
    /// `db["<key>"] is absent`
    DbAbsent {
        /// KV database key asserted absent.
        key: String,
    },
    /// `fs["<path>"] = <bytes>`
    FsWrite {
        /// Virtual filesystem path.
        path: String,
        /// Initial file contents.
        value: Vec<u8>,
    },
    /// `fs["<path>"] is absent`
    FsAbsent {
        /// Virtual filesystem path asserted absent.
        path: String,
    },
    /// `http <METHOD> "<url>" -> <status> <bytes>`
    HttpStub {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
        /// HTTP status code.
        status: u16,
        /// Response body bytes.
        body: Vec<u8>,
    },
    /// `http <METHOD> "<url>" -> timeout`
    HttpTimeout {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
    },
    /// `clock = "<rfc3339-utc>"`
    ClockRfc3339 {
        /// Validated RFC3339 UTC timestamp.
        timestamp: String,
    },
    /// `seed = <u64>`
    Seed {
        /// Deterministic RNG seed.
        seed: u64,
    },
}

/// Parsed `- When` execution step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhenStep {
    /// `advance_clock(<duration>)`
    AdvanceClock {
        /// Validated `<int>(ms|s|m|h)` duration string.
        duration: String,
    },
    /// `<fn>(arg1, ...)`
    Call {
        /// Exported function name.
        callee: String,
        /// Host parameter injection mode.
        inject_host: HostInjection,
        /// Emitted Rust argument expressions (excluding injected host).
        args: Vec<String>,
        /// Compact Rust return type string of the callee.
        return_type: String,
    },
}

/// Parsed `- Then` post-state assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThenStep {
    /// `returns == <val>`
    ReturnsEq {
        /// Emitted Rust expected-value expression.
        expected_rust: String,
        /// Whether the most recent callee returns bytes (`&[u8]` / `Vec<u8>`).
        is_bytes_return: bool,
    },
    /// `returns contains <bytes>`
    ReturnsContains {
        /// Substring/byte-slice needle.
        needle: Vec<u8>,
    },
    /// `stdout == <bytes>`
    StdoutEq {
        /// Exact expected UTF-8/byte stdout from the most recent `When` call.
        expected: Vec<u8>,
    },
    /// `stdout contains <bytes>`
    StdoutContains {
        /// Expected substring/byte needle in stdout from the most recent `When` call.
        needle: Vec<u8>,
    },
    /// `db["<key>"] == <bytes>`
    DbEq {
        /// KV database key.
        key: String,
        /// Expected bytes.
        expected: Vec<u8>,
    },
    /// `db["<key>"] is absent`
    DbAbsent {
        /// KV database key.
        key: String,
    },
    /// `fs["<path>"] == <bytes>`
    FsEq {
        /// Virtual filesystem path.
        path: String,
        /// Expected bytes.
        expected: Vec<u8>,
    },
    /// `fs["<path>"] is absent`
    FsAbsent {
        /// Virtual filesystem path.
        path: String,
    },
    /// `http <METHOD> "<url>" was called`
    HttpCalled {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
    },
    /// `http <METHOD> "<url>" was called with <bytes>`
    HttpCalledWith {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
        /// Exact expected request body bytes.
        body: Vec<u8>,
    },
    /// `http <METHOD> "<url>" was not called`
    HttpNotCalled {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
    },
}

/// A single validated step inside a `#### Scenario:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedScenarioStep {
    /// `- Given` setup step.
    Given(GivenStep),
    /// `- When` invocation step.
    When(WhenStep),
    /// `- Then` assertion step.
    Then(ThenStep),
}

/// Complete validated scenario ready for Rust harness codegen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedScenario {
    /// Scenario label from `#### Scenario: <label>`.
    pub label: String,
    /// Enclosing `###` function name.
    pub owner_fn: String,
    /// 1-based line number of the enclosing function.
    pub line: usize,
    /// Validated ordered steps.
    pub steps: Vec<ParsedScenarioStep>,
}

/// Parses and validates all steps of a `#### Scenario:` block against `module`.
pub fn parse_scenario(
    owner_fn: &str,
    line: usize,
    scenario: &SpecScenario,
    module: &ParsedModule,
    host_traits: &BTreeSet<String>,
) -> Result<ParsedScenario, String> {
    if scenario.steps.is_empty() {
        return Err(format!(
            "Scenario '{}' must contain at least one Given/When/Then step",
            scenario.label
        ));
    }
    let mut parsed_steps = Vec::with_capacity(scenario.steps.len());
    let mut last_call_return_ty: Option<String> = None;
    let mut seen_seed = false;

    for (idx, step) in scenario.steps.iter().enumerate() {
        let step_no = idx + 1;
        let parsed = parse_single_step(
            step,
            module,
            host_traits,
            &mut last_call_return_ty,
            &mut seen_seed,
        )
        .map_err(|e| format!("Scenario '{}' step #{step_no}: {e}", scenario.label))?;
        parsed_steps.push(parsed);
    }

    Ok(ParsedScenario {
        label: scenario.label.clone(),
        owner_fn: owner_fn.to_string(),
        line,
        steps: parsed_steps,
    })
}

fn parse_single_step(
    step: &SpecScenarioStep,
    module: &ParsedModule,
    host_traits: &BTreeSet<String>,
    last_call_return_ty: &mut Option<String>,
    seen_seed: &mut bool,
) -> Result<ParsedScenarioStep, String> {
    let expr = step.expression.trim();
    match step.kind.as_str() {
        "given" => {
            let g = parse_given(expr)?;
            if matches!(g, GivenStep::Seed { .. }) {
                if *seen_seed {
                    return Err("duplicate 'seed = ...' directive in Scenario".to_string());
                }
                *seen_seed = true;
            }
            Ok(ParsedScenarioStep::Given(g))
        }
        "when" => {
            let w = parse_when(expr, module, host_traits)?;
            if let WhenStep::Call { return_type, .. } = &w {
                *last_call_return_ty = Some(return_type.clone());
            }
            Ok(ParsedScenarioStep::When(w))
        }
        "then" => {
            let t = parse_then(expr, last_call_return_ty.as_deref())?;
            Ok(ParsedScenarioStep::Then(t))
        }
        other => Err(format!("unknown scenario step kind '{other}'")),
    }
}

pub(crate) fn parse_given(expr: &str) -> Result<GivenStep, String> {
    if let Some((key, rest)) = parse_bracket_store(expr, "db")? {
        if rest == "is absent" {
            return Ok(GivenStep::DbAbsent { key });
        }
        let val_raw = rest
            .strip_prefix('=')
            .ok_or_else(|| format!("expected '= <bytes>' or 'is absent' in '{expr}'"))?;
        return Ok(GivenStep::DbPut {
            key,
            value: parse_exact_bytes_literal(val_raw)?,
        });
    }
    if let Some((path, rest)) = parse_bracket_store(expr, "fs")? {
        if rest == "is absent" {
            return Ok(GivenStep::FsAbsent { path });
        }
        let val_raw = rest
            .strip_prefix('=')
            .ok_or_else(|| format!("expected '= <bytes>' or 'is absent' in '{expr}'"))?;
        return Ok(GivenStep::FsWrite {
            path,
            value: parse_exact_bytes_literal(val_raw)?,
        });
    }
    if let Some(rest) = expr.strip_prefix("http ") {
        return parse_given_http(rest);
    }
    if let Some(rest) = expr.strip_prefix("clock")
        && let Some(rhs) = rest.trim_start().strip_prefix('=')
    {
        let raw_ts = parse_exact_utf8_literal(rhs)?;
        let timestamp = validate_rfc3339_utc(&raw_ts)?;
        return Ok(GivenStep::ClockRfc3339 { timestamp });
    }
    if let Some(rest) = expr.strip_prefix("seed")
        && let Some(rhs) = rest.trim_start().strip_prefix('=')
    {
        let seed: u64 = rhs
            .trim()
            .parse()
            .map_err(|_| format!("invalid seed integer in '{expr}'"))?;
        return Ok(GivenStep::Seed { seed });
    }
    Err(format!("unsupported Given clause '{expr}'"))
}

fn parse_given_http(rest: &str) -> Result<GivenStep, String> {
    let (method, url, tail) = parse_http_method_url(rest)?;
    let arrow = tail
        .trim_start()
        .strip_prefix("->")
        .ok_or_else(|| format!("expected '-> <status> <bytes>' or '-> timeout' in 'http {rest}'"))?
        .trim();
    if arrow == "timeout" {
        return Ok(GivenStep::HttpTimeout { method, url });
    }
    let split = arrow
        .find(char::is_whitespace)
        .ok_or_else(|| format!("expected '<status> <bytes>' after '->' in 'http {rest}'"))?;
    let status: u16 = arrow[..split]
        .parse()
        .map_err(|_| format!("invalid HTTP status code in 'http {rest}'"))?;
    let body = parse_exact_bytes_literal(&arrow[split..])?;
    Ok(GivenStep::HttpStub {
        method,
        url,
        status,
        body,
    })
}

pub(crate) fn parse_then(
    expr: &str,
    last_call_return_ty: Option<&str>,
) -> Result<ThenStep, String> {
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
        return Err(format!("unsupported HTTP Then clause '{expr}'"));
    }
    Err(format!("unsupported Then clause '{expr}'"))
}

fn parse_bracket_store<'a>(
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

fn parse_http_method_url(rest: &str) -> Result<(String, String, &str), String> {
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
