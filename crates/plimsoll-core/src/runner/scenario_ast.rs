//! Typed AST and validator for VerifiedMark Core §8.3 `#### Scenario:` clauses.

use std::collections::BTreeSet;

use crate::analyzer::ParsedModule;
use crate::runner::literals::{
    parse_exact_bytes_literal, parse_exact_utf8_literal, translate_core_expr_to_rust,
    validate_rfc3339_utc,
};
use crate::runner::scenario_call::parse_when;
pub(crate) use crate::runner::scenario_then::parse_then;
use crate::runner::scenario_then::{parse_bracket_store, parse_http_method_url};
use crate::spec::{SpecContractKind, SpecFunction, SpecScenario, SpecScenarioStep};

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
    /// `stdin = <bytes>`
    Stdin {
        /// Scripted virtual stdin bytes.
        input: Vec<u8>,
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
        /// Non-host parameter names corresponding to `args` (used for precondition validation).
        param_names: Vec<String>,
        /// Translated `- Given` preconditions checked so violated preconditions never satisfy `fails with`.
        given_checks: Vec<String>,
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
    /// `stderr == <bytes>`
    StderrEq {
        /// Exact expected UTF-8/byte stderr from the most recent `When` call.
        expected: Vec<u8>,
    },
    /// `stderr contains <bytes>`
    StderrContains {
        /// Expected substring/byte needle in stderr from the most recent `When` call.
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
    /// `http <METHOD> "<url>" was called <N> times` (cumulative across scenario).
    HttpCalledTimes {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
        /// Exact expected call count.
        expected_count: usize,
    },
    /// `http <METHOD> "<url>" was called <N> times in last call` (scoped to latest invocation).
    HttpCalledTimesInLastCall {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
        /// Exact expected call count in the most recent call.
        expected_count: usize,
    },
    /// `http <METHOD> "<url>" was not called`
    HttpNotCalled {
        /// Uppercase HTTP method.
        method: String,
        /// Target URL.
        url: String,
    },
    /// `fails with "<fault>"` asserting the most recent invocation ended with modeled `<fault>`.
    FailsWith {
        /// Expected modeled fault name.
        fault: String,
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
    spec_fns: &[SpecFunction],
    host_traits: &BTreeSet<String>,
) -> Result<ParsedScenario, String> {
    if scenario.steps.is_empty() {
        return Err(format!(
            "Scenario '{}' must contain at least one Given/When/Then step",
            scenario.label
        ));
    }
    let has_fails_with = scenario.steps.iter().any(|s| {
        s.kind == "then"
            && (s.expression.trim() == "fails" || s.expression.trim().starts_with("fails "))
    });
    let mut parsed_steps = Vec::with_capacity(scenario.steps.len());
    let mut last_call_return_ty: Option<String> = None;
    let mut seen_seed = false;

    for (idx, step) in scenario.steps.iter().enumerate() {
        let step_no = idx + 1;
        let parsed = parse_single_step(
            step,
            module,
            spec_fns,
            host_traits,
            has_fails_with,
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
    spec_fns: &[SpecFunction],
    host_traits: &BTreeSet<String>,
    has_fails_with: bool,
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
            let mut w = parse_when(expr, module, host_traits)?;
            if let WhenStep::Call {
                callee,
                args,
                param_names,
                given_checks,
                return_type,
                ..
            } = &mut w
            {
                if has_fails_with
                    && param_names.len() == args.len()
                    && !param_names.iter().any(|n| n == "self" || n == "_")
                    && let Some(sf) = spec_fns.iter().find(|f| &f.name == callee)
                {
                    for c in &sf.contracts {
                        if c.kind == SpecContractKind::Given
                            && let Ok(rust_cond) = translate_core_expr_to_rust(&c.expression)
                        {
                            given_checks.push(rust_cond);
                        }
                    }
                }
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
    if let Some(rest) = expr.strip_prefix("stdin")
        && let Some(rhs) = rest.trim_start().strip_prefix('=')
    {
        return Ok(GivenStep::Stdin {
            input: parse_exact_bytes_literal(rhs)?,
        });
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
